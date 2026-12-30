package driver

import (
	"context"
	"reflect"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func makeAffinity(nodes ...string) *core.VolumeNodeAffinity {
	affinity := &core.VolumeNodeAffinity{Required: &core.NodeSelector{}}
	for _, node := range nodes {
		affinity.Required.NodeSelectorTerms = append(affinity.Required.NodeSelectorTerms,
			core.NodeSelectorTerm{MatchFields: []core.NodeSelectorRequirement{{
				Key: "metadata.name", Operator: core.NodeSelectorOpIn, Values: []string{node},
			}}})
	}
	return affinity
}

func setPVAffinity(kube *fake.Clientset, affinity *core.VolumeNodeAffinity) {
	kube.PrependReactor("get", "persistentvolumes", func(action ktest.Action) (bool, runtime.Object, error) {
		name := action.(ktest.GetAction).GetName()
		obj, err := kube.Tracker().Get(schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumes"}, "", name)
		if err != nil {
			return true, nil, err
		}
		pv := obj.(*core.PersistentVolume).DeepCopy()
		pv.Spec.NodeAffinity = affinity.DeepCopy()
		return true, pv, nil
	})
}

func TestLocalTopology(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	sc, _ := kube.StorageV1().StorageClasses().Get(ctx, "base", metav1.GetOptions{})
	sc.AllowedTopologies = []core.TopologySelectorTerm{{MatchLabelExpressions: []core.TopologySelectorLabelRequirement{{
		Key: topologyKey, Values: []string{"node-a"},
	}}}}
	if _, err := kube.StorageV1().StorageClasses().Update(ctx, sc, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	setPVAffinity(kube, makeAffinity("node-a"))
	req := createReq("local", "")
	req.AccessibilityRequirements = &csi.TopologyRequirement{
		Requisite: []*csi.Topology{nodeTopology("node-a"), nodeTopology("node-b")},
		Preferred: []*csi.Topology{nodeTopology("node-b"), nodeTopology("node-a")},
	}
	resp, err := d.CreateVolume(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(resp.Volume.AccessibleTopology, []*csi.Topology{nodeTopology("node-a")}) {
		t.Fatalf("wrong outer topology: %v", resp.Volume.AccessibleTopology)
	}
	if _, err := d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{
		VolumeId: resp.Volume.VolumeId, NodeId: "node-b", VolumeCapability: capability(""),
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("accepted attachment on another node: %v", err)
	}
	vol, _ := d.store.Get(ctx, resp.Volume.VolumeId)
	if vol.Status.Node != "" || vol.Status.Epoch != 0 {
		t.Fatal("rejected attachment reserved the wrong node")
	}
	readyHelpers(kube)
	if _, err := d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{
		VolumeId: vol.Name, NodeId: "node-a", VolumeCapability: capability(""),
	}); err != nil {
		t.Fatal(err)
	}
	info, _ := d.NodeGetInfo(ctx, &csi.NodeGetInfoRequest{})
	if !reflect.DeepEqual(info.AccessibleTopology, nodeTopology("node-a")) {
		t.Fatalf("node topology differs: %v", info)
	}
	// A retry cannot relocate the already provisioned backing volume.
	req.AccessibilityRequirements.Requisite = []*csi.Topology{nodeTopology("node-b")}
	req.AccessibilityRequirements.Preferred = nil
	if _, err := d.CreateVolume(ctx, req); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("ignored incompatible retry topology: %v", err)
	}
	claims, _ := kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace).List(ctx, metav1.ListOptions{})
	if len(claims.Items) != 1 {
		t.Fatal("topology retry replaced backing storage")
	}
}

func TestAffinitySelection(t *testing.T) {
	for _, tc := range []struct {
		name     string
		affinity *core.VolumeNodeAffinity
		want     []string
		code     codes.Code
	}{
		{name: "one node", affinity: makeAffinity("node-b"), want: []string{"node-b"}},
		{name: "both nodes", affinity: makeAffinity("node-b", "node-a"), want: []string{"node-a", "node-b"}},
		{name: "missing node", affinity: makeAffinity("node-c"), code: codes.ResourceExhausted},
		{name: "empty selector", affinity: &core.VolumeNodeAffinity{Required: &core.NodeSelector{}},
			code: codes.ResourceExhausted},
		{name: "invalid selector", affinity: &core.VolumeNodeAffinity{Required: &core.NodeSelector{
			NodeSelectorTerms: []core.NodeSelectorTerm{{MatchExpressions: []core.NodeSelectorRequirement{{
				Key: "zone", Operator: "Invalid",
			}}}},
		}}, code: codes.FailedPrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, kube := fixture(t)
			setPVAffinity(kube, tc.affinity)
			resp, err := d.CreateVolume(context.Background(), createReq(tc.name, ""))
			if status.Code(err) != tc.code {
				t.Fatalf("unexpected result: %v", err)
			}
			if err != nil {
				return
			}
			var got []string
			for _, topology := range resp.Volume.AccessibleTopology {
				got = append(got, topology.Segments[topologyKey])
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUnrestrictedTopology(t *testing.T) {
	d, _ := fixture(t)
	req := createReq("network-volume", "")
	req.AccessibilityRequirements = &csi.TopologyRequirement{Requisite: []*csi.Topology{nodeTopology("node-b")}}
	resp, err := d.CreateVolume(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Volume.AccessibleTopology) != 0 {
		t.Fatal("unrestricted backend became restricted to current nodes")
	}
	for _, topology := range []*csi.TopologyRequirement{
		{}, {Requisite: []*csi.Topology{{}}},
		{Requisite: []*csi.Topology{{Segments: map[string]string{"other/node": "node-a"}}}},
	} {
		req.AccessibilityRequirements = topology
		if _, err := d.CreateVolume(context.Background(), req); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("accepted invalid topology: %v", err)
		}
	}
}

func TestLabelAffinity(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	for _, name := range []string{"node-a", "node-b"} {
		node, _ := kube.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		node.Labels = map[string]string{"zone": "west", "tier": "slow"}
		if name == "node-a" {
			node.Labels["tier"] = "fast"
		}
		if _, err := kube.CoreV1().Nodes().Update(ctx, node, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	setPVAffinity(kube, &core.VolumeNodeAffinity{Required: &core.NodeSelector{
		NodeSelectorTerms: []core.NodeSelectorTerm{{MatchExpressions: []core.NodeSelectorRequirement{
			{Key: "zone", Operator: core.NodeSelectorOpIn, Values: []string{"west"}},
			{Key: "tier", Operator: core.NodeSelectorOpIn, Values: []string{"fast"}},
		}}},
	}})
	resp, err := d.CreateVolume(ctx, createReq("labels", ""))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(resp.Volume.AccessibleTopology, []*csi.Topology{nodeTopology("node-a")}) {
		t.Fatalf("label conjunction was not preserved: %v", resp.Volume.AccessibleTopology)
	}
	node, _ := kube.CoreV1().Nodes().Get(ctx, "node-a", metav1.GetOptions{})
	node.Labels["tier"] = "slow"
	if _, err := kube.CoreV1().Nodes().Update(ctx, node, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{
		VolumeId: resp.Volume.VolumeId, NodeId: "node-a", VolumeCapability: capability(""),
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ignored changed node labels: %v", err)
	}
}

func TestAttachWithoutClass(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	setPVAffinity(kube, makeAffinity("node-a"))
	resp, err := d.CreateVolume(ctx, createReq("removed-class", ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := kube.StorageV1().StorageClasses().Delete(ctx, "base", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	readyHelpers(kube)
	if _, err := d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{
		VolumeId: resp.Volume.VolumeId, NodeId: "node-a", VolumeCapability: capability(""),
	}); err != nil {
		t.Fatalf("StorageClass deletion blocked an existing volume: %v", err)
	}
}

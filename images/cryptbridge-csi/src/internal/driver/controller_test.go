// Modified by SciGet Contributors from upstream commit c0b3e12c: the backing PV looks
// like one of external-provisioner, and there is no backing device to verify.

package driver

import (
	"context"
	"fmt"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	storage "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func fixture(t *testing.T) (*Driver, *fake.Clientset) {
	t.Helper()
	allow := true
	immediate := storage.VolumeBindingImmediate
	kube := fake.NewClientset(
		&storage.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "base"}, Provisioner: "base.csi.test",
			AllowVolumeExpansion: &allow, VolumeBindingMode: &immediate},
		&storage.CSIDriver{ObjectMeta: metav1.ObjectMeta{Name: "base.csi.test"}},
		&core.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}},
		&core.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-b"}},
	)
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{volumeResource: "CryptVolumeList"})
	dyn.PrependReactor("create", "cryptvolumes", func(action ktest.Action) (bool, runtime.Object, error) {
		obj := action.(ktest.CreateAction).GetObject().(*unstructured.Unstructured)
		obj.SetUID(types.UID("record-" + obj.GetName()))
		return false, nil, nil
	})
	kube.PrependReactor(
		"create",
		"persistentvolumeclaims",
		func(action ktest.Action) (bool, runtime.Object, error) {
			pvc := action.(ktest.CreateAction).GetObject().(*core.PersistentVolumeClaim)
			pvc.UID = types.UID("claim-" + pvc.Name)
			pvc.Spec.VolumeName = "pvc-" + string(pvc.UID)
			pvc.Status.Phase = core.ClaimBound
			pv := &core.PersistentVolume{
				ObjectMeta: metav1.ObjectMeta{
					Name:        pvc.Spec.VolumeName,
					UID:         types.UID("pv-uid-" + pvc.Name),
					Annotations: map[string]string{"pv.kubernetes.io/provisioned-by": "base.csi.test"},
				},
				Spec: core.PersistentVolumeSpec{
					Capacity: pvc.Spec.Resources.Requests, VolumeMode: pvc.Spec.VolumeMode,
					PersistentVolumeReclaimPolicy: core.PersistentVolumeReclaimDelete,
					ClaimRef: &core.ObjectReference{
						Name:      pvc.Name,
						Namespace: pvc.Namespace,
						UID:       pvc.UID,
					},
					PersistentVolumeSource: core.PersistentVolumeSource{CSI: &core.CSIPersistentVolumeSource{
						Driver: "base.csi.test", VolumeHandle: "base-" + pvc.Name,
					}},
				},
			}
			if err := kube.Tracker().Add(pv); err != nil {
				return true, nil, err
			}
			return false, nil, nil
		},
	)
	cfg := Config{Name: Group, Namespace: "system", Node: "node-a", Root: t.TempDir(),
		Kubelet: "/var/lib/kubelet", Image: "test:v1", HelperCPU: "10m", HelperMemory: "64Mi"}
	d := New(cfg, kube, NewStore(dyn, "system"))
	d.verifyDevice = func(context.Context, *Volume) (string, error) { return "", nil }
	return d, kube
}

func readyHelpers(kube *fake.Clientset) {
	kube.PrependReactor("create", "pods", func(action ktest.Action) (bool, runtime.Object, error) {
		pod := action.(ktest.CreateAction).GetObject().(*core.Pod)
		pod.UID = "helper-uid"
		pod.Spec.NodeName = pod.Spec.Affinity.NodeAffinity.
			RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[0].MatchFields[0].Values[0]
		pod.Status.Conditions = []core.PodCondition{{Type: core.PodReady, Status: core.ConditionTrue}}
		return false, nil, nil
	})
}

func capability(fs string) *csi.VolumeCapability {
	cap := &csi.VolumeCapability{AccessMode: &csi.VolumeCapability_AccessMode{
		Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER,
	}}
	if fs == "" {
		cap.AccessType = &csi.VolumeCapability_Block{Block: &csi.VolumeCapability_BlockVolume{}}
	} else {
		cap.AccessType = &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{FsType: fs}}
	}
	return cap
}

func createReq(name, fs string) *csi.CreateVolumeRequest {
	return &csi.CreateVolumeRequest{Name: name, Parameters: map[string]string{"baseStorageClass": "base"},
		CapacityRange: &csi.CapacityRange{
			RequiredBytes: 1024 * 1024 * 1024,
		}, VolumeCapabilities: []*csi.VolumeCapability{capability(fs)}}
}

func TestCreateRetryAndIdentity(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	req := createReq("test-volume", "ext4")
	a, err := d.CreateVolume(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateVolume(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if a.Volume.VolumeId != b.Volume.VolumeId {
		t.Fatal("retry changed volume ID")
	}
	claims, _ := kube.CoreV1().PersistentVolumeClaims("system").List(ctx, metav1.ListOptions{})
	if len(claims.Items) != 1 {
		t.Fatalf("created %d backing claims", len(claims.Items))
	}
	got := claims.Items[0].Spec.Resources.Requests[core.ResourceStorage]
	if got.Value() != a.Volume.CapacityBytes+HeaderBytes {
		t.Fatal("LUKS overhead is missing")
	}
	_, err = d.CreateVolume(ctx, createReq("test-volume", "xfs"))
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("conflicting retry: %v", err)
	}
	pvc := &claims.Items[0]
	pvc.UID = "replacement"
	_, _ = kube.CoreV1().PersistentVolumeClaims("system").Update(ctx, pvc, metav1.UpdateOptions{})
	_, err = d.CreateVolume(ctx, req)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("adopted replacement PVC: %v", err)
	}
}

func TestMissingBackingPVC(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	req := createReq("missing-backing", "ext4")
	resp, err := d.CreateVolume(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	api := kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
	if err := api.Delete(ctx, resp.Volume.VolumeId, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateVolume(ctx, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("replaced a missing backing PVC: %v", err)
	}
	claims, err := api.List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(claims.Items) != 0 {
		t.Fatal("retry created empty backing storage")
	}
}

func TestUnsupportedBaseAndCapabilities(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	sc, _ := kube.StorageV1().StorageClasses().Get(ctx, "base", metav1.GetOptions{})
	wait := storage.VolumeBindingWaitForFirstConsumer
	sc.VolumeBindingMode = &wait
	_, _ = kube.StorageV1().StorageClasses().Update(ctx, sc, metav1.UpdateOptions{})
	_, err := d.CreateVolume(ctx, createReq("delayed", ""))
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("accepted delayed binding: %v", err)
	}
	req := createReq("multi", "ext4")
	req.VolumeCapabilities[0].AccessMode.Mode = csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER
	_, err = d.CreateVolume(ctx, req)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("accepted multi-node: %v", err)
	}
}

func TestDetachRequiresNodeCleanup(t *testing.T) {
	d, _ := fixture(t)
	ctx := context.Background()
	resp, err := d.CreateVolume(ctx, createReq("attached", "ext4"))
	if err != nil {
		t.Fatal(err)
	}
	id := resp.Volume.VolumeId
	_, err = d.store.Change(ctx, id, func(v *Volume) error {
		v.Status.Node, v.Status.Stage, v.Status.Epoch = "node-a", "staged", 1
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.ControllerUnpublishVolume(
		ctx,
		&csi.ControllerUnpublishVolumeRequest{VolumeId: id, NodeId: "node-a"},
	)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("detached staged volume: %v", err)
	}
	_, err = d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: id})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("deleted attached volume: %v", err)
	}
	_, err = d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{
		VolumeId: id, NodeId: "node-b", VolumeCapability: capability("ext4"),
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("moved active volume: %v", err)
	}
}

func TestRetainAndDelete(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	resp, err := d.CreateVolume(ctx, createReq("retained", ""))
	if err != nil {
		t.Fatal(err)
	}
	vol, _ := d.store.Get(ctx, resp.Volume.VolumeId)
	pv, _ := kube.CoreV1().PersistentVolumes().Get(ctx, vol.Status.PV, metav1.GetOptions{})
	pv.Spec.PersistentVolumeReclaimPolicy = core.PersistentVolumeReclaimRetain
	_, _ = kube.CoreV1().PersistentVolumes().Update(ctx, pv, metav1.UpdateOptions{})
	_, err = d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: vol.Name})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kube.CoreV1().PersistentVolumes().Get(ctx, pv.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("retained PV was deleted")
	}
	_, err = d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: vol.Name})
	if err != nil {
		t.Fatal("idempotent delete:", err)
	}
}

func TestCapacityRanges(t *testing.T) {
	for _, test := range []struct {
		required, limit, want int64
		fail                  bool
	}{
		{1, 0, 4096, false}, {4097, 8192, 8192, false}, {4097, 4097, 0, true},
		{-1, 0, 0, true}, {4096, 2048, 0, true}, {0, 1024, 0, true},
		{0, 8192, 8192, false},
	} {
		t.Run(fmt.Sprintf("%d-%d", test.required, test.limit), func(t *testing.T) {
			got, err := volumeSize(
				&csi.CapacityRange{RequiredBytes: test.required, LimitBytes: test.limit},
				"",
			)
			if (err != nil) != test.fail || !test.fail && got != test.want {
				t.Fatalf("got %d, %v", got, err)
			}
		})
	}
}

func TestPathsAndMountFlags(t *testing.T) {
	for _, path := range []string{"", "relative", "/var/lib/kubelet", "/var/lib/kubelet/../secret", "/var/lib/kubelet-other/path"} {
		if err := checkPath(path, "/var/lib/kubelet"); err == nil {
			t.Fatalf("accepted path %q", path)
		}
	}
	cap := capability("ext4")
	cap.GetMount().MountFlags = []string{"noatime,bind"}
	if _, _, err := checkCap(cap); err == nil {
		t.Fatal("accepted bind mount flag")
	}
}

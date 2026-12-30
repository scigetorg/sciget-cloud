package driver

import (
	"context"
	"sort"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/component-helpers/scheduling/corev1/nodeaffinity"
)

const topologyKey = Group + "/node"

func nodeTopology(name string) *csi.Topology {
	return &csi.Topology{Segments: map[string]string{topologyKey: name}}
}

func checkTopology(req *csi.TopologyRequirement) error {
	if req == nil {
		return nil
	}
	terms := append(append([]*csi.Topology{}, req.Requisite...), req.Preferred...)
	if len(terms) == 0 {
		return status.Error(codes.InvalidArgument, "topology requirements are empty")
	}
	for _, term := range terms {
		if len(term.GetSegments()) != 1 || term.GetSegments()[topologyKey] == "" {
			return status.Errorf(codes.InvalidArgument, "topology must specify %s", topologyKey)
		}
	}
	return nil
}

func allowsNode(req *csi.TopologyRequirement, name string) bool {
	if len(req.GetRequisite()) == 0 {
		return true
	}
	for _, term := range req.Requisite {
		if term.GetSegments()[topologyKey] == name {
			return true
		}
	}
	return false
}

func pvSelector(pv *core.PersistentVolume) (*nodeaffinity.NodeSelector, error) {
	if pv.Spec.NodeAffinity == nil || pv.Spec.NodeAffinity.Required == nil {
		return nil, nil
	}
	selector, err := nodeaffinity.NewNodeSelector(pv.Spec.NodeAffinity.Required)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "backing PV has invalid node affinity")
	}
	return selector, nil
}

func checkNode(pv *core.PersistentVolume, node *core.Node) error {
	selector, err := pvSelector(pv)
	if err != nil {
		return err
	}
	if selector != nil && !selector.Match(node) {
		return status.Errorf(codes.FailedPrecondition, "backing volume is not accessible from node %s", node.Name)
	}
	return nil
}

func (d *Driver) checkAccess(ctx context.Context, vol *Volume, name string) error {
	node, err := d.kube.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	pv, err := d.backingPV(ctx, vol)
	if err != nil {
		return err
	}
	return checkNode(pv, node)
}

func (d *Driver) volumeTopology(
	ctx context.Context,
	vol *Volume,
	req *csi.TopologyRequirement,
) ([]*csi.Topology, error) {
	pv, err := d.backingPV(ctx, vol)
	if err != nil {
		return nil, err
	}
	selector, err := pvSelector(pv)
	if err != nil {
		return nil, err
	}
	// An unrestricted backing volume remains accessible to future cluster nodes.
	if selector == nil {
		return nil, nil
	}
	nodes, err := d.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var topology []*csi.Topology
	for i := range nodes.Items {
		node := &nodes.Items[i]
		if selector.Match(node) && allowsNode(req, node.Name) {
			topology = append(topology, nodeTopology(node.Name))
		}
	}
	if len(topology) == 0 {
		return nil, status.Error(codes.ResourceExhausted, "backing volume has no nodes matching requested topology")
	}
	sort.Slice(topology, func(i, j int) bool {
		return topology[i].Segments[topologyKey] < topology[j].Segments[topologyKey]
	})
	return topology, nil
}

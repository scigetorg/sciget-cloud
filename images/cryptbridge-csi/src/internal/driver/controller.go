// Modified by SciGet Contributors from upstream commit c0b3e12c: the reclaim policy of the
// backing volume is read before the deletion intent is recorded.

package driver

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	storage "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func (d *Driver) CreateVolume(
	ctx context.Context,
	req *csi.CreateVolumeRequest,
) (*csi.CreateVolumeResponse, error) {
	spec, err := createSpec(req)
	if err != nil {
		return nil, err
	}
	unlock, err := d.lock(ctx, volumeID(spec.Name))
	if err != nil {
		return nil, err
	}
	defer unlock()
	vol, err := d.ensureVolume(ctx, spec)
	if err != nil {
		return nil, err
	}
	if err := matchVolume(vol, spec, req.CapacityRange); err != nil {
		return nil, err
	}
	vol, err = d.provisionPVC(ctx, vol)
	if err != nil {
		return nil, err
	}
	topology, err := d.volumeTopology(ctx, vol, req.AccessibilityRequirements)
	if err != nil {
		return nil, err
	}
	return &csi.CreateVolumeResponse{Volume: &csi.Volume{
		VolumeId: vol.Name, CapacityBytes: vol.Spec.Bytes, AccessibleTopology: topology,
	}}, nil
}

func (d *Driver) ensureVolume(ctx context.Context, spec VolumeSpec) (*Volume, error) {
	id := volumeID(spec.Name)
	vol, err := d.store.Get(ctx, id)
	if !apierrors.IsNotFound(err) {
		return vol, err
	}
	if _, err := d.baseClass(ctx, spec.BaseClass); err != nil {
		return nil, err
	}
	spec.UUID = uuid.NewString()
	vol, err = d.store.Create(ctx, &Volume{
		ObjectMeta: metav1.ObjectMeta{Name: id, Namespace: d.cfg.Namespace},
		Spec:       spec,
	})
	if apierrors.IsAlreadyExists(err) {
		return d.store.Get(ctx, id)
	}
	return vol, err
}

func (d *Driver) baseClass(ctx context.Context, name string) (*storage.StorageClass, error) {
	sc, err := d.kube.StorageV1().StorageClasses().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if sc.Provisioner == d.cfg.Name {
		return nil, status.Error(codes.InvalidArgument, "recursive baseStorageClass is forbidden")
	}
	if sc.VolumeBindingMode != nil && *sc.VolumeBindingMode != storage.VolumeBindingImmediate {
		return nil, status.Error(
			codes.InvalidArgument,
			"base class must use Immediate binding",
		)
	}
	if sc.AllowVolumeExpansion == nil || !*sc.AllowVolumeExpansion {
		return nil, status.Error(codes.InvalidArgument, "base class must allow expansion")
	}
	if _, err := d.kube.StorageV1().CSIDrivers().Get(ctx, sc.Provisioner, metav1.GetOptions{}); err != nil {
		return nil, fmt.Errorf("base CSI driver is unavailable: %w", err)
	}
	return sc, nil
}

func owner(vol *Volume) []metav1.OwnerReference {
	return []metav1.OwnerReference{
		{APIVersion: Group + "/v1alpha1", Kind: "CryptVolume", Name: vol.Name, UID: vol.UID},
	}
}

func (d *Driver) DeleteVolume(
	ctx context.Context,
	req *csi.DeleteVolumeRequest,
) (*csi.DeleteVolumeResponse, error) {
	if err := checkID(req.VolumeId); err != nil {
		return nil, err
	}
	unlock, err := d.lock(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	err = d.markDeleting(ctx, req.VolumeId)
	if apierrors.IsNotFound(err) {
		return &csi.DeleteVolumeResponse{}, nil
	}
	if err != nil {
		return nil, err
	}
	err = wait(ctx, func() (bool, error) { return d.deleteBacking(ctx, req.VolumeId) })
	if err != nil {
		return nil, err
	}
	return &csi.DeleteVolumeResponse{}, nil
}

func (d *Driver) markDeleting(ctx context.Context, id string) error {
	_, err := d.store.ChangeSpec(ctx, id, func(v *Volume) error {
		if v.Status.Node != "" || v.Status.Stage != "" {
			return status.Error(codes.FailedPrecondition, "volume is still attached")
		}
		keep, err := d.retained(ctx, v)
		if err != nil || keep {
			return err
		}
		v.Spec.Deleting = true
		return nil
	})
	return err
}

func (d *Driver) ControllerExpandVolume(
	ctx context.Context,
	req *csi.ControllerExpandVolumeRequest,
) (*csi.ControllerExpandVolumeResponse, error) {
	if req.CapacityRange == nil {
		return nil, status.Error(codes.InvalidArgument, "capacity range is required")
	}
	if err := checkID(req.VolumeId); err != nil {
		return nil, err
	}
	unlock, err := d.lock(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	vol, err := d.requestSize(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := d.growPVC(ctx, vol); err != nil {
		return nil, err
	}
	if err := d.waitPVC(ctx, vol.Name); err != nil {
		return nil, err
	}
	return &csi.ControllerExpandVolumeResponse{
		CapacityBytes:         vol.Spec.Bytes,
		NodeExpansionRequired: true,
	}, nil
}

func (d *Driver) requestSize(ctx context.Context, req *csi.ControllerExpandVolumeRequest) (*Volume, error) {
	vol, err := d.store.Get(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	size, err := checkExpand(vol, req)
	if err != nil {
		return nil, err
	}
	return d.store.ChangeSpec(ctx, vol.Name, func(v *Volume) error {
		if size > v.Spec.Bytes {
			v.Spec.Bytes = size
		}
		return nil
	})
}

func (d *Driver) ValidateVolumeCapabilities(
	ctx context.Context,
	req *csi.ValidateVolumeCapabilitiesRequest,
) (*csi.ValidateVolumeCapabilitiesResponse, error) {
	if err := checkID(req.VolumeId); err != nil {
		return nil, err
	}
	if len(req.VolumeCapabilities) == 0 {
		return nil, status.Error(codes.InvalidArgument, "capabilities are required")
	}
	vol, err := d.store.Get(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	for _, cap := range req.VolumeCapabilities {
		if err := matchCap(vol, cap); err != nil {
			return &csi.ValidateVolumeCapabilitiesResponse{Message: "unsupported capability"}, nil
		}
	}
	return &csi.ValidateVolumeCapabilitiesResponse{
		Confirmed: &csi.ValidateVolumeCapabilitiesResponse_Confirmed{
			VolumeCapabilities: req.VolumeCapabilities,
			VolumeContext:      req.VolumeContext,
			Parameters:         req.Parameters,
		},
	}, nil
}

func (d *Driver) ControllerGetCapabilities(
	context.Context,
	*csi.ControllerGetCapabilitiesRequest,
) (*csi.ControllerGetCapabilitiesResponse, error) {
	resp := &csi.ControllerGetCapabilitiesResponse{}
	for _, cap := range []csi.ControllerServiceCapability_RPC_Type{
		csi.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME,
		csi.ControllerServiceCapability_RPC_PUBLISH_UNPUBLISH_VOLUME,
		csi.ControllerServiceCapability_RPC_EXPAND_VOLUME,
		csi.ControllerServiceCapability_RPC_SINGLE_NODE_MULTI_WRITER,
	} {
		resp.Capabilities = append(resp.Capabilities, &csi.ControllerServiceCapability{
			Type: &csi.ControllerServiceCapability_Rpc{Rpc: &csi.ControllerServiceCapability_RPC{Type: cap}},
		})
	}
	return resp, nil
}

func (d *Driver) reconcile(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d.syncVolumes(ctx)
		}
	}
}

func (d *Driver) syncVolumes(ctx context.Context) {
	vols, err := d.store.List(ctx)
	if err != nil {
		slog.Warn("volume reconciliation unavailable")
		return
	}
	for _, vol := range vols {
		d.syncVolume(ctx, vol)
	}
}

func (d *Driver) syncVolume(ctx context.Context, vol *Volume) {
	unlock, ok := d.tryLock(vol.Name)
	if !ok {
		return
	}
	defer unlock()
	// Bound each attempt so one unavailable backend cannot block all volumes.
	job, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if vol.Spec.Deleting {
		_, _ = d.deleteBacking(job, vol.Name)
		return
	}
	if vol.Status.Node == "" || vol.Status.Detaching {
		return
	}
	_, _ = d.ensureHelper(job, vol)
}

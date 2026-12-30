// Modified by SciGet Contributors from upstream commit c0b3e12c: the backing device must
// be the recorded volume, a volume without its helper pod is refused, and the node
// reports a volume limit.

package driver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func (d *Driver) nodeLock(ctx context.Context, id string) (func(), error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	dir := filepath.Join(d.cfg.Root, "locks")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return fileLock(ctx, filepath.Join(dir, id))
}

func (d *Driver) nodeVolume(ctx context.Context, id string) (*Volume, error) {
	vol, err := d.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if vol.Status.Node != d.cfg.Node || vol.Status.Detaching || vol.Status.Deleting {
		return nil, status.Error(codes.FailedPrecondition, "volume is not attached to this node")
	}
	if vol.Status.HelperLost {
		return nil, errHelperLost
	}
	return vol, nil
}

// backingDevice returns the open device of the recorded backing volume. See holdDevice.
func (d *Driver) backingDevice(ctx context.Context, vol *Volume) (*os.File, error) {
	pod, err := d.kube.CoreV1().Pods(d.cfg.Namespace).Get(ctx, helperName(vol), metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if !podReady(pod) || string(pod.UID) != vol.Status.HelperUID || pod.Spec.NodeName != d.cfg.Node {
		return nil, status.Error(codes.Unavailable, "attachment helper is not ready on this node")
	}
	export, err := d.checkExport(d.exportPath(vol))
	if err != nil {
		return nil, status.Error(codes.Unavailable, "attachment export is not ready")
	}
	if export.Volume != vol.Name || export.VolumeUID != string(vol.UID) || export.PVCUID != vol.Status.PVCUID ||
		export.PodUID != string(pod.UID) || export.Node != d.cfg.Node ||
		export.Epoch != vol.Status.Epoch {
		return nil, status.Error(codes.FailedPrecondition, "attachment export identity differs")
	}
	return d.holdDevice(vol, export)
}

func secret(secrets map[string]string) (string, error) {
	key := secrets["passphrase"]
	if key == "" {
		return "", status.Error(codes.InvalidArgument, "Secret must contain passphrase")
	}
	return key, nil
}

func (d *Driver) NodeStageVolume(
	ctx context.Context,
	req *csi.NodeStageVolumeRequest,
) (*csi.NodeStageVolumeResponse, error) {
	if err := checkPath(req.StagingTargetPath, d.cfg.Kubelet); err != nil {
		return nil, err
	}
	unlock, err := d.nodeLock(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	vol, err := d.loadStage(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := d.stage(ctx, vol, req); err != nil {
		return nil, err
	}
	return &csi.NodeStageVolumeResponse{}, nil
}

func (d *Driver) NodePublishVolume(
	ctx context.Context,
	req *csi.NodePublishVolumeRequest,
) (*csi.NodePublishVolumeResponse, error) {
	if err := checkPath(req.TargetPath, d.cfg.Kubelet); err != nil {
		return nil, err
	}
	if err := checkPath(req.StagingTargetPath, d.cfg.Kubelet); err != nil {
		return nil, err
	}
	unlock, err := d.nodeLock(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	vol, err := d.loadPublish(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := d.publish(vol, req); err != nil {
		return nil, err
	}
	return &csi.NodePublishVolumeResponse{}, nil
}

func (d *Driver) NodeUnpublishVolume(
	ctx context.Context,
	req *csi.NodeUnpublishVolumeRequest,
) (*csi.NodeUnpublishVolumeResponse, error) {
	if err := checkPath(req.TargetPath, d.cfg.Kubelet); err != nil {
		return nil, err
	}
	unlock, err := d.nodeLock(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := d.unpublish(req.VolumeId, req.TargetPath); err != nil {
		return nil, err
	}
	return &csi.NodeUnpublishVolumeResponse{}, nil
}

func (d *Driver) NodeUnstageVolume(
	ctx context.Context,
	req *csi.NodeUnstageVolumeRequest,
) (*csi.NodeUnstageVolumeResponse, error) {
	if err := checkPath(req.StagingTargetPath, d.cfg.Kubelet); err != nil {
		return nil, err
	}
	unlock, err := d.nodeLock(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := d.unstage(ctx, req.VolumeId, req.StagingTargetPath); err != nil {
		return nil, err
	}
	return &csi.NodeUnstageVolumeResponse{}, nil
}

func (d *Driver) NodeExpandVolume(
	ctx context.Context,
	req *csi.NodeExpandVolumeRequest,
) (*csi.NodeExpandVolumeResponse, error) {
	if req.CapacityRange == nil {
		return nil, status.Error(codes.InvalidArgument, "capacity range is required")
	}
	if err := checkPath(req.VolumePath, d.cfg.Kubelet); err != nil {
		return nil, err
	}
	unlock, err := d.nodeLock(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	vol, err := d.loadExpand(ctx, req)
	if err != nil {
		return nil, err
	}
	key, err := secret(req.Secrets)
	if err != nil {
		return nil, err
	}
	if err := d.expand(ctx, vol, key); err != nil {
		return nil, err
	}
	return &csi.NodeExpandVolumeResponse{CapacityBytes: vol.Status.Bytes}, nil
}

func (d *Driver) NodeGetInfo(context.Context, *csi.NodeGetInfoRequest) (*csi.NodeGetInfoResponse, error) {
	return &csi.NodeGetInfoResponse{
		NodeId: d.cfg.Node, AccessibleTopology: nodeTopology(d.cfg.Node), MaxVolumesPerNode: d.cfg.MaxVolumes,
	}, nil
}

func (d *Driver) NodeGetCapabilities(
	context.Context,
	*csi.NodeGetCapabilitiesRequest,
) (*csi.NodeGetCapabilitiesResponse, error) {
	resp := &csi.NodeGetCapabilitiesResponse{}
	for _, cap := range []csi.NodeServiceCapability_RPC_Type{
		csi.NodeServiceCapability_RPC_STAGE_UNSTAGE_VOLUME,
		csi.NodeServiceCapability_RPC_EXPAND_VOLUME,
		csi.NodeServiceCapability_RPC_GET_VOLUME_STATS,
		csi.NodeServiceCapability_RPC_SINGLE_NODE_MULTI_WRITER,
	} {
		resp.Capabilities = append(resp.Capabilities, &csi.NodeServiceCapability{
			Type: &csi.NodeServiceCapability_Rpc{Rpc: &csi.NodeServiceCapability_RPC{Type: cap}},
		})
	}
	return resp, nil
}

func (d *Driver) NodeGetVolumeStats(
	ctx context.Context,
	req *csi.NodeGetVolumeStatsRequest,
) (*csi.NodeGetVolumeStatsResponse, error) {
	if err := checkID(req.VolumeId); err != nil {
		return nil, err
	}
	if err := checkPath(req.VolumePath, d.cfg.Kubelet); err != nil {
		return nil, err
	}
	st, err := os.Stat(req.VolumePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, status.Error(codes.NotFound, "volume path is missing")
	}
	if err != nil {
		return nil, err
	}
	if err := checkMount(req.VolumeId, req.VolumePath, !st.IsDir()); err != nil {
		return nil, err
	}
	if !st.IsDir() {
		size, err := deviceSize(ctx, req.VolumePath)
		if err != nil {
			return nil, err
		}
		return &csi.NodeGetVolumeStatsResponse{
			Usage: []*csi.VolumeUsage{{Total: size, Unit: csi.VolumeUsage_BYTES}},
		}, nil
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(req.VolumePath, &fs); err != nil {
		return nil, err
	}
	return &csi.NodeGetVolumeStatsResponse{Usage: []*csi.VolumeUsage{
		{
			Total:     int64(fs.Blocks) * fs.Bsize,
			Available: int64(fs.Bavail) * fs.Bsize,
			Used:      int64(fs.Blocks-fs.Bfree) * fs.Bsize,
			Unit:      csi.VolumeUsage_BYTES,
		},
		{
			Total:     int64(fs.Files),
			Available: int64(fs.Ffree),
			Used:      int64(fs.Files - fs.Ffree),
			Unit:      csi.VolumeUsage_INODES,
		},
	}}, nil
}

// ValidateRoots prevents ambiguous host-path mappings before the driver starts.
func ValidateRoots(cfg Config) error {
	for _, path := range []string{cfg.Root, cfg.Kubelet} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return fmt.Errorf("invalid host root %q", path)
		}
	}
	if strings.HasPrefix(cfg.Root+"/", cfg.Kubelet+"/") || strings.HasPrefix(cfg.Kubelet+"/", cfg.Root+"/") {
		return errors.New("driver state and kubelet roots must not overlap")
	}
	return nil
}

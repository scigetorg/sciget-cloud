package driver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/mount-utils"
)

func (d *Driver) loadStage(ctx context.Context, req *csi.NodeStageVolumeRequest) (*Volume, error) {
	vol, err := d.nodeVolume(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	if err := matchCap(vol, req.VolumeCapability); err != nil {
		return nil, err
	}
	if req.PublishContext["epoch"] != strconv.FormatInt(vol.Status.Epoch, 10) {
		return nil, status.Error(codes.FailedPrecondition, "attachment generation differs")
	}
	return vol, nil
}

func (d *Driver) stage(ctx context.Context, vol *Volume, req *csi.NodeStageVolumeRequest) error {
	key, err := secret(req.Secrets)
	if err != nil {
		return err
	}
	device, err := d.stageDevice(ctx, vol)
	if err != nil {
		return err
	}
	vol, err = d.startStage(ctx, vol, req.StagingTargetPath)
	if err != nil {
		return err
	}
	if err := d.mountStage(ctx, vol, req, device, key); err != nil {
		d.rollbackStage(ctx, vol)
		return err
	}
	return nil
}

func (d *Driver) stageDevice(ctx context.Context, vol *Volume) (string, error) {
	device, err := d.backingDevice(ctx, vol)
	if err != nil {
		return "", err
	}
	size, err := deviceSize(ctx, device)
	if err != nil {
		return "", err
	}
	if size < vol.Status.Bytes+HeaderBytes || vol.Status.Bytes == 0 {
		return "", status.Error(codes.Unavailable, "backing capacity is not ready")
	}
	return device, nil
}

func (d *Driver) startStage(ctx context.Context, vol *Volume, path string) (*Volume, error) {
	return d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.Node != d.cfg.Node || v.Status.Epoch != vol.Status.Epoch ||
			v.Status.Detaching || v.Status.Deleting {
			return status.Error(codes.Aborted, "attachment changed")
		}
		if v.Status.Path != "" && v.Status.Path != path {
			return status.Error(codes.AlreadyExists, "volume is staged at a different path")
		}
		if v.Status.Stage == "" {
			v.Status.Stage = "staging"
		}
		v.Status.Path = path
		return nil
	})
}

func (d *Driver) rollbackStage(ctx context.Context, vol *Volume) {
	if vol.Status.Stage == "staged" {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	_ = d.unstage(cleanup, vol.Name, vol.Status.Path)
}

func (d *Driver) mountStage(
	ctx context.Context, vol *Volume, req *csi.NodeStageVolumeRequest, device, key string,
) error {
	if err := d.stageCrypt(ctx, vol, device, key); err != nil {
		return err
	}
	if err := os.MkdirAll(req.StagingTargetPath, 0750); err != nil {
		return err
	}
	if err := d.mountData(ctx, vol, req); err != nil {
		return err
	}
	_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
		v.Status.Init, v.Status.Stage = "ready", "staged"
		return nil
	})
	return err
}

func (d *Driver) stageCrypt(ctx context.Context, vol *Volume, device, key string) error {
	if err := d.initCrypt(ctx, vol, device, key); err != nil {
		return err
	}
	_, err := os.Stat(mapper(vol.Name))
	fresh := errors.Is(err, os.ErrNotExist)
	if err != nil && !fresh {
		return err
	}
	if err := openCrypt(ctx, vol, device, key); err != nil {
		return err
	}
	// The backend may round allocations up. Only expose the granted payload size.
	return resizeCrypt(ctx, vol.Name, key, vol.Status.Bytes, fresh)
}

func (d *Driver) mountData(ctx context.Context, vol *Volume, req *csi.NodeStageVolumeRequest) error {
	if vol.Spec.Mode == "Filesystem" {
		return d.stageFS(ctx, vol, req)
	}
	path := filepath.Join(req.StagingTargetPath, "block")
	return bind(d.mount, mapper(vol.Name), path, true, false)
}

func (d *Driver) stageFS(ctx context.Context, vol *Volume, req *csi.NodeStageVolumeRequest) error {
	path := req.StagingTargetPath
	ok, err := mounted(path)
	if err != nil {
		return err
	}
	if ok {
		return checkMount(vol.Name, path, false)
	}
	if err := d.startFS(ctx, vol); err != nil {
		return err
	}
	options := append([]string{"noatime"}, req.VolumeCapability.GetMount().MountFlags...)
	if err := d.mount.FormatAndMount(mapper(vol.Name), path, vol.Spec.FS, options); err != nil {
		return err
	}
	if _, err := mount.NewResizeFs(d.mount.Exec).Resize(mapper(vol.Name), path); err != nil {
		return err
	}
	_, err = d.store.Change(ctx, vol.Name, func(v *Volume) error {
		v.Status.FSInit = "ready"
		return nil
	})
	return err
}

func (d *Driver) startFS(ctx context.Context, vol *Volume) error {
	format, err := d.mount.GetDiskFormat(mapper(vol.Name))
	if err != nil {
		return err
	}
	if format != "" && format != vol.Spec.FS {
		return status.Error(codes.FailedPrecondition, "decrypted device has a different filesystem")
	}
	if format != "" {
		return nil
	}
	if vol.Status.FSInit != "" {
		return status.Error(
			codes.FailedPrecondition,
			"filesystem initialization is incomplete; refusing to reformat",
		)
	}
	_, err = d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.FSInit != "" {
			return status.Error(codes.Aborted, "filesystem state changed")
		}
		v.Status.FSInit = "started"
		return nil
	})
	return err
}

// unstage is called with the node's per-volume lock held.
func (d *Driver) unstage(ctx context.Context, id, path string) error {
	vol, err := d.loadUnstage(ctx, id, path)
	if err != nil {
		return err
	}
	if err := checkUnmap(vol, id); err != nil {
		return err
	}
	if err := checkConsumers(id, path); err != nil {
		return err
	}
	if err := d.unmountStage(id, path); err != nil {
		return err
	}
	if err := closeCrypt(ctx, id); err != nil {
		return err
	}
	return d.clearStage(ctx, vol)
}

func (d *Driver) loadUnstage(ctx context.Context, id, path string) (*Volume, error) {
	vol, err := d.store.Get(ctx, id)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if vol.Status.Node != "" && vol.Status.Node != d.cfg.Node {
		return nil, status.Error(codes.FailedPrecondition, "volume belongs to another node")
	}
	if vol.Status.Path != "" && vol.Status.Path != path {
		return nil, status.Error(codes.FailedPrecondition, "staging path differs")
	}
	return vol, nil
}

func checkUnmap(vol *Volume, id string) error {
	_, err := os.Stat(mapper(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if vol == nil {
		return status.Error(codes.FailedPrecondition, "cannot verify mapper without volume record")
	}
	_, err = mapperDir(vol)
	return err
}

func (d *Driver) clearStage(ctx context.Context, vol *Volume) error {
	if vol == nil {
		return nil
	}
	_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.Node != "" && v.Status.Node != d.cfg.Node {
			return status.Error(codes.Aborted, "attachment changed")
		}
		v.Status.Stage, v.Status.Path = "", ""
		return nil
	})
	return err
}

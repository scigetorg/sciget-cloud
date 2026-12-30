// Modified by SciGet Contributors from upstream commit c0b3e12c: the backing device
// stays open while it is in use.

package driver

import (
	"context"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/mount-utils"
)

func (d *Driver) loadExpand(ctx context.Context, req *csi.NodeExpandVolumeRequest) (*Volume, error) {
	vol, err := d.nodeVolume(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	if req.VolumeCapability != nil {
		if err := matchCap(vol, req.VolumeCapability); err != nil {
			return nil, err
		}
	}
	if vol.Status.Stage != "staged" {
		return nil, status.Error(codes.FailedPrecondition, "volume is not staged")
	}
	if req.CapacityRange.GetRequiredBytes() > vol.Status.Bytes {
		return nil, status.Error(codes.Unavailable, "backing expansion is pending")
	}
	if req.CapacityRange.GetLimitBytes() > 0 && vol.Status.Bytes > req.CapacityRange.GetLimitBytes() {
		return nil, status.Error(codes.OutOfRange, "volume exceeds requested limit")
	}
	return vol, nil
}

func (d *Driver) expand(ctx context.Context, vol *Volume, key string) error {
	held, err := d.backingDevice(ctx, vol)
	if err != nil {
		return err
	}
	defer held.Close()
	device := heldPath(held)
	size, err := deviceSize(ctx, device)
	if err != nil {
		return err
	}
	if size < vol.Status.Bytes+HeaderBytes {
		return status.Error(codes.Unavailable, "backing device expansion is pending")
	}
	if err := checkHeader(ctx, device, vol.Spec.UUID); err != nil {
		return err
	}
	if err := openCrypt(ctx, vol, device, key); err != nil {
		return err
	}
	if err := resizeCrypt(ctx, vol.Name, key, vol.Status.Bytes, false); err != nil {
		return err
	}
	return d.expandFS(vol)
}

func (d *Driver) expandFS(vol *Volume) error {
	if vol.Spec.Mode != "Filesystem" {
		return nil
	}
	if err := checkMount(vol.Name, vol.Status.Path, false); err != nil {
		return err
	}
	_, err := mount.NewResizeFs(d.mount.Exec).Resize(mapper(vol.Name), vol.Status.Path)
	return err
}

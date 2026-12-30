// Modified by SciGet Contributors from upstream commit c0b3e12c: only the call that
// created the LUKS volume runs mkfs, an existing filesystem is only checked and
// mounted, unusual or conflicting mount flags are rejected, and staging outlives the
// kubelet's deadline, but none of its API requests lasts longer than 30 seconds. The
// backing device stays open meanwhile.

package driver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/mount-utils"
	utilexec "k8s.io/utils/exec"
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
	readonly, err := readOnly(req)
	if err != nil {
		return err
	}
	key, err := secret(req.Secrets)
	if err != nil {
		return err
	}
	held, err := d.stageDevice(ctx, vol)
	if err != nil {
		return err
	}
	defer held.Close()
	vol, err = d.startStage(ctx, vol, req.StagingTargetPath)
	if err != nil {
		return err
	}
	if err := d.mountStage(ctx, vol, req, heldPath(held), key, readonly); err != nil {
		d.rollbackStage(ctx, vol)
		return err
	}
	return nil
}

func (d *Driver) stageDevice(ctx context.Context, vol *Volume) (*os.File, error) {
	device, err := d.backingDevice(ctx, vol)
	if err != nil {
		return nil, err
	}
	size, err := deviceSize(ctx, heldPath(device))
	if err != nil {
		device.Close()
		return nil, err
	}
	if size < vol.Status.Bytes+HeaderBytes || vol.Status.Bytes == 0 {
		device.Close()
		return nil, status.Error(codes.Unavailable, "backing capacity is not ready")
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
	ctx context.Context, vol *Volume, req *csi.NodeStageVolumeRequest, device, key string, readonly bool,
) error {
	// Reading a new device or repairing a filesystem can outlast the kubelet's
	// deadline. Finish anyway: the retry waits for the volume lock, then finds it staged.
	ctx = context.WithoutCancel(ctx)
	first, err := d.stageCrypt(ctx, vol, device, key, readonly)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(req.StagingTargetPath, 0750); err != nil {
		return err
	}
	if err := d.mountData(ctx, vol, req, first, readonly); err != nil {
		return err
	}
	_, err = d.change(ctx, vol.Name, func(v *Volume) error {
		v.Status.Init, v.Status.Stage = "ready", "staged"
		return nil
	})
	return err
}

// change bounds one change of the record after mountStage gave up the kubelet's
// deadline, so that a stalled API server does not hold the volume lock forever.
func (d *Driver) change(ctx context.Context, id string, fn func(*Volume) error) (*Volume, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return d.store.Change(ctx, id, fn)
}

// Without quotes, spaces and backslashes, the mount tool splits the options at the
// same commas as readOnly.
var mountOption = regexp.MustCompile(`^[A-Za-z0-9_.:-]+(=[A-Za-z0-9_.:-]+)?$`)

// readOnly returns the one mode for the format, the check and the mount. One mount
// flag can hold several options. It rejects every option that is not a plain name or
// name=value, "ro" together with "rw", where the last one would win, and values such
// as "ro=vfs", which keep the filesystem writable.
func readOnly(req *csi.NodeStageVolumeRequest) (bool, error) {
	var ro, rw bool
	for _, flag := range req.VolumeCapability.GetMount().GetMountFlags() {
		for _, option := range strings.Split(flag, ",") {
			if !mountOption.MatchString(option) {
				// The option can be a secret, and the error can end up in an event.
				return false, status.Error(codes.InvalidArgument, "a mount option is not a plain name or name=value")
			}
			ro = ro || option == "ro"
			rw = rw || option == "rw"
			if strings.HasPrefix(option, "ro=") || strings.HasPrefix(option, "rw=") {
				return false, status.Error(codes.InvalidArgument, "mount flags ro and rw take no value")
			}
		}
	}
	if ro && rw {
		return false, status.Error(codes.InvalidArgument, "mount flags ro and rw exclude each other")
	}
	return ro, nil
}

func (d *Driver) stageCrypt(
	ctx context.Context, vol *Volume, device, key string, readonly bool,
) (*firstUse, error) {
	first, err := d.initCrypt(ctx, vol, device, key, readonly)
	if err != nil {
		return nil, err
	}
	_, err = os.Stat(mapper(vol.Name))
	fresh := errors.Is(err, os.ErrNotExist)
	if err != nil && !fresh {
		return nil, err
	}
	if err := openCrypt(ctx, vol, device, key); err != nil {
		return nil, err
	}
	// The backend may round allocations up. Only expose the granted payload size.
	return first, resizeCrypt(ctx, vol.Name, key, vol.Status.Bytes, fresh)
}

func (d *Driver) mountData(
	ctx context.Context, vol *Volume, req *csi.NodeStageVolumeRequest, first *firstUse, readonly bool,
) error {
	if vol.Spec.Mode == "Filesystem" {
		return d.stageFS(ctx, vol, req, first, readonly)
	}
	path := filepath.Join(req.StagingTargetPath, "block")
	return bind(d.mount, mapper(vol.Name), path, true, false)
}

func (d *Driver) stageFS(
	ctx context.Context, vol *Volume, req *csi.NodeStageVolumeRequest, first *firstUse, readonly bool,
) error {
	path := req.StagingTargetPath
	ok, err := mounted(path)
	if err != nil {
		return err
	}
	if ok {
		return checkMount(vol.Name, path, false)
	}
	if err := d.startFS(vol, first, readonly); err != nil {
		return err
	}
	mode := "rw"
	if readonly {
		mode = "ro"
	}
	options := append([]string{"noatime"}, req.VolumeCapability.GetMount().MountFlags...)
	options = append(options, mode)
	if err := d.mount.Mount(mapper(vol.Name), path, vol.Spec.FS, options); err != nil {
		return err
	}
	if _, err := mount.NewResizeFs(d.mount.Exec).Resize(mapper(vol.Name), path); err != nil {
		return err
	}
	_, err = d.change(ctx, vol.Name, func(v *Volume) error {
		v.Status.FSInit = "ready"
		return nil
	})
	return err
}

// startFS leaves a filesystem of the recorded type on the mapper. Without a permit it
// never formats, so a lost signature goes to an operator.
func (d *Driver) startFS(vol *Volume, first *firstUse, readonly bool) error {
	format, err := d.mount.GetDiskFormat(mapper(vol.Name))
	if err != nil {
		return err
	}
	if format != "" && format != vol.Spec.FS {
		return status.Error(codes.FailedPrecondition, "decrypted device has a different filesystem")
	}
	if format != "" {
		if readonly {
			return nil
		}
		return d.repairFS(vol)
	}
	if first == nil {
		return status.Error(
			codes.FailedPrecondition,
			"no filesystem found on an initialized volume; refusing to reformat",
		)
	}
	return first.mkfs(d.mount.Exec)
}

// repairFS runs the check that FormatAndMount ran before it mounted a filesystem, but
// accepts only a clean or repaired one. The exit code of fsck is a bit mask: 1 and 2
// stand for repaired, 4 for errors left, higher bits for a check that did not work.
func (d *Driver) repairFS(vol *Volume) error {
	err := d.mount.Exec.Command("fsck", "-a", mapper(vol.Name)).Run()
	if err == nil {
		return nil
	}
	code := -1
	var exit utilexec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitStatus()
	}
	if code&^3 == 0 {
		return nil
	}
	if code > 0 && code&4 != 0 {
		return status.Error(codes.FailedPrecondition, "filesystem has errors that fsck cannot repair")
	}
	return fmt.Errorf("cannot check the filesystem: fsck failed: %w", err)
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

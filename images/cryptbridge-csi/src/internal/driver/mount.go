package driver

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/mount-utils"
)

func (d *Driver) loadPublish(ctx context.Context, req *csi.NodePublishVolumeRequest) (*Volume, error) {
	vol, err := d.nodeVolume(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	if err := matchCap(vol, req.VolumeCapability); err != nil {
		return nil, err
	}
	if vol.Status.Stage != "staged" || vol.Status.Path != req.StagingTargetPath {
		return nil, status.Error(codes.FailedPrecondition, "volume must be staged first")
	}
	return vol, nil
}

func (d *Driver) publish(vol *Volume, req *csi.NodePublishVolumeRequest) error {
	block := vol.Spec.Mode == "Block"
	source := req.StagingTargetPath
	if block {
		source = filepath.Join(source, "block")
	}
	if err := checkMount(vol.Name, source, block); err != nil {
		return err
	}
	if err := checkWriter(vol.Name, req); err != nil {
		return err
	}
	return bind(d.mount, source, req.TargetPath, block, req.Readonly)
}

func checkWriter(id string, req *csi.NodePublishVolumeRequest) error {
	if req.VolumeCapability.AccessMode.Mode != csi.VolumeCapability_AccessMode_SINGLE_NODE_SINGLE_WRITER {
		return nil
	}
	exists, err := mounted(req.TargetPath)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	return checkConsumers(id, req.StagingTargetPath)
}

func (d *Driver) unpublish(id, path string) error {
	ok, err := mounted(path)
	if err != nil {
		return err
	}
	if !ok {
		return unmount(d.mount, path)
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := checkMount(id, path, !st.IsDir()); err != nil {
		return err
	}
	return unmount(d.mount, path)
}

func (d *Driver) unmountStage(id, path string) error {
	fsMounted, err := mounted(path)
	if err != nil {
		return err
	}
	if fsMounted {
		if err := checkMount(id, path, false); err != nil {
			return err
		}
		return unmount(d.mount, path)
	}
	// A filesystem may contain a user file named "block". Only remove our device
	// staging file when it is outside a mounted filesystem and really is ours.
	if err := d.unmountBlock(id, filepath.Join(path, "block")); err != nil {
		return err
	}
	return unmount(d.mount, path)
}

func (d *Driver) unmountBlock(id, path string) error {
	ok, err := mounted(path)
	if err != nil {
		return err
	}
	if ok {
		if err := checkMount(id, path, true); err != nil {
			return err
		}
	}
	return unmount(d.mount, path)
}

func checkMount(id, path string, block bool) error {
	if block {
		return sameDevice(mapper(id), path)
	}
	major, minor, err := deviceID(mapper(id))
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return err
	}
	if unix.Major(uint64(st.Dev)) != major || unix.Minor(uint64(st.Dev)) != minor {
		return status.Error(codes.FailedPrecondition, "mount belongs to another device")
	}
	return nil
}

type mountSource struct {
	major, minor       uint32
	devMajor, devMinor uint32
	root               string
}

func mapperSource(id string) (*mountSource, error) {
	major, minor, err := deviceID(mapper(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	path, err := filepath.EvalSymlinks(mapper(id))
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return nil, err
	}
	return &mountSource{
		major: major, minor: minor,
		devMajor: unix.Major(uint64(st.Dev)), devMinor: unix.Minor(uint64(st.Dev)),
		root: "/" + filepath.Base(path),
	}, nil
}

// Inspect kernel mounts instead of an in-memory target count, including device bind mounts.
func checkConsumers(id, stage string) error {
	source, err := mapperSource(id)
	if err != nil {
		return err
	}
	if source == nil {
		return nil
	}
	list, err := mount.ParseMountInfo("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	return source.checkMounts(list, stage)
}

func (s *mountSource) checkMounts(list []mount.MountInfo, stage string) error {
	for _, entry := range list {
		if entry.MountPoint == stage || entry.MountPoint == filepath.Join(stage, "block") {
			continue
		}
		fs := entry.Major == int(s.major) && entry.Minor == int(s.minor)
		block := entry.Major == int(s.devMajor) && entry.Minor == int(s.devMinor) && entry.Root == s.root
		// /dev mounts expose the device node but are not workload bind mounts.
		if !fs && (!block || entry.Root == "/") {
			continue
		}
		return status.Error(codes.FailedPrecondition, "volume still has published mounts")
	}
	return nil
}

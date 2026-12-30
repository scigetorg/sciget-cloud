// Modified by SciGet Contributors from upstream commit c0b3e12c: the deletion intent is in
// the spec.

package driver

import (
	"crypto/sha256"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var idPattern = regexp.MustCompile(`^cb-[a-f0-9]{32}$`)

func volumeID(name string) string { return fmt.Sprintf("cb-%x", sha256.Sum256([]byte(name)))[:35] }

func checkID(id string) error {
	if !idPattern.MatchString(id) {
		return status.Error(codes.InvalidArgument, "invalid volume ID")
	}
	return nil
}

func createSpec(req *csi.CreateVolumeRequest) (VolumeSpec, error) {
	if req.Name == "" {
		return VolumeSpec{}, status.Error(codes.InvalidArgument, "name is required")
	}
	if req.VolumeContentSource != nil {
		return VolumeSpec{}, status.Error(codes.InvalidArgument, "snapshots and clones are unsupported")
	}
	if err := checkTopology(req.AccessibilityRequirements); err != nil {
		return VolumeSpec{}, err
	}
	mode, fs, err := checkCaps(req.VolumeCapabilities)
	if err != nil {
		return VolumeSpec{}, err
	}
	size, err := volumeSize(req.CapacityRange, fs)
	if err != nil {
		return VolumeSpec{}, err
	}
	base := req.Parameters["baseStorageClass"]
	if base == "" {
		return VolumeSpec{}, status.Error(codes.InvalidArgument, "baseStorageClass is required")
	}
	return VolumeSpec{Name: req.Name, BaseClass: base, Mode: mode, FS: fs, Bytes: size}, nil
}

func matchVolume(vol *Volume, spec VolumeSpec, cap *csi.CapacityRange) error {
	if vol.Spec.Deleting || !vol.DeletionTimestamp.IsZero() {
		return status.Error(codes.Aborted, "volume is deleting")
	}
	have := vol.Spec
	if have.Name != spec.Name || have.BaseClass != spec.BaseClass ||
		have.Mode != spec.Mode || have.FS != spec.FS ||
		have.Bytes < cap.GetRequiredBytes() ||
		cap.GetLimitBytes() > 0 && have.Bytes > cap.GetLimitBytes() {
		return status.Error(codes.AlreadyExists, "name exists with incompatible parameters or capacity")
	}
	return nil
}

func checkExpand(vol *Volume, req *csi.ControllerExpandVolumeRequest) (int64, error) {
	if req.VolumeCapability != nil {
		if err := matchCap(vol, req.VolumeCapability); err != nil {
			return 0, err
		}
	}
	size, err := volumeSize(req.CapacityRange, vol.Spec.FS)
	if err != nil {
		return 0, err
	}
	if vol.Spec.Deleting {
		return 0, status.Error(codes.FailedPrecondition, "volume is deleting")
	}
	if req.CapacityRange.GetLimitBytes() > 0 && vol.Spec.Bytes > req.CapacityRange.GetLimitBytes() {
		return 0, status.Error(codes.OutOfRange, "volume cannot shrink")
	}
	return size, nil
}

func checkCap(cap *csi.VolumeCapability) (string, string, error) {
	if cap == nil || cap.AccessMode == nil {
		return "", "", status.Error(codes.InvalidArgument, "volume capability and access mode are required")
	}
	switch cap.AccessMode.Mode {
	case csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER,
		csi.VolumeCapability_AccessMode_SINGLE_NODE_SINGLE_WRITER,
		csi.VolumeCapability_AccessMode_SINGLE_NODE_MULTI_WRITER:
	default:
		return "", "", status.Error(codes.InvalidArgument, "only single-node writer access is supported")
	}
	if cap.GetBlock() != nil {
		return "Block", "", nil
	}
	fs := cap.GetMount()
	if fs == nil {
		return "", "", status.Error(codes.InvalidArgument, "mount or block capability is required")
	}
	kind := fs.FsType
	if kind == "" {
		kind = "ext4"
	}
	if kind != "ext4" && kind != "xfs" {
		return "", "", status.Error(codes.InvalidArgument, "filesystem must be ext4 or xfs")
	}
	for _, flag := range fs.MountFlags {
		for _, part := range strings.Split(flag, ",") {
			if part == "bind" || part == "rbind" || part == "remount" ||
				strings.Contains(part, "=") && strings.HasPrefix(part, "loop") {
				return "", "", status.Error(codes.InvalidArgument, "unsafe mount flag")
			}
		}
	}
	return "Filesystem", kind, nil
}

func checkCaps(caps []*csi.VolumeCapability) (string, string, error) {
	if len(caps) == 0 {
		return "", "", status.Error(codes.InvalidArgument, "volume capabilities are required")
	}
	mode, fs, err := checkCap(caps[0])
	if err != nil {
		return "", "", err
	}
	for _, cap := range caps[1:] {
		m, f, err := checkCap(cap)
		if err != nil {
			return "", "", err
		}
		if m != mode || f != fs {
			return "", "", status.Error(codes.InvalidArgument, "conflicting capabilities")
		}
	}
	return mode, fs, nil
}

func volumeSize(cap *csi.CapacityRange, fs string) (int64, error) {
	min := int64(4096)
	if fs == "ext4" {
		min = 32 * 1024 * 1024
	}
	if fs == "xfs" {
		min = 300 * 1024 * 1024
	}
	required, limit := cap.GetRequiredBytes(), cap.GetLimitBytes()
	if required < 0 || limit < 0 || limit > 0 && limit < required {
		return 0, status.Error(codes.InvalidArgument, "invalid capacity range")
	}
	size := required
	if size == 0 {
		size = 1024 * 1024 * 1024
		if limit > 0 && limit < size {
			size = limit / 4096 * 4096
		}
	}
	if size < min {
		size = min
	}
	if size > math.MaxInt64-HeaderBytes-4096 {
		return 0, status.Error(codes.OutOfRange, "capacity too large")
	}
	size = (size + 4095) / 4096 * 4096
	if limit > 0 && size > limit {
		return 0, status.Error(codes.OutOfRange, "capacity limit cannot satisfy the request")
	}
	return size, nil
}

func checkPath(path, root string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return status.Error(codes.InvalidArgument, "an absolute, clean path is required")
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return status.Error(codes.InvalidArgument, "path is outside the configured kubelet root")
	}
	return nil
}

func matchCap(vol *Volume, cap *csi.VolumeCapability) error {
	mode, fs, err := checkCap(cap)
	if err != nil {
		return err
	}
	if mode != vol.Spec.Mode || fs != vol.Spec.FS {
		return status.Error(codes.FailedPrecondition, "capability differs from the provisioned volume")
	}
	return nil
}

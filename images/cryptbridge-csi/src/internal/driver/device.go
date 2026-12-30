// Modified by SciGet Contributors from upstream commit c0b3e12c: the first format
// needs a backing device that reads as zeros and a passphrase of minimum strength.

package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/mount-utils"
	utilexec "k8s.io/utils/exec"
)

func newMounter() *mount.SafeFormatAndMount {
	return mount.NewSafeFormatAndMount(mount.New(""), utilexec.New())
}

// run deliberately excludes stdin and command output from errors.
func run(ctx context.Context, input, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("%s failed (exit %d)", name, exit.ExitCode())
		}
		return nil, fmt.Errorf("cannot execute %s", name)
	}
	return out, nil
}

func deviceID(path string) (uint32, uint32, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, 0, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return 0, 0, fmt.Errorf("%s is not a block device", path)
	}
	return unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev)), nil
}

func sameDevice(a, b string) error {
	am, an, err := deviceID(a)
	if err != nil {
		return err
	}
	bm, bn, err := deviceID(b)
	if err != nil {
		return err
	}
	if am != bm || an != bn {
		return status.Error(codes.FailedPrecondition, "block device identity differs")
	}
	return nil
}

func deviceSize(ctx context.Context, path string) (int64, error) {
	out, err := run(ctx, "", "blockdev", "--getsize64", path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
}

func mapper(id string) string { return filepath.Join("/dev/mapper", id) }

func (d *Driver) initCrypt(ctx context.Context, vol *Volume, device, key string) error {
	format, err := d.mount.GetDiskFormat(device)
	if err != nil {
		return err
	}
	if format == "crypto_LUKS" {
		return checkHeader(ctx, device, vol.Spec.UUID)
	}
	if format != "" {
		return status.Error(codes.FailedPrecondition, "backing device contains an unexpected signature")
	}
	if vol.Status.Init != "" {
		return status.Error(
			codes.FailedPrecondition,
			"LUKS initialization is incomplete; refusing to reformat",
		)
	}
	if err := checkStrength(key); err != nil {
		return err
	}
	_, err = d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.Init != "" {
			return status.Error(codes.Aborted, "initialization state changed")
		}
		if err := checkUnused(ctx, device, 0); err != nil {
			return err
		}
		v.Status.Init = "started"
		return nil
	})
	if err != nil {
		return err
	}
	_, err = run(ctx, key, "cryptsetup", "luksFormat", "--batch-mode", "--type=luks2",
		"--cipher=aes-xts-plain64", "--key-size=512", "--offset=32768", "--sector-size=4096",
		"--pbkdf=argon2id", "--pbkdf-memory=65536", "--pbkdf-parallel=1", "--iter-time=1000",
		"--uuid="+vol.Spec.UUID, "--key-file=-", device)
	if err != nil {
		return err
	}
	return checkHeader(ctx, device, vol.Spec.UUID)
}

// checkStrength rejects what cannot be a generated 128-bit key, which takes at
// least 32 characters as hex. It must never prevent unlocking a volume.
func checkStrength(key string) error {
	key = strings.TrimSpace(key)
	distinct := map[rune]bool{}
	for _, char := range key {
		distinct[char] = true
	}
	if len(key) < 32 || len(distinct) < 8 {
		return status.Error(codes.InvalidArgument, "passphrase is too weak to initialize a volume")
	}
	return nil
}

// checkUnused is the evidence for a first format: the LUKS area and as much of the
// payload read as zeros. The record is no evidence, since a restored control plane
// can hold an older one than the disk. Direct reads avoid stale cached zeros,
// because dm-crypt writes past the page cache of the backing device.
func checkUnused(ctx context.Context, device string, from int64) error {
	file, err := os.OpenFile(device, os.O_RDONLY|unix.O_DIRECT, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	// Direct reads need an aligned buffer.
	buf, err := unix.Mmap(-1, 0, 1<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return err
	}
	defer unix.Munmap(buf)
	for at := from; at < 2*HeaderBytes; at += int64(len(buf)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := file.ReadAt(buf, at)
		if bytes.Count(buf[:n], []byte{0}) != n {
			return status.Error(
				codes.FailedPrecondition,
				"backing device is not empty; refusing to format a volume that may hold data",
			)
		}
		// A small volume may end inside the range, but not before it.
		if errors.Is(err, io.EOF) && at+int64(n) > from {
			return nil
		}
		if err != nil {
			return fmt.Errorf("cannot confirm that the backing device is empty: %w", err)
		}
	}
	return nil
}

func checkHeader(ctx context.Context, device, uuid string) error {
	out, err := run(ctx, "", "cryptsetup", "luksUUID", device)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != uuid {
		return status.Error(codes.FailedPrecondition, "LUKS UUID differs from the volume record")
	}
	out, err = run(ctx, "", "cryptsetup", "luksDump", "--dump-json-metadata", device)
	if err != nil {
		return err
	}
	var header struct {
		Segments map[string]struct {
			Offset     string `json:"offset"`
			Encryption string `json:"encryption"`
		} `json:"segments"`
	}
	if err := json.Unmarshal(out, &header); err != nil {
		return err
	}
	segment, ok := header.Segments["0"]
	if !ok || len(header.Segments) != 1 || segment.Offset != strconv.FormatInt(HeaderBytes, 10) ||
		segment.Encryption != "aes-xts-plain64" {
		return status.Error(codes.FailedPrecondition, "unexpected LUKS layout")
	}
	return nil
}

func openCrypt(ctx context.Context, vol *Volume, device, key string) error {
	// Validate the supplied key even when a mapping survived a plugin restart.
	if _, err := run(ctx, key, "cryptsetup", "open", "--test-passphrase", "--key-file=-", device); err != nil {
		return status.Error(codes.PermissionDenied, "cannot unlock the volume with the supplied passphrase")
	}
	if _, err := os.Stat(mapper(vol.Name)); err == nil {
		return checkMapper(vol, device)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, err := run(ctx, key, "cryptsetup", "open", "--type=luks2", "--key-file=-", device, vol.Name)
	if err != nil {
		return err
	}
	return checkMapper(vol, device)
}

func checkMapper(vol *Volume, device string) error {
	dir, err := mapperDir(vol)
	if err != nil {
		return err
	}
	baseMajor, baseMinor, err := deviceID(device)
	if err != nil {
		return err
	}
	slaves, err := os.ReadDir(filepath.Join(dir, "slaves"))
	if err != nil {
		return err
	}
	if len(slaves) != 1 {
		return status.Error(codes.FailedPrecondition, "mapper has unexpected backing devices")
	}
	dev, err := os.ReadFile(filepath.Join(dir, "slaves", slaves[0].Name(), "dev"))
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(dev)) != fmt.Sprintf("%d:%d", baseMajor, baseMinor) {
		return status.Error(codes.FailedPrecondition, "mapper refers to another backing device")
	}
	return nil
}

func mapperDir(vol *Volume) (string, error) {
	major, minor, err := deviceID(mapper(vol.Name))
	if err != nil {
		return "", err
	}
	dir := fmt.Sprintf("/sys/dev/block/%d:%d", major, minor)
	uuid, err := os.ReadFile(filepath.Join(dir, "dm", "uuid"))
	if err != nil {
		return "", err
	}
	expected := "CRYPT-LUKS2-" + strings.ReplaceAll(vol.Spec.UUID, "-", "") + "-" + vol.Name
	if strings.TrimSpace(string(uuid)) != expected {
		return "", status.Error(codes.FailedPrecondition, "mapper LUKS identity differs")
	}
	return dir, nil
}

func resizeCrypt(ctx context.Context, id, key string, size int64, shrink bool) error {
	current, err := deviceSize(ctx, mapper(id))
	if err != nil {
		return err
	}
	if current > size && !shrink {
		return status.Error(codes.FailedPrecondition, "refusing to shrink an existing mapper")
	}
	if current == size {
		return nil
	}
	_, err = run(
		ctx,
		key,
		"cryptsetup",
		"resize",
		"--key-file=-",
		"--size="+strconv.FormatInt(size/512, 10),
		id,
	)
	return err
}

func closeCrypt(ctx context.Context, id string) error {
	if _, err := os.Stat(mapper(id)); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	_, err := run(ctx, "", "cryptsetup", "close", id)
	return err
}

func mounted(path string) (bool, error) {
	list, err := mount.ParseMountInfo("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	for _, entry := range list {
		if entry.MountPoint == path {
			return true, nil
		}
	}
	return false, nil
}

func bind(mounter mount.Interface, source, target string, block, readonly bool) error {
	ok, err := mounted(target)
	if err != nil {
		return err
	}
	if ok {
		if err := checkSource(source, target, block); err != nil {
			return err
		}
		return checkReadonly(target, readonly)
	}
	if err := makeTarget(target, block); err != nil {
		return err
	}
	if err := mounter.Mount(source, target, "", []string{"bind"}); err != nil {
		return err
	}
	if readonly {
		return mounter.Mount(source, target, "", []string{"bind", "remount", "ro"})
	}
	return nil
}

func checkSource(source, target string, block bool) error {
	if block {
		return sameDevice(source, target)
	}
	a, err := os.Stat(source)
	if err != nil {
		return err
	}
	b, err := os.Stat(target)
	if err != nil {
		return err
	}
	if !os.SameFile(a, b) {
		return status.Error(codes.AlreadyExists, "target is mounted from a different source")
	}
	return nil
}

func checkReadonly(path string, readonly bool) error {
	list, err := mount.ParseMountInfo("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	for _, entry := range list {
		if entry.MountPoint != path {
			continue
		}
		ro := false
		for _, opt := range entry.MountOptions {
			if opt == "ro" {
				ro = true
			}
		}
		if ro != readonly {
			return status.Error(codes.AlreadyExists, "target has different read-only mode")
		}
		return nil
	}
	return status.Error(codes.FailedPrecondition, "target is not mounted")
}

func makeTarget(path string, block bool) error {
	if !block {
		return os.MkdirAll(path, 0750)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return file.Close()
}

func unmount(mounter mount.Interface, path string) error {
	ok, err := mounted(path)
	if err != nil {
		return err
	}
	if ok {
		if err := mounter.Unmount(path); err != nil {
			return err
		}
	}
	err = os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func writeJSON(path string, data any) error {
	bytes, err := json.Marshal(data)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(bytes); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

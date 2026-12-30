// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	utilexec "k8s.io/utils/exec"
)

// firstUse permits the formats of one volume. Only authorizeFormat creates one,
// luksFormat and mkfs are its methods, and no other file may format or create one.
// It lives as long as the stage call that created it, so a retry has none.
type firstUse struct {
	vol    *Volume
	device string
	size   int64
}

// authorizeFormat is the only way to a format. It returns a permit only if
//   - the staging is read-write,
//   - the passphrase has the minimum strength,
//   - every byte of the backing device was read and is zero,
//   - neither the device nor its recorded size changed meanwhile,
//   - the device is still the recorded backing volume after that, and
//   - this call committed the record from "never initialized" to "started".
//
// luksFormat therefore destroys nothing while the size stays the same. mkfs needs no
// evidence of its own: it only runs on the LUKS volume that this permit created, whose
// new key reads no old data.
func (d *Driver) authorizeFormat(
	ctx context.Context, vol *Volume, device, key string, readonly bool,
) (*firstUse, error) {
	if readonly {
		return nil, status.Error(codes.FailedPrecondition, "refusing to format for a read-only mount")
	}
	if err := checkStrength(key); err != nil {
		return nil, err
	}
	if vol.Spec.Bytes != vol.Status.Bytes {
		return nil, status.Error(codes.Unavailable, "backing expansion is pending; refusing to format")
	}
	size, err := checkEmpty(vol, device)
	if err != nil {
		return nil, err
	}
	// The kubelet's deadline does not apply here. Bound the request of verifyDevice too.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err = d.change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.Init != "" || v.Status.FSInit != "" {
			return status.Error(codes.Aborted, "initialization state changed")
		}
		// Reading the device can take minutes.
		if v.UID != vol.UID || v.Status.Node != vol.Status.Node || v.Status.Epoch != vol.Status.Epoch ||
			v.Status.Detaching || v.Spec.Deleting {
			return status.Error(codes.Aborted, "attachment changed")
		}
		// The sizes were equal before, so this also refuses an expansion that has begun.
		if v.Spec.Bytes != vol.Spec.Bytes || v.Status.Bytes != vol.Status.Bytes {
			return status.Error(codes.Aborted, "volume size changed")
		}
		if _, err := d.verifyDevice(ctx, v); err != nil {
			return err
		}
		v.Status.Init = "started"
		if v.Spec.Mode == "Filesystem" {
			v.Status.FSInit = "started"
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &firstUse{vol: vol, device: device, size: size}, nil
}

// checkSize refuses if the device no longer ends where checkEmpty stopped reading.
// It narrows the time in which an expansion goes unnoticed, but cannot close it.
func (f *firstUse) checkSize() error {
	file, err := os.Open(f.device)
	if err != nil {
		return err
	}
	defer file.Close()
	size, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if size != f.size {
		return status.Error(codes.Aborted, "backing device changed its size; refusing to format")
	}
	return nil
}

func (f *firstUse) luksFormat(ctx context.Context, key string) error {
	if err := f.checkSize(); err != nil {
		return err
	}
	_, err := run(ctx, key, "cryptsetup", "luksFormat", "--batch-mode", "--type=luks2",
		"--cipher=aes-xts-plain64", "--key-size=512", "--offset=32768", "--sector-size=4096",
		"--pbkdf=argon2id", "--pbkdf-memory=65536", "--pbkdf-parallel=1", "--iter-time=1000",
		"--uuid="+f.vol.Spec.UUID, "--key-file=-", f.device)
	return err
}

// mkfs has no force flag, so that it also refuses a device that is in use or
// carries a signature.
func (f *firstUse) mkfs(exec utilexec.Interface) error {
	if err := f.checkSize(); err != nil {
		return err
	}
	args := []string{mapper(f.vol.Name)}
	if f.vol.Spec.FS == "ext4" {
		args = []string{"-m0", mapper(f.vol.Name)}
	}
	if err := exec.Command("mkfs."+f.vol.Spec.FS, args...).Run(); err != nil {
		return fmt.Errorf("mkfs.%s failed: %w", f.vol.Spec.FS, err)
	}
	return nil
}

// checkStrength rejects what cannot be a generated 128-bit key, which takes at
// least 32 characters as hex. It must never prevent unlocking a volume.
func checkStrength(key string) error {
	key = strings.TrimSpace(key)
	distinct := map[rune]bool{}
	for _, char := range key {
		distinct[char] = true
	}
	if utf8.RuneCountInString(key) < 32 || len(distinct) < 8 {
		return status.Error(codes.InvalidArgument, "passphrase is too weak to initialize a volume")
	}
	return nil
}

// checkEmpty reads the whole backing device and returns its size. A sample is not
// enough: data can follow any range that reads as zeros. The record is no evidence
// either, since a restored control plane can hold an older one than the disk. Direct
// reads avoid stale cached zeros, because dm-crypt writes past the page cache of the
// device.
func checkEmpty(vol *Volume, device string) (int64, error) {
	file, err := os.OpenFile(device, os.O_RDONLY|unix.O_DIRECT, 0)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	size, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	if vol.Status.Bytes <= 0 || size < vol.Status.Bytes+HeaderBytes {
		return 0, status.Error(codes.FailedPrecondition, "backing device is smaller than its record; refusing to format")
	}
	// Direct reads need an aligned buffer.
	buf, err := unix.Mmap(-1, 0, 4<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return 0, err
	}
	defer unix.Munmap(buf)
	slog.Info("reading the whole backing device before its first format", "volume", vol.Name, "bytes", size)
	if err := readZeros(file, size, buf); err != nil {
		return 0, err
	}
	// An expansion can add blocks that were not read.
	end, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	if end != size {
		return 0, status.Error(codes.Aborted, "backing device changed its size; refusing to format")
	}
	return size, nil
}

// readZeros succeeds only if it read every one of the size bytes and all are zero.
func readZeros(device io.ReaderAt, size int64, buf []byte) error {
	for at := int64(0); at < size; at += int64(len(buf)) {
		buf = buf[:min(int64(len(buf)), size-at)]
		n, err := device.ReadAt(buf, at)
		if err != nil || n != len(buf) {
			return status.Errorf(codes.FailedPrecondition,
				"cannot confirm that the backing device is empty: read %d of %d bytes at %d: %v", n, len(buf), at, err)
		}
		if bytes.Count(buf, []byte{0}) != n {
			return status.Error(codes.FailedPrecondition,
				"backing device is not empty; refusing to format a volume that may hold data")
		}
	}
	return nil
}

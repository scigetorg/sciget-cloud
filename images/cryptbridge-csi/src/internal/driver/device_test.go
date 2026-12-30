// Modified by SciGet Contributors from upstream commit c0b3e12c: initCrypt takes the
// read-only mode and returns a permit, and the record states the size of the disk.

package driver

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/mount-utils"
)

func TestBindOwnership(t *testing.T) {
	mounter := mount.NewFakeMounter(nil)
	err := bind(mounter, t.TempDir(), "/proc", false, false)
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("accepted an existing mount from another source: %v", err)
	}
	if len(mounter.GetLog()) != 0 {
		t.Fatal("modified a mount owned by another source")
	}
}

// This opt-in test creates only its own sparse file and loop device.
func TestDeviceLUKS(t *testing.T) {
	if os.Getenv("CRYPTBRIDGE_DEVICE_TEST") != "1" {
		t.Skip("requires isolated privileged Linux environment")
	}
	d, _ := fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	file, err := os.Create(filepath.Join(t.TempDir(), "disk"))
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(128 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}
	file.Close()
	out, err := run(ctx, "", "losetup", "--find", "--show", file.Name())
	if err != nil {
		t.Fatal(err)
	}
	device := strings.TrimSpace(string(out))
	t.Cleanup(func() { _, _ = run(context.Background(), "", "losetup", "--detach", device) })
	t.Run("export identity", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "device")
		if err := bind(d.mount, device, path, true, false); err != nil {
			t.Fatal(err)
		}
		defer unmount(d.mount, path)
		major, minor, err := deviceID(device)
		if err != nil {
			t.Fatal(err)
		}
		export := Export{Major: major, Minor: minor}
		if err := writeJSON(filepath.Join(root, "ready.json"), export); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckExport(root); err != nil {
			t.Fatal(err)
		}
		export.Minor++
		if err := writeJSON(filepath.Join(root, "ready.json"), export); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckExport(root); err == nil {
			t.Fatal("accepted stale export device identity")
		}
	})
	resp, err := d.CreateVolume(ctx, createReq("device-test", ""))
	if err != nil {
		t.Fatal(err)
	}
	vol, _ := d.store.Change(ctx, resp.Volume.VolumeId, func(v *Volume) error {
		v.Spec.Bytes, v.Status.Bytes = 64*1024*1024, 64*1024*1024
		return nil
	})
	key := "test-only-randomish-key-never-use-for-real-data"
	if _, err := d.initCrypt(ctx, vol, device, key, false); err != nil {
		t.Fatal(err)
	}
	if err := openCrypt(ctx, vol, device, "wrong"); err == nil {
		t.Fatal("accepted incorrect key")
	}
	if err := openCrypt(ctx, vol, device, key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeCrypt(context.Background(), vol.Name) })
	if err := resizeCrypt(ctx, vol.Name, key, 64*1024*1024, true); err != nil {
		t.Fatal(err)
	}
	size, err := deviceSize(ctx, mapper(vol.Name))
	if err != nil || size != 64*1024*1024 {
		t.Fatalf("unexpected mapped capacity %d: %v", size, err)
	}
	if err := resizeCrypt(ctx, vol.Name, key, 96*1024*1024, false); err != nil {
		t.Fatal(err)
	}
	if err := resizeCrypt(ctx, vol.Name, key, 64*1024*1024, false); err == nil {
		t.Fatal("accepted shrink of an existing mapping")
	}
	other := *vol
	other.Spec.UUID = "00000000-0000-0000-0000-000000000000"
	if err := checkMapper(&other, device); err == nil {
		t.Fatal("accepted a mapper from another LUKS volume")
	}
	if err := checkHeader(ctx, device, "wrong-uuid"); err == nil {
		t.Fatal("accepted wrong UUID")
	}
	if err := closeCrypt(ctx, vol.Name); err != nil {
		t.Fatal(err)
	}
	vol, _ = d.store.Get(ctx, vol.Name)
	if _, err := d.initCrypt(ctx, vol, device, key, false); err != nil {
		t.Fatal("retry failed:", err)
	}
	// Only this test's disposable loop device is overwritten here.
	if _, err := run(ctx, "", "mkfs.ext4", "-F", device); err != nil {
		t.Fatal(err)
	}
	if _, err := d.initCrypt(ctx, vol, device, key, false); err == nil {
		t.Fatal("accepted a backing device with a filesystem")
	}
	if _, err := run(ctx, "", "wipefs", "--all", device); err != nil {
		t.Fatal(err)
	}
	if _, err := d.initCrypt(ctx, vol, device, key, false); err == nil {
		t.Fatal("reformatted a volume with an incomplete initialization marker")
	}
}

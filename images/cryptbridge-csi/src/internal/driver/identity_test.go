// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	cinder   = "cinder.csi.openstack.org"
	cinderA  = "0f6a3b1c-9d2e-4c58-8a77-1b2c3d4e5f60"
	cinderB  = "0f6a3b1c-9d2e-4c58-9a77-1b2c3d4e5f60" // Differs in the 20th character.
	cinderA2 = "0f6a3b1c-9d2e-4c58-8a77-ffffffffffff" // Differs after the 20th.
)

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		write := func() error { return os.WriteFile(path, []byte(data), 0600) }
		if filepath.Base(path) == "driver" {
			write = func() error { return os.Symlink("../../bus/drivers/"+data, path) }
		}
		if err := write(); err != nil {
			t.Fatal(err)
		}
	}
}

// A regular file stands in for the device. Its device number is 0:0.
func TestBackingIdentity(t *testing.T) {
	const host = "hostpath.csi.k8s.io"
	page := func(serial string) string {
		return "\x00\x80\x00" + string(rune(len(serial))) + serial
	}
	const serial, vpd, loop = "dev/block/0:0/serial", "dev/block/0:0/device/vpd_pg80", "dev/block/0:0/loop/backing_file"
	const vda, vdb = "block/vda/serial", "block/vdb/serial"
	const sda, bus, virtio = "block/sda/device/vpd_pg80", "dev/block/0:0/device/driver", "virtio_blk"
	cases := []struct {
		name, driver, handle string
		files                map[string]string
		unverified           []string
		want                 string // Part of the refusal. Empty if accepted.
	}{
		{name: "virtio-blk", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:20] + "\n", bus: virtio, vda: cinderA[:20] + "\n", vdb: cinderB[:20] + "\n"}},
		{name: "virtio-scsi", driver: cinder, handle: cinderA, files: map[string]string{vpd: page(cinderA)}},
		{name: "another volume", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderB[:20], vda: cinderB[:20]}, want: "not the recorded"},
		{name: "another SCSI volume", driver: cinder, handle: cinderA,
			files: map[string]string{vpd: page(cinderA2)}, want: "not the recorded"},
		{name: "two disks with the same start", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:20], bus: virtio, vda: cinderA[:20], vdb: cinderA2[:20]}, want: "2 disks"},
		{name: "same start on a SCSI disk", driver: cinder, handle: cinderA2,
			files: map[string]string{serial: cinderA[:20], bus: virtio, vda: cinderA[:20], sda: page(cinderA2)}, want: "2 disks"},
		{name: "other SCSI disk", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:20], bus: virtio, vda: cinderA[:20], sda: page(cinderB)}},
		{name: "disk with both numbers counts once", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:20], bus: virtio, vda: cinderA[:20],
				sda: page(cinderB), "block/sda/serial": cinderA[:20]}},
		{name: "unreadable SCSI page of another disk", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:20], bus: virtio, vda: cinderA[:20], sda: "\x00"}, want: "invalid SCSI"},
		{name: "cut serial on another bus", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:20], bus: "sd", vda: cinderA[:20]}, want: "not a virtio-blk disk"},
		{name: "cut serial on an unknown bus", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:20], vda: cinderA[:20]}, want: "not a virtio-blk disk"},
		{name: "disk that no scan shows", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:20], bus: virtio, vdb: cinderB[:20]}, want: "0 disks"},
		{name: "whole ID in serial", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA, vda: cinderA}, want: "not the recorded"},
		{name: "cut ID in the SCSI page", driver: cinder, handle: cinderA,
			files: map[string]string{vpd: page(cinderA[:20])}, want: "not the recorded"},
		{name: "shorter prefix", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:19], vda: cinderA[:19]}, want: "not the recorded"},
		{name: "empty serial", driver: cinder, handle: cinderA,
			files: map[string]string{serial: "\n", vda: "\n"}, want: "does not report"},
		{name: "damaged SCSI page", driver: cinder, handle: cinderA,
			files: map[string]string{vpd: "\x00\x80\x00\x40" + cinderA}, want: "invalid SCSI"},
		{name: "right serial, wrong page", driver: cinder, handle: cinderA,
			files: map[string]string{serial: cinderA[:20], vda: cinderA[:20], vpd: page(cinderB)}, want: "not the recorded"},
		{name: "no serial", driver: cinder, handle: cinderA, want: "does not report"},
		{name: "handle is no UUID", driver: cinder, handle: "disk", files: map[string]string{serial: "disk"}, want: "not a Cinder"},
		{name: "handle in capitals", driver: cinder, handle: strings.ToUpper(cinderA),
			files: map[string]string{vpd: page(strings.ToUpper(cinderA))}, want: "not a Cinder"},
		{name: "handle with more text", driver: cinder, handle: cinderA + "\n",
			files: map[string]string{vpd: page(cinderA)}, want: "not a Cinder"},
		{name: "loop file", driver: host, handle: cinderA, files: map[string]string{loop: "/csi-data-dir/" + cinderA + "\n"}},
		{name: "another loop file", driver: host, handle: cinderA,
			files: map[string]string{loop: "/csi-data-dir/" + cinderB}, want: "not the recorded"},
		{name: "same name in another directory", driver: host, handle: cinderA,
			files: map[string]string{loop: "/other/" + cinderA}, want: "not the recorded"},
		{name: "deleted loop file", driver: host, handle: cinderA,
			files: map[string]string{loop: "/csi-data-dir/" + cinderA + " (deleted)"}, want: "not the recorded"},
		{name: "unknown driver", driver: "base.csi.test", handle: cinderA, want: "cannot verify"},
		{name: "unknown driver, allowed", driver: "base.csi.test", handle: cinderA, unverified: []string{"base.csi.test"}},
		{name: "another driver allowed", driver: cinder, handle: cinderA,
			unverified: []string{"base.csi.test"}, want: "does not report"},
		{name: "nothing recorded", unverified: []string{""}, want: "older driver"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sysfs := t.TempDir()
			writeFiles(t, sysfs, tc.files)
			file, err := os.Create(filepath.Join(t.TempDir(), "device"))
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			d := &Driver{cfg: Config{Unverified: tc.unverified}, sysfs: sysfs}
			vol := &Volume{Status: VolumeStatus{Driver: tc.driver, Handle: tc.handle}}
			err = d.checkHeld(vol, &Export{}, file)
			if tc.want == "" && err != nil || tc.want != "" &&
				(status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v; want %q", err, tc.want)
			}
		})
	}
}

// attachedDisk returns an attached volume of the Cinder driver that is not staged. The
// disk reports the given serial number.
func attachedDisk(t *testing.T, serial string) *disk {
	t.Helper()
	k := newDisk(t)
	k.cfg.Kubelet, k.sysfs = k.dir, t.TempDir()
	writeFiles(t, k.sysfs, map[string]string{
		"dev/block/0:0/serial": serial, "dev/block/0:0/device/driver": "virtio_blk", "block/vda/serial": serial,
	})
	k.tool("blockdev", `exec stat -L -c %s "$2"`)
	vol, err := k.store.Change(context.Background(), k.vol.Name, func(v *Volume) error {
		v.Status.Driver, v.Status.Handle, v.Status.Stage = cinder, cinderA, ""
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	k.vol = vol
	k.checkExport = func(string) (*Export, error) {
		return &Export{Volume: vol.Name, VolumeUID: string(vol.UID), PVCUID: vol.Status.PVCUID,
			PodUID: vol.Status.HelperUID, Node: vol.Status.Node, Epoch: vol.Status.Epoch}, nil
	}
	return k
}

func TestStageChecksIdentity(t *testing.T) {
	stage := func(k *disk) error {
		req := k.request()
		req.VolumeId, req.Secrets = k.vol.Name, map[string]string{"passphrase": testKey}
		req.PublishContext = map[string]string{"epoch": strconv.FormatInt(k.vol.Status.Epoch, 10)}
		_, err := k.NodeStageVolume(context.Background(), req)
		return err
	}
	k := attachedDisk(t, cinderB[:20])
	if err := stage(k); err == nil || !strings.Contains(err.Error(), "not the recorded backing volume") {
		t.Fatalf("staged another disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(k.dir, "log")); !os.IsNotExist(err) {
		t.Fatal("ran a tool on another disk")
	}
	if after := k.record(); after.Status != k.vol.Status {
		t.Fatalf("the refusal changed the record: %+v", after.Status)
	}
	// There is no mapper in this test, so the call fails later.
	k = attachedDisk(t, cinderA[:20])
	if err := stage(k); err == nil || strings.Contains(err.Error(), "not the recorded backing volume") {
		t.Fatalf("got %v", err)
	}
	if k.calls("cryptsetup luksFormat") != 1 {
		t.Fatal("refused the recorded disk")
	}
	if k.calls("blkid") == 0 || k.calls(fmt.Sprintf("blkid -p -s TYPE -s PTTYPE -o export /proc/%d/fd/", os.Getpid())) == 0 {
		t.Fatal("the tools do not get the held device")
	}
}

func TestExpandChecksIdentity(t *testing.T) {
	expand := func(k *disk) error {
		path := filepath.Join(k.dir, "stage")
		_, err := k.store.Change(context.Background(), k.vol.Name, func(v *Volume) error {
			v.Status.Stage, v.Status.Path = "staged", path
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = k.NodeExpandVolume(context.Background(), &csi.NodeExpandVolumeRequest{
			VolumeId: k.vol.Name, VolumePath: path, Secrets: map[string]string{"passphrase": testKey},
			CapacityRange: &csi.CapacityRange{RequiredBytes: k.vol.Status.Bytes},
		})
		return err
	}
	k := attachedDisk(t, cinderB[:20])
	if err := expand(k); err == nil || !strings.Contains(err.Error(), "not the recorded backing volume") {
		t.Fatalf("expanded another disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(k.dir, "log")); !os.IsNotExist(err) {
		t.Fatal("ran a tool on another disk")
	}
	k = attachedDisk(t, cinderA[:20])
	if err := expand(k); err == nil || strings.Contains(err.Error(), "not the recorded backing volume") {
		t.Fatalf("got %v", err)
	}
	if k.calls("cryptsetup") == 0 {
		t.Fatal("refused the recorded disk")
	}
}

// This opt-in test shows what heldPath relies on: while a descriptor is open, the
// number of a removed device goes to no other disk. See TestDeviceLUKS.
func TestDevicePin(t *testing.T) {
	if os.Getenv("CRYPTBRIDGE_DEVICE_TEST") != "1" {
		t.Skip("requires isolated privileged Linux environment")
	}
	ctx := context.Background()
	image := func(name string) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, 4<<20); err != nil {
			t.Fatal(err)
		}
		return path
	}
	losetup := func(args ...string) (string, error) {
		out, err := run(ctx, "", "losetup", args...)
		return strings.TrimSpace(string(out)), err
	}
	first, second := image("first"), image("second")
	device, err := losetup("--find", "--show", first)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = losetup("--detach", device) })
	held, err := os.Open(device)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	read := func() string {
		file, err := os.Open(heldPath(held))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		buf := make([]byte, 5)
		if _, err := file.Read(buf); err != nil {
			t.Fatal(err)
		}
		return string(buf)
	}

	if _, err := losetup("--detach", device); err != nil {
		t.Fatal(err)
	}
	if _, err := losetup(device, second); err == nil {
		t.Fatal("the number of a held device went to another disk")
	}
	if got := read(); got != "first" {
		t.Fatalf("the held device shows %q", got)
	}
	held.Close()
	// Without the descriptor, the same number is free. The kernel detaches it with the
	// last close, which another process such as udev can delay.
	for try := 0; ; try++ {
		if _, err = losetup(device, second); err == nil || try == 50 {
			break
		}
		_, _ = run(ctx, "", "sleep", "0.1")
	}
	if err != nil {
		t.Fatalf("the device stays busy without the descriptor, so this test shows nothing: %v", err)
	}
}

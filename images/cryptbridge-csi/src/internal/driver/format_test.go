// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/mount-utils"
)

const testKey = "test-only-randomish-key-never-use-for-real-data"

// disk stands in for a node with one attached volume: the backing device is a
// sparse file, and the host tools are scripts that record how they were called.
type disk struct {
	*Driver
	t    *testing.T
	vol  *Volume
	dir  string
	path string
	fake *mount.FakeMounter
}

func newDisk(t *testing.T, probes ...string) *disk {
	t.Helper()
	d, _, vol := helperFixture(t)
	k := &disk{Driver: d, t: t, vol: vol, dir: t.TempDir(), fake: mount.NewFakeMounter(nil)}
	d.mount.Interface = k.fake
	k.probes(probes...)
	k.tool("blkid", `[ -e "$dir/formatted" ] && kind=ext4 || kind=none
if [ -s "$dir/probes" ]; then read -r kind < "$dir/probes"; sed -i 1d "$dir/probes"; fi
[ "$kind" = none ] && exit 2
echo "TYPE=$kind"`)
	k.tool("mkfs.ext4", `: > "$dir/formatted"`)
	k.tool("fsck", "")
	k.tool("resize2fs", "")
	k.tool("cryptsetup", fmt.Sprintf(`case "$1" in
luksUUID) echo %s ;;
luksDump) echo '{"segments":{"0":{"offset":"%d","encryption":"aes-xts-plain64"}}}' ;;
esac`, vol.Spec.UUID, HeaderBytes))
	t.Setenv("PATH", k.dir+":"+os.Getenv("PATH"))

	k.path = filepath.Join(d.exportPath(vol), "device")
	if err := os.MkdirAll(filepath.Dir(k.path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k.path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	k.resize(4 * HeaderBytes)
	return k
}

func (k *disk) tool(name, script string) {
	k.t.Helper()
	script = fmt.Sprintf("#!/bin/sh\ndir=%s\necho \"%s $*\" >> \"$dir/log\"\n%s\n", k.dir, name, script)
	if err := os.WriteFile(filepath.Join(k.dir, name), []byte(script), 0700); err != nil {
		k.t.Fatal(err)
	}
}

// probes overrides what the next blkid calls find. "none" is exit code 2.
// After that, blkid finds a filesystem if mkfs made one.
func (k *disk) probes(kinds ...string) {
	k.t.Helper()
	var data string
	for _, kind := range kinds {
		data += kind + "\n"
	}
	if err := os.WriteFile(filepath.Join(k.dir, "probes"), []byte(data), 0600); err != nil {
		k.t.Fatal(err)
	}
}

func (k *disk) write(offset int64) {
	k.t.Helper()
	file, err := os.OpenFile(k.path, os.O_WRONLY, 0)
	if err != nil {
		k.t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteAt([]byte{1}, offset); err != nil {
		k.t.Fatal(err)
	}
}

func (k *disk) resize(size int64) {
	k.t.Helper()
	if err := os.Truncate(k.path, size); err != nil {
		k.t.Fatal(err)
	}
}

func (k *disk) remove() {
	k.t.Helper()
	if err := os.Remove(k.path); err != nil {
		k.t.Fatal(err)
	}
}

func (k *disk) set(init, fsInit string) {
	k.t.Helper()
	vol, err := k.store.Change(context.Background(), k.vol.Name, func(v *Volume) error {
		v.Status.Init, v.Status.FSInit = init, fsInit
		return nil
	})
	if err != nil {
		k.t.Fatal(err)
	}
	k.vol = vol
}

// stage mounts the filesystem from the current record, as a kubelet retry does.
func (k *disk) stage(flags ...string) error {
	k.t.Helper()
	vol := k.record()
	cap := capability("ext4")
	cap.GetMount().MountFlags = flags
	return k.stageFS(context.Background(), vol, &csi.NodeStageVolumeRequest{
		StagingTargetPath: filepath.Join(k.dir, "stage"), VolumeCapability: cap,
	})
}

func (k *disk) record() *Volume {
	k.t.Helper()
	vol, err := k.store.Get(context.Background(), k.vol.Name)
	if err != nil {
		k.t.Fatal(err)
	}
	return vol
}

func (k *disk) calls(prefix string) int {
	k.t.Helper()
	data, err := os.ReadFile(filepath.Join(k.dir, "log"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		k.t.Fatal(err)
	}
	return bytes.Count(append([]byte("\n"), data...), []byte("\n"+prefix))
}

func TestFirstUseFormatsOnce(t *testing.T) {
	k := newDisk(t)
	if err := k.stage(); err != nil {
		t.Fatal(err)
	}
	if k.calls("mkfs") != 1 || len(k.fake.MountPoints) != 1 || k.record().Status.FSInit != "ready" {
		t.Fatalf("first use: %d mkfs, mounts %v, fsInit %q",
			k.calls("mkfs"), k.fake.MountPoints, k.record().Status.FSInit)
	}
}

// The first probe finds the filesystem, every later one misses it.
func TestDisagreeingProbesNeverFormat(t *testing.T) {
	for _, state := range []string{"ready", "started", ""} {
		t.Run("fsInit="+state, func(t *testing.T) {
			k := newDisk(t, "ext4", "none", "none")
			k.set("ready", state)
			if err := k.stage(); err != nil {
				t.Fatal(err)
			}
			if k.calls("mkfs") != 0 {
				t.Fatal("reformatted an existing filesystem")
			}
			if len(k.fake.MountPoints) != 1 || k.fake.MountPoints[0].Type != "ext4" {
				t.Fatalf("existing filesystem is not mounted: %v", k.fake.MountPoints)
			}
		})
	}
}

func TestInterruptedInitNeverFormatsAgain(t *testing.T) {
	k := newDisk(t)
	k.tool("mkfs.ext4", "exit 1")
	if err := k.stage(); err == nil {
		t.Fatal("a failed mkfs staged the volume")
	}
	k.tool("mkfs.ext4", "")
	for _, probes := range [][]string{{"none", "none", "none"}, {"ext4", "none", "none"}} {
		k.probes(probes...)
		_ = k.stage()
	}
	if got := k.calls("mkfs"); got != 1 {
		t.Fatalf("mkfs ran %d times; want only the interrupted one", got)
	}
}

// lostReply commits an update and then reports that it failed.
type lostReply struct{ dynamic.ResourceInterface }

func (l lostReply) Update(
	ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string,
) (*unstructured.Unstructured, error) {
	if _, err := l.ResourceInterface.Update(ctx, obj, opts, sub...); err != nil {
		return nil, err
	}
	return nil, errors.New("connection lost")
}

func TestUnconfirmedTransitionNeverFormats(t *testing.T) {
	k := newDisk(t)
	api := k.store.api
	k.store.api = lostReply{api}
	if err := k.stage(); err == nil {
		t.Fatal("staged without a confirmed transition")
	}
	k.store.api = api
	if err := k.stage(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("retry after an unconfirmed transition: %v", err)
	}
	if k.calls("mkfs") != 0 {
		t.Fatal("formatted without a confirmed transition")
	}
}

func TestReadOnlyNeverFormats(t *testing.T) {
	for _, flag := range []string{"ro", "nodev,ro"} {
		t.Run(flag, func(t *testing.T) {
			k := newDisk(t)
			if err := k.stage(flag); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("read-only first use: %v", err)
			}
			if k.calls("mkfs") != 0 || k.record().Status.FSInit != "" {
				t.Fatal("a read-only request used up or ran the first format")
			}
		})
	}
}

func TestDamagedFilesystemIsNotMounted(t *testing.T) {
	k := newDisk(t, "ext4", "ext4", "ext4")
	k.set("ready", "ready")
	k.tool("fsck", "exit 4")
	if err := k.stage(); err == nil || len(k.fake.MountPoints) != 0 {
		t.Fatalf("mounted a filesystem that fsck cannot repair: %v", err)
	}
}

// A control-plane restore can bring back a record that is older than the disk.
// blkid finds nothing in these cases, so only the disk can prevent the format.
func TestRestoredRecordNeverFormats(t *testing.T) {
	luks := func(k *disk) error { return k.initCrypt(context.Background(), k.record(), k.path, testKey) }
	mkfs := func(k *disk) error { return k.stage() }
	cases := []struct {
		name   string
		init   string
		format func(*disk) error
		damage func(*disk)
	}{
		{"LUKS header", "", luks, func(k *disk) { k.write(0) }},
		{"LUKS keyslots", "", luks, func(k *disk) { k.write(HeaderBytes - 1) }},
		{"payload behind a lost header", "", luks, func(k *disk) { k.write(HeaderBytes) }},
		{"end of the checked range", "", luks, func(k *disk) { k.write(2*HeaderBytes - 1) }},
		{"unreadable backing device", "", luks, func(k *disk) { k.remove() }},
		{"filesystem", "ready", mkfs, func(k *disk) { k.write(HeaderBytes) }},
		{"end of the checked filesystem", "ready", mkfs, func(k *disk) { k.write(2*HeaderBytes - 1) }},
		{"unreadable filesystem", "ready", mkfs, func(k *disk) { k.remove() }},
		{"no payload to check", "ready", mkfs, func(k *disk) { k.resize(HeaderBytes) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := newDisk(t)
			k.set(tc.init, "")
			tc.damage(k)
			before := k.record().Status
			if err := tc.format(k); err == nil {
				t.Fatal("formatted a disk that may hold data")
			}
			if k.calls("mkfs") != 0 || k.calls("cryptsetup luksFormat") != 0 {
				t.Fatal("ran a format on a disk that may hold data")
			}
			if k.record().Status != before {
				t.Fatal("a refused format changed the volume record")
			}
		})
	}
	t.Run("smallest empty disk", func(t *testing.T) {
		k := newDisk(t)
		k.resize(HeaderBytes + 4096)
		if err := luks(k); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("empty disk", func(t *testing.T) {
		k := newDisk(t)
		if err := luks(k); err != nil {
			t.Fatal(err)
		}
		// The header that luksFormat wrote must not block the filesystem.
		k.write(0)
		if err := mkfs(k); err != nil {
			t.Fatal(err)
		}
		if k.calls("cryptsetup luksFormat") != 1 || k.calls("mkfs") != 1 {
			t.Fatal("did not initialize an empty disk exactly once")
		}
	})
}

func TestWeakPassphraseNeverInitializes(t *testing.T) {
	for name, key := range map[string]string{
		"short":        testKey[:31],
		"padded":       testKey[:31] + "\n \n",
		"one repeated": strings.Repeat("a", 64),
	} {
		t.Run(name, func(t *testing.T) {
			k := newDisk(t)
			err := k.initCrypt(context.Background(), k.record(), k.path, key)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("weak passphrase: %v; want %v", err, codes.InvalidArgument)
			}
			if strings.Contains(err.Error(), strings.TrimSpace(key)) {
				t.Fatal("error contains the passphrase")
			}
			if k.calls("cryptsetup luksFormat") != 0 || k.record().Status.Init != "" {
				t.Fatal("a weak passphrase started the initialization")
			}
			k.probes("crypto_LUKS")
			k.set("ready", "ready")
			if err := k.initCrypt(context.Background(), k.record(), k.path, key); err != nil {
				t.Fatalf("existing volume rejected its passphrase: %v", err)
			}
		})
	}
	t.Run("shortest accepted", func(t *testing.T) {
		k := newDisk(t)
		if err := k.initCrypt(context.Background(), k.record(), k.path, "0123456789abcdef0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestFailedToolHidesPassphrase(t *testing.T) {
	k := newDisk(t)
	k.tool("cryptsetup", "cat; cat >&2; exit 1")
	err := k.initCrypt(context.Background(), k.record(), k.path, testKey)
	if err == nil || strings.Contains(err.Error(), testKey) {
		t.Fatalf("unexpected luksFormat error: %v", err)
	}
	if k.calls("cryptsetup luksFormat") != 1 || k.calls("cryptsetup") != 1 {
		t.Fatal("luksFormat did not run exactly once")
	}
	log, err := os.ReadFile(filepath.Join(k.dir, "log"))
	if err != nil || bytes.Contains(log, []byte(testKey)) {
		t.Fatal("the passphrase is in a command line")
	}
}

// This opt-in test uses real tools on its own sparse file and loop device. See
// TestDeviceLUKS for the requirements.
func TestDeviceFormat(t *testing.T) {
	if os.Getenv("CRYPTBRIDGE_DEVICE_TEST") != "1" {
		t.Skip("requires isolated privileged Linux environment")
	}
	for _, fs := range []string{"ext4", "xfs"} {
		t.Run(fs, func(t *testing.T) {
			d, _, vol := helperFixture(t)
			ctx := context.Background()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			record := func(init, fsInit string) {
				t.Helper()
				var err error
				vol, err = d.store.Change(ctx, vol.Name, func(v *Volume) error {
					v.Spec.FS, v.Status.Init, v.Status.FSInit = fs, init, fsInit
					return nil
				})
				must(err)
			}
			record("", "")
			image, stage := filepath.Join(t.TempDir(), "disk"), filepath.Join(t.TempDir(), "stage")
			must(os.WriteFile(image, nil, 0600))
			must(os.Truncate(image, 512<<20))
			out, err := run(ctx, "", "losetup", "--find", "--show", image)
			must(err)
			device := strings.TrimSpace(string(out))
			export := filepath.Join(d.exportPath(vol), "device")
			t.Cleanup(func() {
				_ = unmount(d.mount, stage)
				_ = closeCrypt(ctx, vol.Name)
				_, _ = run(ctx, "", "losetup", "--detach", device)
			})
			must(os.MkdirAll(filepath.Dir(export), 0700))
			must(os.Symlink(device, export))
			open := func() error {
				if err := d.initCrypt(ctx, vol, export, testKey); err != nil {
					return err
				}
				return openCrypt(ctx, vol, export, testKey)
			}
			mount := func() error {
				must(os.MkdirAll(stage, 0700))
				return d.stageFS(ctx, vol, &csi.NodeStageVolumeRequest{
					StagingTargetPath: stage, VolumeCapability: capability(fs),
				})
			}
			closeAll := func() {
				t.Helper()
				must(unmount(d.mount, stage))
				must(closeCrypt(ctx, vol.Name))
			}
			sum := func() string {
				t.Helper()
				out, err := run(ctx, "", "sha256sum", device)
				must(err)
				return string(out)
			}

			must(open())
			must(mount())
			must(os.WriteFile(filepath.Join(stage, "marker"), []byte(fs), 0600))
			closeAll()

			// An older record over an intact disk mounts the data.
			record("", "")
			must(open())
			must(mount())
			if data, err := os.ReadFile(filepath.Join(stage, "marker")); err != nil || string(data) != fs {
				t.Fatalf("data is gone: %q, %v", data, err)
			}
			must(unmount(d.mount, stage))

			// The filesystem signature is lost, behind an intact LUKS header.
			_, err = run(ctx, "", "wipefs", "--all", mapper(vol.Name))
			must(err)
			record("ready", "")
			before := sum()
			if err := mount(); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("lost filesystem signature: %v", err)
			}
			must(closeCrypt(ctx, vol.Name))

			// The LUKS header is lost too.
			if sum() != before {
				t.Fatal("refusing mkfs changed the disk")
			}
			_, err = run(ctx, "", "dd", "if=/dev/zero", "of="+device, "bs=1M", "count=16", "conv=fsync")
			must(err)
			record("", "")
			before = sum()
			if err := open(); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("lost LUKS header: %v", err)
			}
			if sum() != before {
				t.Fatal("refusing luksFormat changed the disk")
			}
		})
	}
}

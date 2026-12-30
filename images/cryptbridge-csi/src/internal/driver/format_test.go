// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/mount-utils"
)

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
	if err := os.Truncate(k.path, 4*HeaderBytes); err != nil {
		t.Fatal(err)
	}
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

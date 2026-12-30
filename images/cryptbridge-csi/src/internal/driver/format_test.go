// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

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
	k.tool("blkid", `case "$*" in */dev/mapper/*) made=mkfs is=ext4 ;; *) made=luks is=crypto_LUKS ;; esac
[ -e "$dir/$made" ] && kind=$is || kind=none
if [ -s "$dir/probes" ]; then read -r kind < "$dir/probes"; sed -i 1d "$dir/probes"; fi
[ "$kind" = none ] && exit 2
echo "TYPE=$kind"`)
	k.tool("mkfs.ext4", `: > "$dir/mkfs"`)
	k.tool("fsck", "")
	k.tool("resize2fs", "")
	k.tool("cryptsetup", fmt.Sprintf(`case "$1" in
luksFormat) : > "$dir/luks" ;;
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
	k.vol = setBytes(t, d.store, vol.Name, 3*HeaderBytes, 3*HeaderBytes)
	return k
}

// setBytes changes the size in the spec and in the status, which are separate requests.
func setBytes(t *testing.T, store *Store, id string, spec, status int64) *Volume {
	t.Helper()
	ctx := context.Background()
	if _, err := store.ChangeSpec(ctx, id, func(v *Volume) error { v.Spec.Bytes = spec; return nil }); err != nil {
		t.Fatal(err)
	}
	vol, err := store.Change(ctx, id, func(v *Volume) error { v.Status.Bytes = status; return nil })
	if err != nil {
		t.Fatal(err)
	}
	return vol
}

// readHook runs a function when the driver starts to read the backing device, after
// it took the size.
type readHook struct {
	slog.Handler
	run func()
}

func (h readHook) Handle(_ context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "reading the whole backing device") {
		h.run()
	}
	return nil
}

func duringRead(t *testing.T, run func()) {
	t.Helper()
	logger, out, flags := slog.Default(), log.Writer(), log.Flags()
	ran := false
	slog.SetDefault(slog.New(readHook{slog.NewTextHandler(io.Discard, nil), func() { ran = true; run() }}))
	t.Cleanup(func() {
		slog.SetDefault(logger)
		log.SetOutput(out)
		log.SetFlags(flags)
		if !ran {
			t.Error("the driver did not read the device, so this test shows nothing")
		}
	})
}

func (k *disk) tool(name, script string) {
	k.t.Helper()
	script = fmt.Sprintf("#!/bin/sh\ndir=%s\necho \"%s $*\" >> \"$dir/log\"\n%s\n", k.dir, name, script)
	if err := os.WriteFile(filepath.Join(k.dir, name), []byte(script), 0700); err != nil {
		k.t.Fatal(err)
	}
}

// probes overrides what the next blkid calls find. "none" is exit code 2.
// After that, blkid finds what luksFormat and mkfs made.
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

func (k *disk) request(flags ...string) *csi.NodeStageVolumeRequest {
	cap := capability("ext4")
	cap.GetMount().MountFlags = flags
	return &csi.NodeStageVolumeRequest{
		StagingTargetPath: filepath.Join(k.dir, "stage"), VolumeCapability: cap,
	}
}

func (k *disk) init(key string) (*firstUse, error) {
	k.t.Helper()
	return k.initCrypt(context.Background(), k.record(), k.path, key, false)
}

// stage does what mountStage does from the current record, except for the mapper,
// which only a real device has. TestDeviceFormat covers mountStage.
func (k *disk) stage(flags ...string) error {
	k.t.Helper()
	ctx, req := context.Background(), k.request(flags...)
	readonly, err := readOnly(req)
	if err != nil {
		return err
	}
	first, err := k.initCrypt(ctx, k.record(), k.path, testKey, readonly)
	if err != nil {
		return err
	}
	return k.stageFS(ctx, k.record(), req, first, readonly)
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
	for range 2 {
		if err := k.stage(); err != nil {
			t.Fatal(err)
		}
	}
	if k.calls("cryptsetup luksFormat") != 1 || k.calls("mkfs") != 1 || k.record().Status.FSInit != "ready" {
		t.Fatalf("first use: %d luksFormat, %d mkfs, fsInit %q",
			k.calls("cryptsetup luksFormat"), k.calls("mkfs"), k.record().Status.FSInit)
	}
	if len(k.fake.MountPoints) == 0 || k.fake.MountPoints[0].Type != "ext4" {
		t.Fatalf("new filesystem is not mounted: %v", k.fake.MountPoints)
	}
}

// This is a tripwire for the obvious regression, not a proof that every formatting
// command is behind authorizeFormat. A review of the callers of format.go is the proof.
func TestOnlyTheGateFormats(t *testing.T) {
	format := regexp.MustCompile("[\"`](luksFormat|mkfs)|\\.FormatAndMount|firstUse\\{|new\\(firstUse\\)")
	for _, code := range []string{
		`run(ctx, key, "cryptsetup", "luksFormat", device)`,
		"exec.Command(`mkfs.ext4`, device)",
		`exec.Command("mkfs."+fs, device)`,
		`d.mount.FormatAndMount(device, path, fs, nil)`,
		`d.mount.FormatAndMountSensitive(device, path, fs, nil, nil)`,
		`first := &firstUse{vol: vol}`,
		`first := new(firstUse)`,
	} {
		if !format.MatchString(code) {
			t.Errorf("does not notice %s", code)
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		uses := format.FindAllString(string(data), -1)
		if gate := name == "format.go"; gate != (len(uses) != 0) {
			t.Errorf("only format.go may format; %s has %v", name, uses)
		}
	}
}

// The first probe finds the filesystem, every later one misses it.
func TestDisagreeingProbesNeverFormat(t *testing.T) {
	for _, state := range []string{"ready", "started", ""} {
		t.Run("fsInit="+state, func(t *testing.T) {
			k := newDisk(t, "crypto_LUKS", "ext4", "none", "none")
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
	for _, tool := range []string{"cryptsetup", "mkfs.ext4"} {
		t.Run(tool, func(t *testing.T) {
			k := newDisk(t)
			work, err := os.ReadFile(filepath.Join(k.dir, tool))
			if err != nil {
				t.Fatal(err)
			}
			k.tool(tool, "exit 1")
			if err := k.stage(); err == nil {
				t.Fatal("a failed format staged the volume")
			}
			if err := os.WriteFile(filepath.Join(k.dir, tool), work, 0700); err != nil {
				t.Fatal(err)
			}
			luks, mkfs := k.calls("cryptsetup luksFormat"), k.calls("mkfs")
			for _, probes := range [][]string{{}, {"none", "none"}, {"crypto_LUKS", "none"}, {"crypto_LUKS", "ext4", "none"}} {
				k.probes(probes...)
				_ = k.stage()
			}
			if k.calls("cryptsetup luksFormat") != luks || k.calls("mkfs") != mkfs {
				t.Fatal("formatted again after an interrupted format")
			}
		})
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

// boundedAPI rejects a request that could hang forever.
type boundedAPI struct{ dynamic.ResourceInterface }

func bounded(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > time.Minute {
		return errors.New("request without a deadline")
	}
	return nil
}

func (b boundedAPI) Get(
	ctx context.Context, name string, opts metav1.GetOptions, sub ...string,
) (*unstructured.Unstructured, error) {
	if err := bounded(ctx); err != nil {
		return nil, err
	}
	return b.ResourceInterface.Get(ctx, name, opts, sub...)
}

func (b boundedAPI) Update(
	ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string,
) (*unstructured.Unstructured, error) {
	if err := bounded(ctx); err != nil {
		return nil, err
	}
	return b.ResourceInterface.Update(ctx, obj, opts, sub...)
}

// mountStage ignores the kubelet's deadline, but a stalled API server must not hold
// the volume lock. TestDeviceFormat covers the last change of mountStage.
func TestStagingBoundsItsRequests(t *testing.T) {
	k := newDisk(t)
	vol, req, ctx := k.record(), k.request(), context.Background()
	k.store.api = boundedAPI{k.store.api}
	first, err := k.initCrypt(ctx, vol, k.path, testKey, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.stageFS(ctx, vol, req, first, false); err != nil {
		t.Fatal(err)
	}
}

// stalledAPI interrupts one request at its deadline. The API server can have stored
// the update anyway.
type stalledAPI struct {
	dynamic.ResourceInterface
	op     string
	skip   *int
	stored bool
	err    error
}

func stall(api dynamic.ResourceInterface, op string, skip int, stored bool) dynamic.ResourceInterface {
	return stalledAPI{api, op, &skip, stored, context.DeadlineExceeded}
}

func (s stalledAPI) now(op string) bool {
	if op != s.op {
		return false
	}
	*s.skip--
	return *s.skip == -1
}

func (s stalledAPI) Get(
	ctx context.Context, name string, opts metav1.GetOptions, sub ...string,
) (*unstructured.Unstructured, error) {
	if s.now("get") {
		return nil, fmt.Errorf("get: %w", s.err)
	}
	return s.ResourceInterface.Get(ctx, name, opts, sub...)
}

func (s stalledAPI) Update(
	ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string,
) (*unstructured.Unstructured, error) {
	if !s.now("update") {
		return s.ResourceInterface.Update(ctx, obj, opts, sub...)
	}
	if s.stored {
		if _, err := s.ResourceInterface.Update(ctx, obj, opts, sub...); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("update: %w", s.err)
}

var stalls = []struct {
	name, op string
	stored   bool
}{{"get", "get", false}, {"update lost", "update", false}, {"reply lost", "update", true}}

func TestInterruptedChangeIsAnError(t *testing.T) {
	for _, tc := range stalls {
		for _, cause := range []error{context.DeadlineExceeded, context.Canceled} {
			t.Run(tc.name+" "+cause.Error(), func(t *testing.T) {
				k := newDisk(t)
				skip := 0
				k.store.api = stalledAPI{k.store.api, tc.op, &skip, tc.stored, cause}
				vol, err := k.store.Change(context.Background(), k.vol.Name, func(v *Volume) error { return nil })
				if vol != nil || err == nil {
					t.Fatalf("unconfirmed change: %v, %v", vol, err)
				}
			})
		}
	}
}

// The deadline of the change to "started" expires.
func TestInterruptedTransitionNeverFormats(t *testing.T) {
	for _, tc := range stalls {
		t.Run(tc.name, func(t *testing.T) {
			k := newDisk(t)
			vol, api := k.record(), k.store.api
			k.store.api = stall(api, tc.op, 0, tc.stored)
			first, err := k.initCrypt(context.Background(), vol, k.path, testKey, false)
			if first != nil || err == nil {
				t.Errorf("permit without a confirmed transition: %v", err)
			}
			k.mustNotFormat()
			k.store.api = api
			err = k.stage()
			if tc.stored {
				if status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("retry after a stored transition: %v", err)
				}
				k.mustNotFormat()
			} else if err != nil {
				t.Fatalf("retry after a lost transition: %v", err)
			}
		})
	}
}

// The deadline of the change to fsInit "ready" expires. TestDeviceFormat covers the
// last change of mountStage.
func TestInterruptedMountIsRetried(t *testing.T) {
	for _, tc := range stalls {
		t.Run(tc.name, func(t *testing.T) {
			k := newDisk(t, "crypto_LUKS", "ext4", "ext4", "crypto_LUKS", "ext4", "ext4")
			k.set("ready", "ready")
			vol, req, api := k.record(), k.request(), k.store.api
			first, err := k.initCrypt(context.Background(), vol, k.path, testKey, false)
			if err != nil {
				t.Fatal(err)
			}
			k.store.api = stall(api, tc.op, 0, tc.stored)
			if err := k.stageFS(context.Background(), vol, req, first, false); err == nil {
				t.Error("staged without a confirmed change")
			}
			k.store.api = api
			if err := k.stage(); err != nil {
				t.Fatalf("retry: %v", err)
			}
			k.mustNotFormat()
			if len(k.fake.MountPoints) == 0 {
				t.Fatal("not mounted")
			}
		})
	}
}

func (k *disk) mustNotFormat() {
	k.t.Helper()
	if luks, mkfs := k.calls("cryptsetup luksFormat"), k.calls("mkfs"); luks+mkfs != 0 {
		k.t.Fatalf("ran %d luksFormat and %d mkfs", luks, mkfs)
	}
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
	k.mustNotFormat()
}

// The record changes while this call reads the disk.
func TestConcurrentFirstUse(t *testing.T) {
	for name, change := range map[string]func(*Volume){
		"init":        func(v *Volume) { v.Status.Init = "started" },
		"fsInit":      func(v *Volume) { v.Status.FSInit = "started" },
		"record":      func(v *Volume) { v.UID = "other" },
		"node":        func(v *Volume) { v.Status.Node = "node-b" },
		"epoch":       func(v *Volume) { v.Status.Epoch++ },
		"detaching":   func(v *Volume) { v.Status.Detaching = true },
		"helper lost": func(v *Volume) { v.Status.HelperLost = true },
	} {
		t.Run(name, func(t *testing.T) {
			k := newDisk(t)
			duringRead(t, func() {
				for _, write := range []func(context.Context, string, func(*Volume) error) (*Volume, error){
					k.store.ChangeSpec, k.store.Change,
				} {
					_, err := write(context.Background(), k.vol.Name, func(v *Volume) error { change(v); return nil })
					if err != nil {
						t.Error(err)
					}
				}
			})
			if first, err := k.init(testKey); first != nil || status.Code(err) != codes.Aborted {
				t.Fatalf("first use during a concurrent change: %v", err)
			}
			k.mustNotFormat()
		})
	}
}

// The backing volume or its recorded size changes while this call reads the disk.
func TestResizeDuringFirstUseNeverFormats(t *testing.T) {
	const size = 4 * HeaderBytes
	record := func(k *disk, spec, status int64) { setBytes(k.t, k.store, k.vol.Name, spec, status) }
	grow := func(k *disk) {
		k.resize(size + HeaderBytes)
		k.write(size + HeaderBytes - 1)
	}
	for name, change := range map[string]func(*disk){
		"device grows": grow,
		"device and record grow": func(k *disk) {
			grow(k)
			record(k, size, size)
		},
		"device shrinks":    func(k *disk) { k.resize(size - 4096) },
		"only record grows": func(k *disk) { record(k, size, size) },
		"expansion starts":  func(k *disk) { record(k, size, size-HeaderBytes) },
		"record shrinks":    func(k *disk) { record(k, size-HeaderBytes, size-2*HeaderBytes) },
	} {
		t.Run(name, func(t *testing.T) {
			k := newDisk(t)
			duringRead(t, func() { change(k) })
			err := k.stage()
			if code := status.Code(err); code != codes.Aborted && code != codes.FailedPrecondition {
				t.Fatalf("first use during a resize: %v", err)
			}
			k.mustNotFormat()
			if k.record().Status.Init != "" {
				t.Fatal("a resize used up the first format")
			}
		})
	}
	t.Run("expansion is pending", func(t *testing.T) {
		k := newDisk(t)
		record(k, size, size-HeaderBytes)
		if err := k.stage(); status.Code(err) != codes.Unavailable {
			t.Fatalf("first use with a pending expansion: %v", err)
		}
		k.mustNotFormat()
		record(k, size-HeaderBytes, size-HeaderBytes)
		if err := k.stage(); err != nil {
			t.Fatalf("first use after the expansion: %v", err)
		}
	})
}

// afterUpdate runs a function after each stored update.
type afterUpdate struct {
	dynamic.ResourceInterface
	run func()
}

func (a afterUpdate) Update(
	ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string,
) (*unstructured.Unstructured, error) {
	obj, err := a.ResourceInterface.Update(ctx, obj, opts, sub...)
	a.run()
	return obj, err
}

// The backing volume changes its size after the driver read it to the end.
// cryptsetup would erase signatures in the new blocks.
func TestResizeBeforeFormatIsRefused(t *testing.T) {
	const size = 4 * HeaderBytes
	for name, to := range map[string]int64{"grows": size + HeaderBytes, "shrinks": size - 4096} {
		t.Run(name+" before luksFormat", func(t *testing.T) {
			k := newDisk(t)
			k.store.api = afterUpdate{k.store.api, func() { k.resize(to) }}
			if err := k.stage(); status.Code(err) != codes.Aborted {
				t.Errorf("resize before luksFormat: %v", err)
			}
			k.mustNotFormat()
		})
		t.Run(name+" before mkfs", func(t *testing.T) {
			k := newDisk(t)
			first, err := k.init(testKey)
			if err != nil {
				t.Fatal(err)
			}
			k.resize(to)
			err = k.stageFS(context.Background(), k.record(), k.request(), first, false)
			if status.Code(err) != codes.Aborted || k.calls("mkfs") != 0 || len(k.fake.MountPoints) != 0 {
				t.Fatalf("resize before mkfs: %v, %d mkfs", err, k.calls("mkfs"))
			}
		})
	}
}

func TestReadOnlyNeverFormats(t *testing.T) {
	for _, flag := range []string{"ro", "nodev,ro"} {
		t.Run(flag, func(t *testing.T) {
			k := newDisk(t)
			before := k.record().Status
			err := k.mountStage(context.Background(), k.record(), k.request(flag), k.path, testKey, true)
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("read-only first use: %v", err)
			}
			k.mustNotFormat()
			if k.record().Status != before {
				t.Fatal("a read-only request used up the first format")
			}
			k.probes("crypto_LUKS")
			if _, err := k.initCrypt(context.Background(), k.record(), k.path, testKey, true); err != nil {
				t.Fatalf("read-only staging of an existing volume: %v", err)
			}
		})
	}
}

// With "ro,rw" the mount is writable, so the check must not be skipped.
func TestConflictingModesNeverMount(t *testing.T) {
	for _, flags := range [][]string{{"ro,rw"}, {"rw,ro"}, {"ro", "noexec,rw"}, {"rw", "ro"}, {"ro=vfs"}, {"rw=fs", "ro"}} {
		t.Run(strings.Join(flags, " "), func(t *testing.T) {
			k := newDisk(t, "crypto_LUKS", "ext4", "ext4")
			k.set("ready", "ready")
			k.tool("fsck", "exit 5")
			before := k.record().Status
			req := k.request(flags...)
			req.Secrets = map[string]string{"passphrase": testKey}
			for _, err := range []error{k.stage(flags...), k.Driver.stage(context.Background(), k.record(), req)} {
				if status.Code(err) != codes.InvalidArgument {
					t.Fatalf("conflicting modes: %v", err)
				}
			}
			if len(k.fake.MountPoints) != 0 || k.calls("resize2fs") != 0 || k.record().Status != before {
				t.Fatalf("started to stage: %v", k.fake.MountPoints)
			}
		})
	}
	for flag, checks := range map[string]int{"ro": 0, "rw": 1, "ro,ro": 0, "errors=remount-ro": 1} {
		t.Run(flag, func(t *testing.T) {
			k := newDisk(t, "crypto_LUKS", "ext4", "ext4")
			k.set("ready", "ready")
			if err := k.stage(flag); err != nil {
				t.Fatal(err)
			}
			mode := map[int]string{0: "ro", 1: "rw"}[checks]
			if k.calls("fsck") != checks || len(k.fake.MountPoints) != 1 ||
				!strings.HasSuffix(strings.Join(k.fake.MountPoints[0].Opts, ","), ","+mode) {
				t.Fatalf("%d checks, mounts %v", k.calls("fsck"), k.fake.MountPoints)
			}
		})
	}
}

// Quotes can hide a comma from the mount tool, so the driver would see a mode that
// the mount does not have. Only simple options are accepted.
func TestUnusualMountOptionsAreRejected(t *testing.T) {
	var message string
	for _, flags := range [][]string{
		{`comment="a,ro,rw,b"`}, {`comment="a,ro,b"`}, {`comment="a`, "ro"},
		{`context="system_u:object_r:container_file_t:s0"`}, {"comment='a'"}, {`comment=a\,ro`},
		{"nodev, ro"}, {" ro"}, {"ro\n"}, {"nodev\tro"}, {""}, {"nodev,"}, {",ro"}, {"nodev,,ro"},
		{"comment="}, {"=a"}, {"a=b=c"}, {"r\u00f6"}, {"ro\x00"}, {"password=not/a/real/one"},
	} {
		t.Run(fmt.Sprintf("%q", flags), func(t *testing.T) {
			k := newDisk(t, "crypto_LUKS", "ext4", "ext4")
			k.set("ready", "ready")
			before := k.record().Status
			req := k.request(flags...)
			req.Secrets = map[string]string{"passphrase": testKey}
			for _, err := range []error{k.stage(flags...), k.Driver.stage(context.Background(), k.record(), req)} {
				if status.Code(err) != codes.InvalidArgument {
					t.Errorf("unusual option: %v", err)
				}
				// The error can end up in a Kubernetes event, so it must not contain the
				// option, also not quoted. Then it is the same for every option.
				if message == "" {
					message = fmt.Sprint(err)
				}
				if text := strings.Join(flags, ","); fmt.Sprint(err) != message ||
					text != "" && strings.Contains(message, text) {
					t.Errorf("the error contains the option: %v", err)
				}
			}
			if len(k.fake.MountPoints) != 0 || k.calls("blkid")+k.calls("fsck") != 0 || k.record().Status != before {
				t.Errorf("touched the volume: %v", k.fake.MountPoints)
			}
		})
	}
	for _, flags := range [][]string{
		nil, {"defaults"}, {"nodev"}, {"nosuid", "noexec"}, {"nodev,nosuid,noexec"}, {"noatime"}, {"discard"},
		{"errors=remount-ro"}, {"data=ordered", "commit=30"}, {"rw", "rw"}, {"ro,ro"}, {"nodev,ro"},
		{"x-example.org_a:b=1"},
	} {
		t.Run("accepts "+strings.Join(flags, " "), func(t *testing.T) {
			k := newDisk(t, "crypto_LUKS", "ext4", "ext4")
			k.set("ready", "ready")
			if err := k.stage(flags...); err != nil {
				t.Fatal(err)
			}
			if len(k.fake.MountPoints) != 1 || !strings.Contains(
				strings.Join(k.fake.MountPoints[0].Opts, ","), strings.Join(append([]string{"noatime"}, flags...), ",")) {
				t.Fatalf("mounts: %v", k.fake.MountPoints)
			}
		})
	}
}

// The exit code of fsck is a bit mask.
func TestOnlyCheckedFilesystemIsMounted(t *testing.T) {
	cases := []struct {
		name, script string
		want         codes.Code
	}{
		{"clean", "exit 0", codes.OK},
		{"repaired", "exit 1", codes.OK},
		{"repaired, reboot advised", "exit 3", codes.OK},
		{"errors left", "exit 4", codes.FailedPrecondition},
		{"some repaired, errors left", "exit 5", codes.FailedPrecondition},
		{"errors left, check failed", "exit 12", codes.FailedPrecondition},
		{"check failed", "exit 8", codes.Unknown},
		{"usage", "exit 16", codes.Unknown},
		{"killed", "kill -9 $$", codes.Unknown},
		{"cannot start", "", codes.Unknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := newDisk(t, "crypto_LUKS", "ext4", "ext4")
			k.set("ready", "ready")
			k.tool("fsck", tc.script)
			if tc.script == "" {
				if err := os.WriteFile(filepath.Join(k.dir, "fsck"), []byte("#!/no/such/shell\n"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := k.stage(); status.Code(err) != tc.want {
				t.Fatalf("fsck: %v; want %v", err, tc.want)
			}
			if mounted := len(k.fake.MountPoints) == 1; mounted != (tc.want == codes.OK) {
				t.Fatalf("mounts: %v", k.fake.MountPoints)
			}
		})
	}
}

// A control-plane restore can bring back a record that is older than the disk.
// blkid finds nothing where the case says so. Only the disk can prevent the format.
func TestRestoredRecordNeverFormats(t *testing.T) {
	cases := []struct {
		name   string
		init   string
		probes []string
		damage func(*disk)
	}{
		{"LUKS header", "", nil, func(k *disk) { k.write(0) }},
		{"data behind a lost header", "", nil, func(k *disk) { k.write(HeaderBytes) }},
		{"data behind 32 MiB of zeros", "", nil, func(k *disk) { k.write(2 * HeaderBytes) }},
		{"data in the last byte", "", nil, func(k *disk) { k.write(4*HeaderBytes - 1) }},
		{"data beyond the recorded size", "", nil, func(k *disk) {
			k.resize(5 * HeaderBytes)
			k.write(5*HeaderBytes - 1)
		}},
		{"unreadable disk", "", nil, func(k *disk) { k.remove() }},
		{"disk shorter than its record", "", nil, func(k *disk) { k.resize(4*HeaderBytes - 4096) }},
		{"zeros behind an intact header", "started", []string{"crypto_LUKS", "none"}, func(k *disk) {
			k.write(0)
			k.write(3 * HeaderBytes)
		}},
		{"zeros behind an intact header, record empty", "", []string{"crypto_LUKS", "none"}, func(k *disk) {
			k.write(0)
			k.write(3 * HeaderBytes)
		}},
		{"nothing behind an intact header", "started", []string{"crypto_LUKS", "none"}, func(k *disk) { k.write(0) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := newDisk(t, tc.probes...)
			k.set(tc.init, "")
			tc.damage(k)
			before := k.record().Status
			if err := k.stage(); err == nil {
				t.Fatal("staged a disk that may hold data")
			}
			k.mustNotFormat()
			if k.record().Status != before {
				t.Fatal("a refused format changed the volume record")
			}
		})
	}
}

// shortReader has fewer zeros than its size promises.
type shortReader struct {
	*bytes.Reader
	err error
}

func (r shortReader) ReadAt(buf []byte, at int64) (int, error) {
	n, err := r.Reader.ReadAt(buf, at)
	if err != nil {
		err = r.err
	}
	return n, err
}

func TestShortReadIsNotEmpty(t *testing.T) {
	const chunk, size = 4096, 4 * 4096
	for _, failure := range []error{io.EOF, io.ErrUnexpectedEOF, nil} {
		for _, have := range []int{0, 1, chunk, size - chunk, size - 1} {
			r := shortReader{bytes.NewReader(make([]byte, have)), failure}
			if err := readZeros(r, size, make([]byte, chunk)); err == nil {
				t.Errorf("accepted %d of %d bytes, read error %v", have, size, failure)
			}
		}
	}
	for _, size := range []int64{size, size - 512} {
		if err := readZeros(bytes.NewReader(make([]byte, size)), size, make([]byte, chunk)); err != nil {
			t.Errorf("rejected %d zeros: %v", size, err)
		}
	}
}

func TestWeakPassphraseNeverInitializes(t *testing.T) {
	for name, key := range map[string]string{
		"short":        testKey[:31],
		"padded":       testKey[:31] + "\n \n",
		"one repeated": strings.Repeat("a", 64),
		"multibyte":    "\U0001F600\U0001F601\U0001F602\U0001F603\U0001F604\U0001F605\U0001F606\U0001F607",
	} {
		t.Run(name, func(t *testing.T) {
			k := newDisk(t)
			_, err := k.init(key)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("weak passphrase: %v; want %v", err, codes.InvalidArgument)
			}
			if strings.Contains(err.Error(), strings.TrimSpace(key)) {
				t.Fatal("error contains the passphrase")
			}
			k.mustNotFormat()
			if k.record().Status.Init != "" {
				t.Fatal("a weak passphrase started the initialization")
			}
			k.probes("crypto_LUKS")
			k.set("ready", "ready")
			if _, err := k.init(key); err != nil {
				t.Fatalf("existing volume rejected its passphrase: %v", err)
			}
		})
	}
	t.Run("shortest accepted", func(t *testing.T) {
		k := newDisk(t)
		if _, err := k.init("0123456789abcdef0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestFailedToolHidesPassphrase(t *testing.T) {
	k := newDisk(t)
	k.tool("cryptsetup", `tee "$dir/stdin" /dev/stderr; exit 1`)
	_, err := k.init(testKey)
	if err == nil || strings.Contains(err.Error(), testKey) {
		t.Fatal("no error, or the passphrase is in it")
	}
	if got, _ := os.ReadFile(filepath.Join(k.dir, "stdin")); string(got) != testKey {
		t.Fatal("the tool did not get the passphrase, so this test shows nothing")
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
			const size = 512 << 20
			record := func(init, fsInit string) {
				t.Helper()
				_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
					v.Status.Init, v.Status.FSInit = init, fsInit
					return nil
				})
				must(err)
			}
			_, err := d.store.ChangeSpec(ctx, vol.Name, func(v *Volume) error { v.Spec.FS = fs; return nil })
			must(err)
			setBytes(t, d.store, vol.Name, size-HeaderBytes, size-HeaderBytes)
			record("", "")
			image, stage := filepath.Join(t.TempDir(), "disk"), filepath.Join(t.TempDir(), "stage")
			must(os.WriteFile(image, nil, 0600))
			must(os.Truncate(image, size))
			out, err := run(ctx, "", "losetup", "--find", "--show", image)
			must(err)
			device := strings.TrimSpace(string(out))
			t.Cleanup(func() {
				_ = unmount(d.mount, stage)
				_ = closeCrypt(ctx, vol.Name)
				_, _ = run(ctx, "", "losetup", "--detach", device)
			})
			mount := func(ctx context.Context, flags ...string) error {
				t.Helper()
				vol, err := d.store.Get(ctx, vol.Name)
				must(err)
				cap := capability(fs)
				cap.GetMount().MountFlags = flags
				req := &csi.NodeStageVolumeRequest{StagingTargetPath: stage, VolumeCapability: cap}
				readonly, err := readOnly(req)
				must(err)
				return d.mountStage(ctx, vol, req, device, testKey, readonly)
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
			zero := func(from, count string) {
				t.Helper()
				_, err := run(ctx, "", "dd", "if=/dev/zero", "of="+device, "bs=1M", "seek="+from, "count="+count, "conv=fsync")
				must(err)
			}
			refused := func(why string, flags ...string) {
				t.Helper()
				before := sum()
				if err := mount(ctx, flags...); status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("%s: %v", why, err)
				}
				closeAll()
				if sum() != before {
					t.Fatalf("%s: refusing changed the disk", why)
				}
			}

			refused("read-only first use", "nodev,ro")

			// The device grows while the driver reads it. After that, it stays larger
			// than its record, like an allocation that the backend rounded up.
			t.Run("grows", func(t *testing.T) {
				duringRead(t, func() {
					must(os.Truncate(image, size+HeaderBytes))
					_, err := run(ctx, "", "losetup", "--set-capacity", device)
					must(err)
				})
				if err := mount(ctx); status.Code(err) != codes.Aborted {
					t.Fatalf("first use of a growing device: %v", err)
				}
				if out, err := run(ctx, "", "blkid", "-p", device); err == nil {
					t.Fatalf("formatted a growing device: %s", out)
				}
			})

			// The kubelet's deadline expires during the first use. The retry finds the
			// volume staged.
			expired, cancel := context.WithCancel(ctx)
			cancel()
			vol, err = d.store.Get(ctx, vol.Name)
			must(err)
			api := d.store.api
			d.store.api = boundedAPI{api}
			must(d.mountStage(expired, vol, &csi.NodeStageVolumeRequest{
				StagingTargetPath: stage, VolumeCapability: capability(fs),
			}, device, testKey, false))
			d.store.api = api
			must(os.WriteFile(filepath.Join(stage, "marker"), []byte(fs), 0600))
			must(mount(ctx))
			closeAll()

			// The deadline of the last change expires on an initialized volume. Before
			// it come one update, and two reads: by mount and for that update.
			for _, tc := range stalls {
				_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error { v.Status.Stage = "staging"; return nil })
				must(err)
				skip := 1
				if tc.op == "get" {
					skip = 2
				}
				d.store.api = stall(api, tc.op, skip, tc.stored)
				if err := mount(ctx); err == nil {
					t.Fatalf("%s: staged without a confirmed change", tc.name)
				}
				d.store.api = api
				if v, err := d.store.Get(ctx, vol.Name); err != nil || (v.Status.Stage == "staged") != tc.stored {
					t.Fatalf("%s: a different change was interrupted: %v, %v", tc.name, v, err)
				}
				must(mount(ctx))
				closeAll()
			}

			// An older record over an intact disk mounts the data.
			record("", "")
			must(mount(ctx))
			if data, err := os.ReadFile(filepath.Join(stage, "marker")); err != nil || string(data) != fs {
				t.Fatalf("data is gone: %q, %v", data, err)
			}
			closeAll()

			// Zeros behind an intact LUKS header, with later data.
			zero("16", "16")
			record("started", "")
			refused("lost filesystem signature")

			// The first 32 MiB are zeros, with later data.
			zero("0", "16")
			record("", "")
			refused("lost LUKS header")
		})
	}
}

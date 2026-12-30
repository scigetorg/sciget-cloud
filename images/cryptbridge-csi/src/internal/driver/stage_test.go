// Modified by SciGet Contributors from upstream commit c0b3e12c: stageFS takes a
// permit and the mode. TestConcurrentFirstUse in format_test.go replaces the
// "concurrent format" case, because the record now changes before luksFormat. The
// deletion intent is in the spec.

package driver

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	utilexec "k8s.io/utils/exec"
	testingexec "k8s.io/utils/exec/testing"
)

func TestStageOwnership(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Volume)
		want   codes.Code
	}{
		{"other node", func(v *Volume) { v.Status.Node = "node-b" }, codes.Aborted},
		{"new attachment", func(v *Volume) { v.Status.Epoch++ }, codes.Aborted},
		{"detaching", func(v *Volume) { v.Status.Detaching = true }, codes.Aborted},
		{"deleting", func(v *Volume) { v.Spec.Deleting = true }, codes.Aborted},
		{"other path", func(v *Volume) { v.Status.Path = "/other" }, codes.AlreadyExists},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, _, vol := helperFixture(t)
			ctx := context.Background()
			current, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
				tc.change(v)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.startStage(ctx, vol, "/stage"); status.Code(err) != tc.want {
				t.Fatalf("accepted stale staging request: %v; want %v", err, tc.want)
			}
			after, err := d.store.Get(ctx, vol.Name)
			if err != nil {
				t.Fatal(err)
			}
			if after.Status != current.Status {
				t.Fatal("rejected staging request changed the volume state")
			}
		})
	}
}

func TestStageRetry(t *testing.T) {
	d, _, vol := helperFixture(t)
	ctx := context.Background()
	path := "/stage"
	for range 2 {
		current, err := d.startStage(ctx, vol, path)
		if err != nil {
			t.Fatal(err)
		}
		if current.Status.Stage != "staged" || current.Status.Path != path {
			t.Fatal("retry changed the completed staging state")
		}
	}
}

func formatExec(t *testing.T, format string) utilexec.Interface {
	t.Helper()
	cmd := &testingexec.FakeCmd{CombinedOutputScript: []testingexec.FakeAction{
		func() ([]byte, []byte, error) { return []byte(format), nil, nil },
	}}
	return &testingexec.FakeExec{CommandScript: []testingexec.FakeCommandAction{
		func(name string, args ...string) utilexec.Cmd {
			if name != "blkid" {
				t.Fatalf("unexpected device command: %s", name)
			}
			return testingexec.InitFakeCmd(cmd, name, args...)
		},
	}}
}

func TestFSInitGuard(t *testing.T) {
	cases := []struct {
		name, format, init string
		want               codes.Code
	}{
		{name: "different filesystem", format: "TYPE=xfs\n", want: codes.FailedPrecondition},
		{name: "incomplete format", init: "started", want: codes.FailedPrecondition},
		{name: "missing signature", init: "ready", want: codes.FailedPrecondition},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, _, vol := helperFixture(t)
			ctx := context.Background()
			current, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
				v.Status.FSInit = tc.init
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			vol = current
			d.mount.Exec = formatExec(t, tc.format)
			req := &csi.NodeStageVolumeRequest{
				StagingTargetPath: filepath.Join(t.TempDir(), "stage"), VolumeCapability: capability("ext4"),
			}
			if err := d.stageFS(ctx, vol, req, nil, false); status.Code(err) != tc.want {
				t.Fatalf("filesystem initialization guard: %v; want %v", err, tc.want)
			}
			after, err := d.store.Get(ctx, vol.Name)
			if err != nil {
				t.Fatal(err)
			}
			if after.Status != current.Status {
				t.Fatal("rejected format changed the volume state")
			}
		})
	}
}

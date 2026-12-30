// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func TestHelperLoss(t *testing.T) {
	change := func(edit func(*core.Pod)) func(*testing.T, *fake.Clientset, *Volume) {
		return func(t *testing.T, kube *fake.Clientset, vol *Volume) {
			api := kube.CoreV1().Pods("system")
			pod, err := api.Get(context.Background(), helperName(vol), metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			edit(pod)
			if _, err := api.Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	unreachable := errors.New("connection refused")
	cases := []struct {
		name   string
		damage func(*testing.T, *fake.Clientset, *Volume)
		lost   bool
		err    error
	}{
		{name: "running", damage: func(*testing.T, *fake.Clientset, *Volume) {}},
		{name: "not ready", damage: change(func(pod *core.Pod) { pod.Status.Conditions = nil })},
		{name: "unreachable API server", err: unreachable, damage: func(_ *testing.T, kube *fake.Clientset, _ *Volume) {
			kube.PrependReactor("get", "pods", func(ktest.Action) (bool, runtime.Object, error) {
				return true, nil, unreachable
			})
		}},
		{name: "gone", lost: true, damage: func(t *testing.T, kube *fake.Clientset, vol *Volume) {
			err := kube.CoreV1().Pods("system").Delete(context.Background(), helperName(vol), metav1.DeleteOptions{})
			if err != nil {
				t.Fatal(err)
			}
		}},
		{name: "replaced", lost: true, damage: change(func(pod *core.Pod) { pod.UID = "other" })},
		{name: "deleting", lost: true, damage: change(func(pod *core.Pod) {
			pod.DeletionTimestamp = &metav1.Time{Time: time.Now()}
		})},
		{name: "evicted", lost: true, damage: change(func(pod *core.Pod) { pod.Status.Phase = core.PodFailed })},
		{name: "assigned elsewhere", lost: true, damage: func(_ *testing.T, _ *fake.Clientset, vol *Volume) {
			vol.Status.Node = "node-b"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, kube, vol := helperFixture(t)
			tc.damage(t, kube, vol)
			reason, err := d.helperLoss(context.Background(), vol)
			if !errors.Is(err, tc.err) || (reason != "") != tc.lost {
				t.Fatalf("got %q, %v; want lost %t, %v", reason, err, tc.lost, tc.err)
			}
		})
	}
}

// A failed volume accepts no new pod and no new helper until it is unstaged.
func TestFailedVolumeStaysClosed(t *testing.T) {
	d, kube, vol := helperFixture(t)
	ctx := context.Background()
	stage := filepath.Join(d.cfg.Kubelet, "stage")
	vol, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
		v.Status.Stage, v.Status.Path = "failed", stage
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.loadPublish(ctx, &csi.NodePublishVolumeRequest{
		VolumeId: vol.Name, StagingTargetPath: stage, VolumeCapability: capability("ext4"),
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("published a failed volume: %v", err)
	}
	detach := &csi.ControllerUnpublishVolumeRequest{VolumeId: vol.Name}
	if _, err := d.ControllerUnpublishVolume(ctx, detach); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("detached a failed volume before unstage: %v", err)
	}
	if err := kube.CoreV1().Pods("system").Delete(ctx, helperName(vol), metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ensureHelper(ctx, vol); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("replaced the helper of a failed volume: %v", err)
	}
	if err := d.clearStage(ctx, vol); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ControllerUnpublishVolume(ctx, detach); err != nil {
		t.Fatal(err)
	}
	assertDetached(t, d, vol)
}

func TestHelperPriority(t *testing.T) {
	d, _, vol := helperFixture(t)
	d.cfg.HelperPriority = "system-node-critical"
	if got := d.helperPod(vol).Spec.PriorityClassName; got != "system-node-critical" {
		t.Fatalf("helper priority class is %q", got)
	}
}

func TestNodeVolumeLimit(t *testing.T) {
	d, _ := fixture(t)
	d.cfg.MaxVolumes = 7
	info, err := d.NodeGetInfo(context.Background(), &csi.NodeGetInfoRequest{})
	if err != nil || info.MaxVolumesPerNode != 7 {
		t.Fatalf("volume limit: %v, %v", info, err)
	}
}

// This opt-in test uses real tools on its own sparse file and loop device. See
// TestDeviceLUKS for the requirements.
func TestDeviceHelperLoss(t *testing.T) {
	if os.Getenv("CRYPTBRIDGE_DEVICE_TEST") != "1" {
		t.Skip("requires isolated privileged Linux environment")
	}
	d, kube, vol := helperFixture(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	image, stage := filepath.Join(t.TempDir(), "disk"), filepath.Join(t.TempDir(), "stage")
	must(os.WriteFile(image, nil, 0600))
	must(os.Truncate(image, vol.Status.Bytes+HeaderBytes))
	out, err := run(ctx, "", "losetup", "--find", "--show", image)
	must(err)
	device := strings.TrimSpace(string(out))
	t.Cleanup(func() {
		_ = unmount(d.mount, stage)
		_ = closeCrypt(ctx, vol.Name)
		_, _ = run(ctx, "", "losetup", "--detach", device)
	})
	export := filepath.Join(d.exportPath(vol), "device")
	must(os.MkdirAll(filepath.Dir(export), 0700))
	must(os.Symlink(device, export))
	first, err := d.initCrypt(ctx, vol, device, testKey, false)
	must(err)
	must(openCrypt(ctx, vol, device, testKey))
	must(os.MkdirAll(stage, 0700))
	req := &csi.NodeStageVolumeRequest{StagingTargetPath: stage, VolumeCapability: capability("ext4")}
	must(d.stageFS(ctx, vol, req, first, false))
	write := func() error {
		file, err := os.Create(filepath.Join(stage, "file"))
		if err != nil {
			return err
		}
		defer file.Close()
		if _, err := file.WriteString("data"); err != nil {
			return err
		}
		return file.Sync()
	}

	api := d.store.api
	d.store.api = boundedAPI{api}
	must(d.checkOpenVolume(ctx, vol.Name))
	must(write())

	must(kube.CoreV1().Pods("system").Delete(ctx, helperName(vol), metav1.DeleteOptions{}))
	for range 2 {
		must(d.checkOpenVolume(ctx, vol.Name))
	}
	d.store.api = api
	if err := write(); err == nil {
		t.Fatal("the volume still accepts writes without its helper")
	}
	dir, err := mapperDir(vol)
	must(err)
	if slaves, err := os.ReadDir(filepath.Join(dir, "slaves")); err != nil || len(slaves) != 0 {
		t.Fatalf("the mapper still holds the backing device: %v, %v", slaves, err)
	}
	if after, err := d.store.Get(ctx, vol.Name); err != nil || after.Status.Stage != "failed" {
		t.Fatalf("the loss is not in the record: %+v, %v", after, err)
	}
	must(unmount(d.mount, stage))
	must(closeCrypt(ctx, vol.Name))
}

package driver

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	storage "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func helperFixture(t *testing.T) (*Driver, *fake.Clientset, *Volume) {
	t.Helper()
	d, kube := fixture(t)
	readyHelpers(kube)
	ctx := context.Background()
	resp, err := d.CreateVolume(ctx, createReq(t.Name(), "ext4"))
	if err != nil {
		t.Fatal(err)
	}
	id := resp.Volume.VolumeId
	_, err = d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{
		VolumeId: id, NodeId: d.cfg.Node, VolumeCapability: capability("ext4"),
	})
	if err != nil {
		t.Fatal(err)
	}
	vol, err := d.store.Change(ctx, id, func(v *Volume) error {
		v.Status.Stage = "staged"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, kube, vol
}

func TestMissingActiveHelper(t *testing.T) {
	d, kube, vol := helperFixture(t)
	ctx := context.Background()
	api := kube.CoreV1().Pods(d.cfg.Namespace)
	name := helperName(vol)
	if err := api.Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ensureHelper(ctx, vol); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("replaced a missing active helper: %v", err)
	}
	if _, err := api.Get(ctx, name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("active helper was recreated: %v", err)
	}
}

func TestReplacedActiveHelper(t *testing.T) {
	d, kube, vol := helperFixture(t)
	ctx := context.Background()
	api := kube.CoreV1().Pods(d.cfg.Namespace)
	pod, err := api.Get(ctx, helperName(vol), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pod.UID = "replacement"
	if _, err := api.Update(ctx, pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ensureHelper(ctx, vol); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("adopted a replacement active helper: %v", err)
	}
	after, err := d.store.Get(ctx, vol.Name)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status.HelperUID != vol.Status.HelperUID {
		t.Fatal("rejected helper changed the recorded identity")
	}
}

func TestAttachRetry(t *testing.T) {
	d, _, vol := helperFixture(t)
	ctx := context.Background()
	resp, err := d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{
		VolumeId: vol.Name, NodeId: vol.Status.Node, VolumeCapability: capability("ext4"),
	})
	if err != nil {
		t.Fatal(err)
	}
	after, err := d.store.Get(ctx, vol.Name)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != vol.Status || resp.PublishContext["epoch"] != strconv.FormatInt(vol.Status.Epoch, 10) {
		t.Fatal("attachment retry changed the existing attachment")
	}
}

func detachFixture(t *testing.T) (*Driver, *fake.Clientset, *Volume) {
	t.Helper()
	d, kube, vol := helperFixture(t)
	vol, err := d.store.Change(context.Background(), vol.Name, func(v *Volume) error {
		v.Status.Stage = ""
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, kube, vol
}

func TestDetachReplacement(t *testing.T) {
	d, kube, vol := detachFixture(t)
	ctx := context.Background()
	api := kube.CoreV1().Pods(d.cfg.Namespace)
	pod, err := api.Get(ctx, helperName(vol), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pod.UID = "replacement"
	if _, err := api.Update(ctx, pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err = d.ControllerUnpublishVolume(ctx, &csi.ControllerUnpublishVolumeRequest{
		VolumeId: vol.Name, NodeId: vol.Status.Node,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("accepted replacement helper deletion: %v", err)
	}
	if _, err := api.Get(ctx, pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("replacement helper disappeared: %v", err)
	}
}

func TestDetachWaitsForBacking(t *testing.T) {
	d, kube, vol := detachFixture(t)
	ctx := context.Background()
	api := kube.StorageV1().VolumeAttachments()
	_, err := api.Create(ctx, &storage.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "backing-attach"},
		Spec: storage.VolumeAttachmentSpec{
			Attacher: "base.csi.test", NodeName: vol.Status.Node,
			Source: storage.VolumeAttachmentSource{PersistentVolumeName: &vol.Status.PV},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if done, err := d.releaseHelper(ctx, vol); err != nil || done {
		t.Fatalf("helper deletion completed too early: %t, %v", done, err)
	}
	req := &csi.ControllerUnpublishVolumeRequest{VolumeId: vol.Name, NodeId: vol.Status.Node}
	job, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err := d.ControllerUnpublishVolume(job, req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("did not wait for the backing attachment to disappear: %v", err)
	}
	current, err := d.store.Get(ctx, vol.Name)
	if err != nil {
		t.Fatal(err)
	}
	if current.Status.Node != vol.Status.Node || !current.Status.Detaching {
		t.Fatal("pending detach lost its recorded ownership")
	}
	budgets := kube.PolicyV1().PodDisruptionBudgets(d.cfg.Namespace)
	if _, err := budgets.Get(ctx, helperName(vol), metav1.GetOptions{}); err != nil {
		t.Fatalf("helper budget disappeared before backing detach: %v", err)
	}
	if err := api.Delete(ctx, "backing-attach", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ControllerUnpublishVolume(ctx, req); err != nil {
		t.Fatal(err)
	}
	assertDetached(t, d, vol)
	if _, err := budgets.Get(ctx, helperName(vol), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("helper budget remains after backing detach: %v", err)
	}
	if _, err := d.ControllerUnpublishVolume(ctx, req); err != nil {
		t.Fatalf("detach retry failed: %v", err)
	}
}

func assertDetached(t *testing.T, d *Driver, vol *Volume) {
	t.Helper()
	after, err := d.store.Get(context.Background(), vol.Name)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status.Node != "" || after.Status.HelperUID != "" || after.Status.Path != "" ||
		after.Status.Stage != "" || after.Status.Detaching || after.Status.Epoch != vol.Status.Epoch {
		t.Fatal("completed detach did not clear ownership while preserving the attachment epoch")
	}
}

package driver

import (
	"context"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func resizePVs(kube *fake.Clientset) {
	kube.PrependReactor(
		"update",
		"persistentvolumeclaims",
		func(action ktest.Action) (bool, runtime.Object, error) {
			pvc := action.(ktest.UpdateAction).GetObject().(*core.PersistentVolumeClaim)
			kind := schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumes"}
			obj, err := kube.Tracker().Get(kind, "", pvc.Spec.VolumeName)
			if err != nil {
				return true, nil, err
			}
			pv := obj.(*core.PersistentVolume).DeepCopy()
			pv.Spec.Capacity = pvc.Spec.Resources.Requests.DeepCopy()
			err = kube.Tracker().Update(kind, pv, "")
			return err != nil, nil, err
		},
	)
}

func TestDeleteWaitsForPV(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	resp, err := d.CreateVolume(ctx, createReq("pending-reclaim", ""))
	if err != nil {
		t.Fatal(err)
	}
	id := resp.Volume.VolumeId
	vol, err := d.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.markDeleting(ctx, id); err != nil {
		t.Fatal(err)
	}
	api := kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
	if err := api.Delete(ctx, id, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if done, err := d.deleteBacking(ctx, id); err != nil || done {
		t.Fatalf("removed the record before PV reclamation: %t, %v", done, err)
	}
	err = kube.CoreV1().PersistentVolumes().Delete(ctx, vol.Status.PV, metav1.DeleteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if done, err := d.deleteBacking(ctx, id); err != nil || !done {
		t.Fatalf("did not finish after PV deletion: %t, %v", done, err)
	}
	if _, err := d.store.Get(ctx, id); !apierrors.IsNotFound(err) {
		t.Fatalf("volume record remains: %v", err)
	}
}

func TestDeleteReplacementPVC(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	resp, err := d.CreateVolume(ctx, createReq("replaced-backing", ""))
	if err != nil {
		t.Fatal(err)
	}
	id := resp.Volume.VolumeId
	api := kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
	pvc, err := api.Get(ctx, id, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pvc.UID = "replacement"
	if _, err := api.Update(ctx, pvc, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err = d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: id})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("accepted replacement PVC deletion: %v", err)
	}
	if _, err := api.Get(ctx, id, metav1.GetOptions{}); err != nil {
		t.Fatalf("replacement PVC disappeared: %v", err)
	}
}

func TestExpandVolume(t *testing.T) {
	d, kube := fixture(t)
	resizePVs(kube)
	ctx := context.Background()
	resp, err := d.CreateVolume(ctx, createReq("grow-backing", "ext4"))
	if err != nil {
		t.Fatal(err)
	}
	id, want := resp.Volume.VolumeId, int64(2*1024*1024*1024)
	req := &csi.ControllerExpandVolumeRequest{VolumeId: id,
		CapacityRange: &csi.CapacityRange{RequiredBytes: want}, VolumeCapability: capability("ext4")}
	for _, size := range []int64{want, want, want / 2} {
		req.CapacityRange.RequiredBytes = size
		got, err := d.ControllerExpandVolume(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if got.CapacityBytes != want || !got.NodeExpansionRequired {
			t.Fatalf("wrong expansion response: %v", got)
		}
	}
	vol, err := d.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if vol.Spec.Bytes != want || vol.Status.Bytes != want {
		t.Fatalf("capacity was not confirmed: %+v", vol.Status)
	}
	pvc, err := kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace).Get(ctx, id, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	size := pvc.Spec.Resources.Requests[core.ResourceStorage]
	if size.Value() != want+HeaderBytes {
		t.Fatalf("backing size omits LUKS overhead: %s", size.String())
	}
}

func TestExpandRejectsShrink(t *testing.T) {
	d, _ := fixture(t)
	ctx := context.Background()
	resp, err := d.CreateVolume(ctx, createReq("shrink-backing", ""))
	if err != nil {
		t.Fatal(err)
	}
	size := resp.Volume.CapacityBytes / 2
	_, err = d.ControllerExpandVolume(ctx, &csi.ControllerExpandVolumeRequest{
		VolumeId:      resp.Volume.VolumeId,
		CapacityRange: &csi.CapacityRange{RequiredBytes: size, LimitBytes: size},
	})
	if status.Code(err) != codes.OutOfRange {
		t.Fatalf("accepted shrink below current capacity: %v", err)
	}
}

package driver

import (
	"context"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	ktest "k8s.io/client-go/testing"
)

func TestAttachRace(t *testing.T) {
	d, kube := fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := d.CreateVolume(ctx, createReq("attach-race", "ext4"))
	if err != nil {
		t.Fatal(err)
	}
	readyHelpers(kube)
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, node := range []string{"node-a", "node-b"} {
		go func() {
			<-start
			_, err := d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{
				VolumeId: resp.Volume.VolumeId, NodeId: node, VolumeCapability: capability("ext4"),
			})
			results <- err
		}()
	}
	close(start)
	success, denied := 0, 0
	for range 2 {
		switch err := <-results; status.Code(err) {
		case codes.OK:
			success++
		case codes.FailedPrecondition:
			denied++
		default:
			t.Fatalf("unexpected attachment result: %v", err)
		}
	}
	if success != 1 || denied != 1 {
		t.Fatalf("attachment outcomes: %d success, %d denied", success, denied)
	}
	pods, _ := kube.CoreV1().Pods(d.cfg.Namespace).List(ctx, metav1.ListOptions{})
	if len(pods.Items) != 1 {
		t.Fatal("concurrent attachment created multiple helpers")
	}
}

func TestStoreConflict(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	store := NewStore(client, "system")
	ctx := context.Background()
	id := volumeID("conflict")
	_, err := store.Create(ctx, &Volume{ObjectMeta: metav1.ObjectMeta{Name: id, Namespace: "system"}})
	if err != nil {
		t.Fatal(err)
	}
	conflict := true
	client.PrependReactor("update", "cryptvolumes", func(ktest.Action) (bool, runtime.Object, error) {
		if !conflict {
			return false, nil, nil
		}
		conflict = false
		obj, err := client.Tracker().Get(volumeResource, "system", id)
		if err != nil {
			t.Fatal(err)
		}
		current := obj.(*unstructured.Unstructured)
		if err := unstructured.SetNestedField(current.Object, "staged", "status", "stage"); err != nil {
			t.Fatal(err)
		}
		if err := client.Tracker().Update(volumeResource, current, "system"); err != nil {
			t.Fatal(err)
		}
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "cryptvolumes"}, id, nil)
	})
	vol, err := store.Change(ctx, id, func(v *Volume) error { v.Status.Epoch++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if vol.Status.Stage != "staged" || vol.Status.Epoch != 1 {
		t.Fatal("retry lost concurrent state or applied the mutation twice")
	}
}

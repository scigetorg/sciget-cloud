// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"context"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
)

func newVolume(t *testing.T) (*Driver, *fake.Clientset, *Volume) {
	t.Helper()
	d, kube := fixture(t)
	resp, err := d.CreateVolume(context.Background(), createReq(t.Name(), ""))
	if err != nil {
		t.Fatal(err)
	}
	vol, err := d.store.Get(context.Background(), resp.Volume.VolumeId)
	if err != nil {
		t.Fatal(err)
	}
	return d, kube, vol
}

func setPolicy(t *testing.T, kube *fake.Clientset, name string, policy core.PersistentVolumeReclaimPolicy) {
	t.Helper()
	api := kube.CoreV1().PersistentVolumes()
	pv, err := api.Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pv.Spec.PersistentVolumeReclaimPolicy = policy
	if _, err := api.Update(context.Background(), pv, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func deletions(kube *fake.Clientset) int {
	count := 0
	for _, action := range kube.Actions() {
		if action.GetVerb() == "delete" || action.GetVerb() == "delete-collection" {
			count++
		}
	}
	return count
}

func TestRetainDeletesNothing(t *testing.T) {
	cases := map[string]func(*testing.T, *Driver, *fake.Clientset, *Volume){
		"backing PV": func(t *testing.T, _ *Driver, kube *fake.Clientset, vol *Volume) {
			setPolicy(t, kube, vol.Status.PV, core.PersistentVolumeReclaimRetain)
		},
		"backing PV that is not recorded": func(t *testing.T, d *Driver, kube *fake.Clientset, vol *Volume) {
			setPolicy(t, kube, vol.Status.PV, core.PersistentVolumeReclaimRetain)
			_, err := d.store.Change(context.Background(), vol.Name, func(v *Volume) error {
				v.Status.PV, v.Status.PVUID = "", ""
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		},
		"deletion requested before": func(t *testing.T, d *Driver, kube *fake.Clientset, vol *Volume) {
			if err := d.markDeleting(context.Background(), vol.Name); err != nil {
				t.Fatal(err)
			}
			setPolicy(t, kube, vol.Status.PV, core.PersistentVolumeReclaimRetain)
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			d, kube, vol := newVolume(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			prepare(t, d, kube, vol)
			for range 2 {
				if _, err := d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: vol.Name}); err != nil {
					t.Fatal(err)
				}
				d.syncVolumes(ctx)
			}
			if deletions(kube) != 0 {
				t.Fatal("deleted something of a retained volume")
			}
			if _, err := d.store.Get(ctx, vol.Name); err != nil {
				t.Fatalf("the record of a retained volume is gone: %v", err)
			}
		})
	}
}

func TestRetainOfUnboundClass(t *testing.T) {
	d, kube, vol := newVolume(t)
	ctx := context.Background()
	class, err := kube.StorageV1().StorageClasses().Get(ctx, "base", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	retain := core.PersistentVolumeReclaimRetain
	class.ReclaimPolicy = &retain
	if _, err := kube.StorageV1().StorageClasses().Update(ctx, class, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	claims := kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
	pvc, err := claims.Get(ctx, vol.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pvc.Spec.VolumeName, vol.Status.PV = "", ""
	if _, err := claims.Update(ctx, pvc, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if keep, err := d.retained(ctx, vol); err != nil || !keep {
		t.Fatalf("a class with Retain does not keep an unbound claim: %t, %v", keep, err)
	}
	if err := kube.StorageV1().StorageClasses().Delete(ctx, "base", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.retained(ctx, vol); err == nil {
		t.Fatal("an unknown reclaim policy allows the deletion")
	}
}

func TestForeignPVIsNotDeleted(t *testing.T) {
	d, kube, vol := newVolume(t)
	ctx := context.Background()
	pv, err := kube.CoreV1().PersistentVolumes().Get(ctx, vol.Status.PV, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pv.UID = "replacement"
	if _, err := kube.CoreV1().PersistentVolumes().Update(ctx, pv, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err = d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: vol.Name})
	if status.Code(err) != codes.FailedPrecondition || deletions(kube) != 0 {
		t.Fatalf("deletion with a replaced backing PV: %v", err)
	}
}

func TestAttachedVolumeIsNotDeleted(t *testing.T) {
	d, kube, vol := helperFixture(t)
	setPolicy(t, kube, vol.Status.PV, core.PersistentVolumeReclaimRetain)
	_, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: vol.Name})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("released an attached volume: %v", err)
	}
}

// An owner reference is something that every creator of a PVC can write. The
// admission policy of the chart guards the annotation.
func TestBackingPVCAssociation(t *testing.T) {
	d, _, vol := newVolume(t)
	own := d.backingPVC(vol)
	if len(own.OwnerReferences) != 0 {
		t.Fatal("deleting the record would delete the backing PVC")
	}
	vol.Status.PVCUID = ""
	if err := checkPVC(vol, own); err != nil {
		t.Fatal(err)
	}
	forged := own.DeepCopy()
	forged.Annotations, forged.OwnerReferences = nil, owner(vol)
	if err := checkPVC(vol, forged); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("adopted a PVC by its owner reference: %v", err)
	}
	forged = own.DeepCopy()
	forged.Annotations[volumeUIDKey] = "another record"
	if err := checkPVC(vol, forged); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("adopted the PVC of another record: %v", err)
	}
}

// writes records which part of the volume record each update is for.
type writes struct {
	dynamic.ResourceInterface
	subs *[]string
}

func (w writes) Update(
	ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string,
) (*unstructured.Unstructured, error) {
	*w.subs = append(*w.subs, append(sub, "")[0])
	return w.ResourceInterface.Update(ctx, obj, opts, sub...)
}

func TestOnlyDeletionAndSizeWriteTheSpec(t *testing.T) {
	d, kube, vol := newVolume(t)
	resizePVs(kube)
	readyHelpers(kube)
	ctx := context.Background()
	var subs []string
	d.store.api = writes{d.store.api, &subs}
	count := func(step string, want int) {
		t.Helper()
		got := 0
		for _, sub := range subs {
			if sub != "status" {
				got++
			}
		}
		if len(subs) == 0 || got != want {
			t.Fatalf("%s: %d of %d updates write the spec; want %d", step, got, len(subs), want)
		}
		subs = nil
	}
	attach := &csi.ControllerPublishVolumeRequest{VolumeId: vol.Name, NodeId: "node-a", VolumeCapability: capability("")}
	if _, err := d.ControllerPublishVolume(ctx, attach); err != nil {
		t.Fatal(err)
	}
	vol, err := d.store.Get(ctx, vol.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.startStage(ctx, vol, "/stage"); err != nil {
		t.Fatal(err)
	}
	if err := d.clearStage(ctx, vol); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ControllerUnpublishVolume(ctx, &csi.ControllerUnpublishVolumeRequest{VolumeId: vol.Name}); err != nil {
		t.Fatal(err)
	}
	count("attach, stage, unstage and detach", 0)
	_, err = d.ControllerExpandVolume(ctx, &csi.ControllerExpandVolumeRequest{
		VolumeId: vol.Name, CapacityRange: &csi.CapacityRange{RequiredBytes: 2 * vol.Spec.Bytes},
	})
	if err != nil {
		t.Fatal(err)
	}
	count("expansion", 1)
	if err := d.markDeleting(ctx, vol.Name); err != nil {
		t.Fatal(err)
	}
	count("deletion", 1)
}

func TestInterruptedDeletionIntentIsAnError(t *testing.T) {
	for _, tc := range stalls {
		t.Run(tc.name, func(t *testing.T) {
			d, _, vol := newVolume(t)
			d.store.api = stall(d.store.api, tc.op, 0, tc.stored)
			if err := d.markDeleting(context.Background(), vol.Name); err == nil {
				t.Fatal("an unconfirmed deletion intent counts as recorded")
			}
		})
	}
}

// Without the PV or the class, nobody knows the reclaim policy.
func TestUnknownPolicyIsNotDeleted(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(*Driver, *fake.Clientset, *Volume) error{
		"missing PV": func(_ *Driver, kube *fake.Clientset, vol *Volume) error {
			return kube.CoreV1().PersistentVolumes().Delete(ctx, vol.Status.PV, metav1.DeleteOptions{})
		},
		"missing class of an unbound claim": func(d *Driver, kube *fake.Clientset, vol *Volume) error {
			claims := kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
			pvc, err := claims.Get(ctx, vol.Name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			pvc.Spec.VolumeName = ""
			if _, err := claims.Update(ctx, pvc, metav1.UpdateOptions{}); err != nil {
				return err
			}
			_, err = d.store.Change(ctx, vol.Name, func(v *Volume) error {
				v.Status.PV, v.Status.PVUID = "", ""
				return nil
			})
			if err != nil {
				return err
			}
			return kube.StorageV1().StorageClasses().Delete(ctx, "base", metav1.DeleteOptions{})
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			d, kube, vol := newVolume(t)
			if err := damage(d, kube, vol); err != nil {
				t.Fatal(err)
			}
			kube.ClearActions()
			_, err := d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: vol.Name})
			if status.Code(err) != codes.FailedPrecondition || deletions(kube) != 0 {
				t.Fatalf("got %v and %d deletions; want a refusal", err, deletions(kube))
			}
		})
	}
}

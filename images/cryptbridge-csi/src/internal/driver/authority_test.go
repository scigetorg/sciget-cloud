// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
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

func TestDeleteVolumeDeletesNothing(t *testing.T) {
	d, kube, vol := newVolume(t)
	ctx := context.Background()
	kube.ClearActions()
	for _, id := range []string{vol.Name, volumeID("unknown")} {
		_, err := d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: id})
		if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "Dispose of a volume") {
			t.Fatalf("got %v; want a refusal that names the procedure", err)
		}
	}
	d.syncVolumes(ctx)
	if len(kube.Actions()) != 0 {
		t.Fatalf("the refusal came with requests: %v", kube.Actions())
	}
	if after, err := d.store.Get(ctx, vol.Name); err != nil || after.Status != vol.Status {
		t.Fatalf("the refusal changed the record: %+v, %v", after, err)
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
	for name, forge := range map[string]func(*core.PersistentVolumeClaim){
		"owner reference only": func(pvc *core.PersistentVolumeClaim) {
			pvc.Annotations, pvc.OwnerReferences = nil, owner(vol)
		},
		"tied to another record": func(pvc *core.PersistentVolumeClaim) {
			pvc.Annotations[volumeUIDKey] = "another record"
		},
		"copy of another volume": func(pvc *core.PersistentVolumeClaim) {
			pvc.Spec.DataSource = &core.TypedLocalObjectReference{Kind: "PersistentVolumeClaim", Name: "old"}
		},
	} {
		pvc := own.DeepCopy()
		forge(pvc)
		if err := checkPVC(vol, pvc); status.Code(err) != codes.FailedPrecondition {
			t.Errorf("%s: adopted the PVC: %v", name, err)
		}
	}
}

// The PV controller prefers an available PV of the class over a new one.
func TestImportedPVIsRefused(t *testing.T) {
	cases := map[string]func(*core.PersistentVolume){
		"made by hand":           func(pv *core.PersistentVolume) { pv.Annotations = nil },
		"made for another claim": func(pv *core.PersistentVolume) { pv.Name = "pvc-another-claim" },
	}
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		t.Run(name, func(t *testing.T) {
			d, kube := fixture(t)
			ctx := context.Background()
			kube.PrependReactor("get", "persistentvolumes", func(ktest.Action) (bool, runtime.Object, error) {
				list, err := kube.Tracker().List(core.SchemeGroupVersion.WithResource("persistentvolumes"),
					core.SchemeGroupVersion.WithKind("PersistentVolume"), "")
				if err != nil {
					return true, nil, err
				}
				pv := list.(*core.PersistentVolumeList).Items[0].DeepCopy()
				cases[name](pv)
				return true, pv, nil
			})
			req := createReq("imported", "")
			if _, err := d.CreateVolume(ctx, req); status.Code(err) != codes.FailedPrecondition ||
				!strings.Contains(err.Error(), "not dynamically provisioned") {
				t.Fatalf("accepted the PV: %v", err)
			}
			vol, err := d.store.Get(ctx, volumeID(req.Name))
			if err != nil || vol.Status.PV != "" || vol.Status.Handle != "" {
				t.Fatalf("recorded the PV: %+v, %v", vol, err)
			}
		})
	}
}

// The unpatched driver did not record the identity of the backing volume.
func TestRecordOfOlderDriverIsRefused(t *testing.T) {
	d, kube, vol := newVolume(t)
	readyHelpers(kube)
	ctx := context.Background()
	if vol.Status.Driver != "base.csi.test" || vol.Status.Handle != "base-"+vol.Name {
		t.Fatalf("recorded %q, %q", vol.Status.Driver, vol.Status.Handle)
	}
	for name, change := range map[string]func(*Volume){
		"no driver": func(v *Volume) { v.Status.Driver, v.Status.Handle = "", "handle" },
		"no handle": func(v *Volume) { v.Status.Driver, v.Status.Handle = "base.csi.test", "" },
	} {
		_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error { change(v); return nil })
		if err != nil {
			t.Fatal(err)
		}
		_, err = d.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{
			VolumeId: vol.Name, NodeId: "node-a", VolumeCapability: capability(""),
		})
		if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "older driver") {
			t.Errorf("%s: attached: %v", name, err)
		}
		pods, err := kube.CoreV1().Pods(d.cfg.Namespace).List(ctx, metav1.ListOptions{})
		if err != nil || len(pods.Items) != 0 {
			t.Errorf("%s: created a helper pod: %v", name, err)
		}
	}
}

func TestSpecAndStatusAreSeparateWrites(t *testing.T) {
	d, _, vol := newVolume(t)
	ctx := context.Background()
	both := func(v *Volume) error { v.Spec.Bytes++; v.Status.Epoch++; return nil }
	if _, err := d.store.Change(ctx, vol.Name, both); err != nil {
		t.Fatal(err)
	}
	after, err := d.store.Get(ctx, vol.Name)
	if err != nil || after.Spec != vol.Spec || after.Status.Epoch != vol.Status.Epoch+1 {
		t.Fatalf("Change must write the status only: %+v, %v", after, err)
	}
	if _, err := d.store.ChangeSpec(ctx, vol.Name, both); err != nil {
		t.Fatal(err)
	}
	after, err = d.store.Get(ctx, vol.Name)
	if err != nil || after.Spec.Bytes != vol.Spec.Bytes+1 || after.Status.Epoch != vol.Status.Epoch+1 {
		t.Fatalf("ChangeSpec must write the spec only: %+v, %v", after, err)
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

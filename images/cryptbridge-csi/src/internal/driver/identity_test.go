// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ktest "k8s.io/client-go/testing"
)

func TestBackingIdentity(t *testing.T) {
	const (
		id     = "0f6a3b1c-9d2e-4c58-8a77-1b2c3d4e5f60"
		other  = "0f6a3b1c-9d2e-4c58-9a77-1b2c3d4e5f60" // Differs in the 20th character.
		cinder = "cinder.csi.openstack.org"
		host   = "hostpath.csi.k8s.io"
	)
	page := func(serial string) string {
		return "\x00\x80\x00" + string(rune(len(serial))) + serial
	}
	cases := []struct {
		name, driver, handle string
		files                map[string]string
		unverified           []string
		ok                   bool
	}{
		{name: "virtio-blk", driver: cinder, handle: id, files: map[string]string{"serial": id[:20] + "\n"}, ok: true},
		{name: "virtio-blk, whole ID", driver: cinder, handle: id, files: map[string]string{"serial": id}, ok: true},
		{name: "virtio-scsi", driver: cinder, handle: id, files: map[string]string{"device/vpd_pg80": page(id)}, ok: true},
		{name: "another volume", driver: cinder, handle: id, files: map[string]string{"serial": other[:20]}},
		{name: "another SCSI volume", driver: cinder, handle: id, files: map[string]string{"device/vpd_pg80": page(other)}},
		{name: "damaged SCSI page", driver: cinder, handle: id, files: map[string]string{"device/vpd_pg80": "\x00\x80\x00\x40" + id}},
		{name: "shorter prefix", driver: cinder, handle: id, files: map[string]string{"serial": id[:19]}},
		{name: "empty serial", driver: cinder, handle: id, files: map[string]string{"serial": "\n"}},
		{name: "contradicting files", driver: cinder, handle: id, files: map[string]string{"serial": other[:20], "device/vpd_pg80": page(id)}},
		{name: "no serial", driver: cinder, handle: id},
		{name: "handle is no volume ID", driver: cinder, handle: "disk", files: map[string]string{"serial": "disk"}},
		{name: "loop file", driver: host, handle: id, files: map[string]string{"loop/backing_file": "/data/" + id + "\n"}, ok: true},
		{name: "another loop file", driver: host, handle: id, files: map[string]string{"loop/backing_file": "/data/" + other}},
		{name: "deleted loop file", driver: host, handle: id, files: map[string]string{"loop/backing_file": "/data/" + id + " (deleted)"}},
		{name: "unknown driver", driver: "base.csi.test", handle: id, files: map[string]string{"serial": id}},
		{name: "unknown driver, allowed", driver: "base.csi.test", handle: id, unverified: []string{"base.csi.test"}, ok: true},
		{name: "another driver allowed", driver: cinder, handle: id, unverified: []string{"base.csi.test"}},
		{name: "nothing recorded", unverified: []string{""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range tc.files {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			vol := &Volume{Status: VolumeStatus{Driver: tc.driver, Handle: tc.handle}}
			err := checkIdentity(vol, dir, tc.unverified)
			if tc.ok && err != nil || !tc.ok && status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("got %v; want accepted %t", err, tc.ok)
			}
		})
	}
}

func TestIdentityIsRecorded(t *testing.T) {
	_, _, vol := newVolume(t)
	if vol.Status.Driver != "base.csi.test" || vol.Status.Handle != "base-"+vol.Name {
		t.Fatalf("recorded %q, %q", vol.Status.Driver, vol.Status.Handle)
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
			volumes := kube.CoreV1().PersistentVolumes()
			kube.PrependReactor("get", "persistentvolumes", func(action ktest.Action) (bool, runtime.Object, error) {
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
			id := volumeID(req.Name)
			vol, err := d.store.Get(ctx, id)
			if err != nil || vol.Status.PV != "" || vol.Status.Handle != "" {
				t.Fatalf("recorded the PV: %+v, %v", vol, err)
			}
			if err := d.markDeleting(ctx, id); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("would delete the PV: %v", err)
			}
			if list, err := volumes.List(ctx, metav1.ListOptions{}); err != nil || len(list.Items) != 1 {
				t.Fatalf("the PV is gone: %v", err)
			}
		})
	}
}

func TestCopiedClaimIsRefused(t *testing.T) {
	d, _, vol := newVolume(t)
	pvc := d.backingPVC(vol)
	pvc.Spec.DataSource = &core.TypedLocalObjectReference{Kind: "PersistentVolumeClaim", Name: "old"}
	vol.Status.PVCUID = ""
	if err := checkPVC(vol, pvc); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("accepted a claim that copies another volume: %v", err)
	}
}

// Reading a new disk takes minutes. The device can change meanwhile.
func TestDeviceIsVerifiedAgainBeforeFormat(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want codes.Code
	}{
		"another disk": {status.Error(codes.FailedPrecondition, "another disk"), codes.FailedPrecondition},
		"deadline":     {context.DeadlineExceeded, codes.Unavailable},
	} {
		t.Run(name, func(t *testing.T) {
			k := newDisk(t)
			before := k.record().Status
			k.verifyDevice = func(context.Context, *Volume) (string, error) { return "", tc.err }
			if first, err := k.init(testKey); first != nil || status.Code(err) != tc.want {
				t.Fatalf("formatted a device that is not verified: %v", err)
			}
			k.mustNotFormat()
			if k.record().Status != before {
				t.Fatal("the refusal used up the first format")
			}
		})
	}
}

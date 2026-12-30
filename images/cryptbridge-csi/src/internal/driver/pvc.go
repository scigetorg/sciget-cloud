// Modified by SciGet Contributors from upstream commit c0b3e12c: a backing PVC is tied to
// its record without an owner reference, and a retained volume is never deleted.
// The backing volume must be new, and its CSI identity is recorded.

package driver

import (
	"context"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// volumeUIDKey ties a backing PVC to its record until the record holds the UID of
// the PVC. The chart's admission policy lets only the controller write it.
const volumeUIDKey = Group + "/volume-uid"

func (d *Driver) provisionPVC(ctx context.Context, vol *Volume) (*Volume, error) {
	if err := d.ensurePVC(ctx, vol); err != nil {
		return nil, err
	}
	if err := d.waitPVC(ctx, vol.Name); err != nil {
		return nil, err
	}
	return d.store.Get(ctx, vol.Name)
}

func (d *Driver) waitPVC(ctx context.Context, id string) error {
	return wait(ctx, func() (bool, error) { return d.bindPVC(ctx, id) })
}

func (d *Driver) ensurePVC(ctx context.Context, vol *Volume) error {
	api := d.kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
	pvc, err := api.Get(ctx, vol.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		pvc, err = d.createPVC(ctx, vol)
	}
	if err != nil {
		return err
	}
	if err := checkPVC(vol, pvc); err != nil {
		return err
	}
	_, err = d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.PVCUID != "" && v.Status.PVCUID != string(pvc.UID) {
			return status.Error(codes.FailedPrecondition, "backing PVC identity changed")
		}
		v.Status.PVCUID = string(pvc.UID)
		return nil
	})
	return err
}

func (d *Driver) createPVC(ctx context.Context, vol *Volume) (*core.PersistentVolumeClaim, error) {
	// Once a PVC has an identity it may never be silently replaced with an empty volume.
	if vol.Status.PVCUID != "" {
		return nil, status.Error(codes.FailedPrecondition, "backing PVC disappeared")
	}
	api := d.kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
	pvc, err := api.Create(ctx, d.backingPVC(vol), metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return api.Get(ctx, vol.Name, metav1.GetOptions{})
	}
	return pvc, err
}

func (d *Driver) backingPVC(vol *Volume) *core.PersistentVolumeClaim {
	mode := core.PersistentVolumeBlock
	return &core.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name: vol.Name, Namespace: d.cfg.Namespace,
			Labels: map[string]string{Group + "/volume": vol.Name},
			// No owner reference: deleting the record must not delete the data.
			Annotations: map[string]string{volumeUIDKey: string(vol.UID)},
		},
		Spec: core.PersistentVolumeClaimSpec{
			StorageClassName: &vol.Spec.BaseClass, VolumeMode: &mode,
			AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOnce},
			Resources: core.VolumeResourceRequirements{Requests: core.ResourceList{
				core.ResourceStorage: *resource.NewQuantity(vol.Spec.Bytes+HeaderBytes, resource.BinarySI),
			}},
		},
	}
}

func checkPVC(vol *Volume, pvc *core.PersistentVolumeClaim) error {
	if vol.UID == "" || pvc.Annotations[volumeUIDKey] != string(vol.UID) ||
		pvc.Spec.StorageClassName == nil || *pvc.Spec.StorageClassName != vol.Spec.BaseClass ||
		pvc.Spec.VolumeMode == nil || *pvc.Spec.VolumeMode != core.PersistentVolumeBlock ||
		pvc.Spec.DataSource != nil || pvc.Spec.DataSourceRef != nil ||
		vol.Status.PVCUID != "" && string(pvc.UID) != vol.Status.PVCUID {
		return status.Error(codes.FailedPrecondition, "backing PVC identity or configuration differs")
	}
	if !pvc.DeletionTimestamp.IsZero() {
		return status.Error(codes.FailedPrecondition, "backing PVC is deleting")
	}
	return nil
}

func (d *Driver) bindPVC(ctx context.Context, id string) (bool, error) {
	vol, err := d.store.Get(ctx, id)
	if err != nil {
		return false, err
	}
	pv, err := d.boundPV(ctx, vol)
	if err != nil || pv == nil {
		return false, err
	}
	capacity := pv.Spec.Capacity[core.ResourceStorage]
	if capacity.Value() < vol.Spec.Bytes+HeaderBytes {
		return false, nil
	}
	return d.recordPV(ctx, id, pv)
}

func (d *Driver) boundPV(ctx context.Context, vol *Volume) (*core.PersistentVolume, error) {
	api := d.kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
	pvc, err := api.Get(ctx, vol.Name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if err := checkPVC(vol, pvc); err != nil {
		return nil, err
	}
	if pvc.Status.Phase != core.ClaimBound {
		return nil, nil
	}
	pv, err := d.kube.CoreV1().PersistentVolumes().Get(ctx, pvc.Spec.VolumeName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	sc, err := d.baseClass(ctx, vol.Spec.BaseClass)
	if err != nil {
		return nil, err
	}
	if err := checkPV(vol, pv, sc.Provisioner); err != nil {
		return nil, err
	}
	return pv, nil
}

func (d *Driver) recordPV(ctx context.Context, id string, pv *core.PersistentVolume) (bool, error) {
	capacity := pv.Spec.Capacity[core.ResourceStorage]
	_, err := d.store.Change(ctx, id, func(v *Volume) error {
		if v.Status.PVUID != "" && v.Status.PVUID != string(pv.UID) {
			return status.Error(codes.FailedPrecondition, "backing PV identity changed")
		}
		v.Status.PV, v.Status.PVUID = pv.Name, string(pv.UID)
		v.Status.Driver, v.Status.Handle = pv.Spec.CSI.Driver, pv.Spec.CSI.VolumeHandle
		// Capacity is confirmed by the base controller, not merely its PVC request.
		if capacity.Value() >= v.Spec.Bytes+HeaderBytes {
			v.Status.Bytes = v.Spec.Bytes
		}
		return nil
	})
	return err == nil, err
}

func checkPV(vol *Volume, pv *core.PersistentVolume, provisioner string) error {
	if pv.Spec.CSI == nil || provisioner != "" && pv.Spec.CSI.Driver != provisioner ||
		pv.Spec.CSI.VolumeHandle == "" ||
		pv.Spec.VolumeMode == nil || *pv.Spec.VolumeMode != core.PersistentVolumeBlock ||
		pv.Spec.ClaimRef == nil || string(pv.Spec.ClaimRef.UID) != vol.Status.PVCUID {
		return status.Error(
			codes.FailedPrecondition,
			"base PV must be a CSI block volume bound to the backing PVC",
		)
	}
	// An imported or reused PV can match the claim as well, and may hold data. Only
	// external-provisioner names a PV after the UID of the claim it was created for.
	if !strings.HasSuffix(pv.Name, "-"+vol.Status.PVCUID) ||
		pv.Annotations["pv.kubernetes.io/provisioned-by"] != pv.Spec.CSI.Driver {
		return status.Error(codes.FailedPrecondition, "base PV was not dynamically provisioned for this volume")
	}
	if vol.Status.PVUID != "" && (string(pv.UID) != vol.Status.PVUID || pv.Name != vol.Status.PV) {
		return status.Error(codes.FailedPrecondition, "backing PV identity changed")
	}
	return nil
}

func (d *Driver) backingPV(ctx context.Context, vol *Volume) (*core.PersistentVolume, error) {
	if vol.Status.PV == "" || vol.Status.PVUID == "" {
		return nil, status.Error(codes.FailedPrecondition, "backing volume is not provisioned")
	}
	pv, err := d.kube.CoreV1().PersistentVolumes().Get(ctx, vol.Status.PV, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	// The pinned PV source was checked at binding and is immutable. A later
	// StorageClass deletion must not prevent attaching an existing volume.
	if err := checkPV(vol, pv, ""); err != nil {
		return nil, err
	}
	return pv, nil
}

func (d *Driver) growPVC(ctx context.Context, vol *Volume) error {
	api := d.kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
	pvc, err := api.Get(ctx, vol.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if err := checkPVC(vol, pvc); err != nil {
		return err
	}
	want := vol.Spec.Bytes + HeaderBytes
	have := pvc.Spec.Resources.Requests[core.ResourceStorage]
	if have.Value() >= want {
		return nil
	}
	pvc.Spec.Resources.Requests[core.ResourceStorage] = *resource.NewQuantity(want, resource.BinarySI)
	_, err = api.Update(ctx, pvc, metav1.UpdateOptions{})
	return err
}

func (d *Driver) deleteBacking(ctx context.Context, id string) (bool, error) {
	vol, err := d.store.Get(ctx, id)
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if vol.Status.Node != "" {
		return false, nil
	}
	keep, err := d.retained(ctx, vol)
	if err != nil || keep {
		return keep, err
	}
	if !vol.Spec.Deleting {
		return false, nil
	}
	done, err := d.deletePVC(ctx, vol)
	if err != nil || !done {
		return false, err
	}
	done, err = d.checkReclaim(ctx, vol)
	if err != nil || !done {
		return false, err
	}
	err = d.store.Delete(ctx, id)
	return err == nil || apierrors.IsNotFound(err), err
}

func (d *Driver) deletePVC(ctx context.Context, vol *Volume) (bool, error) {
	api := d.kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
	pvc, err := api.Get(ctx, vol.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if vol.Status.PVCUID != "" && string(pvc.UID) != vol.Status.PVCUID {
		return false, status.Error(codes.FailedPrecondition, "refusing to delete a replacement PVC")
	}
	if vol.Status.PVCUID == "" {
		if err := checkPVC(vol, pvc); err != nil {
			return false, err
		}
	}
	if !pvc.DeletionTimestamp.IsZero() {
		return false, nil
	}
	err = api.Delete(ctx, vol.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &pvc.UID}})
	return false, err
}

func (d *Driver) checkReclaim(ctx context.Context, vol *Volume) (bool, error) {
	if vol.Status.PV == "" {
		return true, nil
	}
	_, err := d.kube.CoreV1().PersistentVolumes().Get(ctx, vol.Status.PV, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	return false, err
}

// retained reports whether the backing volume must be kept. Deleting its PVC would
// already hand the volume to the backing driver, so this comes before any deletion.
// A backing volume that is not provably this record's own is an error.
func (d *Driver) retained(ctx context.Context, vol *Volume) (bool, error) {
	name := vol.Status.PV
	if name == "" {
		api := d.kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace)
		pvc, err := api.Get(ctx, vol.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		name = pvc.Spec.VolumeName
	}
	// Not found must not look like a missing record, which is a finished deletion.
	unknown := func(err error) error {
		return status.Errorf(codes.FailedPrecondition, "cannot read the reclaim policy: %v", err)
	}
	if name == "" {
		sc, err := d.kube.StorageV1().StorageClasses().Get(ctx, vol.Spec.BaseClass, metav1.GetOptions{})
		if err != nil {
			return false, unknown(err)
		}
		return sc.ReclaimPolicy != nil && *sc.ReclaimPolicy != core.PersistentVolumeReclaimDelete, nil
	}
	pv, err := d.kube.CoreV1().PersistentVolumes().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) && vol.Spec.Deleting {
		return false, nil // Our own deletion has removed it.
	}
	if err != nil {
		return false, unknown(err)
	}
	if pv.Spec.PersistentVolumeReclaimPolicy != core.PersistentVolumeReclaimDelete {
		return true, nil
	}
	return false, checkPV(vol, pv, "")
}

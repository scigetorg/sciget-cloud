// Modified by SciGet Contributors from upstream commit c0b3e12c: the deletion intent is in
// the spec.

package driver

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	policy "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func helperName(vol *Volume) string { return vol.Name + "-" + strconv.FormatInt(vol.Status.Epoch, 10) }

func (d *Driver) exportPath(vol *Volume) string {
	return filepath.Join(d.cfg.Root, "exports", vol.Name, strconv.FormatInt(vol.Status.Epoch, 10))
}

func (d *Driver) ControllerPublishVolume(
	ctx context.Context,
	req *csi.ControllerPublishVolumeRequest,
) (*csi.ControllerPublishVolumeResponse, error) {
	if err := checkID(req.VolumeId); err != nil {
		return nil, err
	}
	if req.NodeId == "" {
		return nil, status.Error(codes.InvalidArgument, "node ID is required")
	}
	unlock, err := d.lock(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	vol, err := d.startAttach(ctx, req)
	if err != nil {
		return nil, err
	}
	err = wait(ctx, func() (bool, error) {
		pod, err := d.ensureHelper(ctx, vol)
		if err != nil {
			return false, err
		}
		return podReady(pod), nil
	})
	if err != nil {
		return nil, err
	}
	return &csi.ControllerPublishVolumeResponse{PublishContext: map[string]string{
		"epoch": strconv.FormatInt(vol.Status.Epoch, 10),
	}}, nil
}

func (d *Driver) startAttach(ctx context.Context, req *csi.ControllerPublishVolumeRequest) (*Volume, error) {
	vol, err := d.store.Get(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	if err := d.checkAccess(ctx, vol, req.NodeId); err != nil {
		return nil, err
	}
	return d.store.Change(ctx, req.VolumeId, func(v *Volume) error {
		return assignNode(v, req)
	})
}

func assignNode(vol *Volume, req *csi.ControllerPublishVolumeRequest) error {
	if err := matchCap(vol, req.VolumeCapability); err != nil {
		return err
	}
	if vol.Spec.Deleting || vol.Status.Detaching || !vol.DeletionTimestamp.IsZero() {
		return status.Error(codes.Aborted, "volume is detaching or deleting")
	}
	if vol.Status.Node != "" && vol.Status.Node != req.NodeId {
		return status.Errorf(codes.FailedPrecondition, "volume is attached to node %s", vol.Status.Node)
	}
	if vol.Status.PVUID == "" {
		return status.Error(codes.FailedPrecondition, "backing volume is not provisioned")
	}
	if vol.Status.Node == "" {
		vol.Status.Node = req.NodeId
		vol.Status.Epoch++
	}
	return nil
}

func podReady(pod *core.Pod) bool {
	if !pod.DeletionTimestamp.IsZero() {
		return false
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == core.PodReady && cond.Status == core.ConditionTrue {
			return true
		}
	}
	return false
}

func (d *Driver) ensureHelper(ctx context.Context, want *Volume) (*core.Pod, error) {
	vol, err := d.loadAttach(ctx, want)
	if err != nil {
		return nil, err
	}
	if err := d.ensureBudget(ctx, vol); err != nil {
		return nil, err
	}
	pod, err := d.ensurePod(ctx, vol)
	if err != nil {
		return nil, err
	}
	if err := checkHelper(vol, pod); err != nil {
		return nil, err
	}
	return pod, d.recordHelper(ctx, vol, pod)
}

func (d *Driver) loadAttach(ctx context.Context, want *Volume) (*Volume, error) {
	vol, err := d.store.Get(ctx, want.Name)
	if err != nil {
		return nil, err
	}
	if vol.Status.Node != want.Status.Node || vol.Status.Epoch != want.Status.Epoch ||
		vol.Status.Detaching || vol.Spec.Deleting {
		return nil, status.Error(codes.Aborted, "attachment changed")
	}
	return vol, nil
}

func (d *Driver) ensurePod(ctx context.Context, vol *Volume) (*core.Pod, error) {
	api := d.kube.CoreV1().Pods(d.cfg.Namespace)
	pod, err := api.Get(ctx, helperName(vol), metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		return pod, err
	}
	if vol.Status.HelperUID != "" && vol.Status.Stage != "" {
		return nil, status.Error(
			codes.FailedPrecondition,
			"active helper disappeared; unstage before replacement",
		)
	}
	pod, err = api.Create(ctx, d.helperPod(vol), metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return api.Get(ctx, helperName(vol), metav1.GetOptions{})
	}
	return pod, err
}

func checkHelper(vol *Volume, pod *core.Pod) error {
	if pod.Labels[Group+"/volume"] != vol.Name || len(pod.OwnerReferences) != 1 ||
		pod.OwnerReferences[0].UID != vol.UID {
		return status.Error(codes.FailedPrecondition, "helper ownership differs")
	}
	if pod.Spec.NodeName != "" && pod.Spec.NodeName != vol.Status.Node {
		return status.Error(codes.FailedPrecondition, "helper is on the wrong node")
	}
	return nil
}

func (d *Driver) recordHelper(ctx context.Context, vol *Volume, pod *core.Pod) error {
	_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.Node != vol.Status.Node || v.Status.Epoch != vol.Status.Epoch || v.Status.Detaching {
			return status.Error(codes.Aborted, "attachment changed")
		}
		if v.Status.HelperUID != "" && v.Status.HelperUID != string(pod.UID) && v.Status.Stage != "" {
			return status.Error(codes.FailedPrecondition, "active helper identity changed")
		}
		v.Status.HelperUID = string(pod.UID)
		return nil
	})
	return err
}

func (d *Driver) ensureBudget(ctx context.Context, vol *Volume) error {
	min := intstr.FromInt32(1)
	_, err := d.kube.PolicyV1().PodDisruptionBudgets(d.cfg.Namespace).Create(ctx, &policy.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:            helperName(vol),
			Namespace:       d.cfg.Namespace,
			OwnerReferences: owner(vol),
		},
		Spec: policy.PodDisruptionBudgetSpec{MinAvailable: &min, Selector: &metav1.LabelSelector{
			MatchLabels: map[string]string{Group + "/helper": helperName(vol)},
		}},
	}, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

func (d *Driver) ControllerUnpublishVolume(
	ctx context.Context,
	req *csi.ControllerUnpublishVolumeRequest,
) (*csi.ControllerUnpublishVolumeResponse, error) {
	if err := checkID(req.VolumeId); err != nil {
		return nil, err
	}
	unlock, err := d.lock(ctx, req.VolumeId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	vol, err := d.startDetach(ctx, req.VolumeId, req.NodeId)
	if err != nil {
		return nil, err
	}
	if vol == nil {
		return &csi.ControllerUnpublishVolumeResponse{}, nil
	}
	err = wait(ctx, func() (bool, error) { return d.releaseHelper(ctx, vol) })
	if err != nil {
		return nil, err
	}
	if err := d.finishDetach(ctx, vol); err != nil {
		return nil, err
	}
	return &csi.ControllerUnpublishVolumeResponse{}, nil
}

func (d *Driver) startDetach(ctx context.Context, id, node string) (*Volume, error) {
	vol, err := d.store.Get(ctx, id)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if vol.Status.Node == "" || node != "" && vol.Status.Node != node {
		return nil, nil
	}
	return d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.Stage != "" {
			return status.Error(codes.FailedPrecondition, "node must unstage before backing detach")
		}
		v.Status.Detaching = true
		return nil
	})
}

func (d *Driver) finishDetach(ctx context.Context, vol *Volume) error {
	_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.Epoch != vol.Status.Epoch || v.Status.Stage != "" {
			return status.Error(codes.Aborted, "attachment changed")
		}
		v.Status.Node, v.Status.HelperUID, v.Status.Path = "", "", ""
		v.Status.Detaching = false
		return nil
	})
	return err
}

func (d *Driver) releaseHelper(ctx context.Context, vol *Volume) (bool, error) {
	absent, err := d.deleteHelper(ctx, vol)
	if err != nil || !absent {
		return false, err
	}
	detached, err := d.backingDetached(ctx, vol)
	if err != nil || !detached {
		return false, err
	}
	if err := d.deleteBudget(ctx, vol); err != nil {
		return false, err
	}
	return true, nil
}

func (d *Driver) deleteHelper(ctx context.Context, vol *Volume) (bool, error) {
	api := d.kube.CoreV1().Pods(d.cfg.Namespace)
	pod, err := api.Get(ctx, helperName(vol), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if vol.Status.HelperUID != "" && string(pod.UID) != vol.Status.HelperUID {
		return false, status.Error(codes.FailedPrecondition, "helper identity changed")
	}
	if !pod.DeletionTimestamp.IsZero() {
		return false, nil
	}
	err = api.Delete(ctx, pod.Name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &pod.UID},
	})
	return false, err
}

func (d *Driver) backingDetached(ctx context.Context, vol *Volume) (bool, error) {
	attachments, err := d.kube.StorageV1().VolumeAttachments().List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, err
	}
	for _, attachment := range attachments.Items {
		if attachment.Spec.Source.PersistentVolumeName != nil &&
			*attachment.Spec.Source.PersistentVolumeName == vol.Status.PV &&
			attachment.Spec.NodeName == vol.Status.Node {
			return false, nil
		}
	}
	return true, nil
}

func (d *Driver) deleteBudget(ctx context.Context, vol *Volume) error {
	err := d.kube.PolicyV1().
		PodDisruptionBudgets(d.cfg.Namespace).
		Delete(ctx, helperName(vol), metav1.DeleteOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete helper budget: %w", err)
	}
	return nil
}

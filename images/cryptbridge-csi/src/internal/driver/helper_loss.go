// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"context"
	"errors"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// errHelperLost names a section of images/cryptbridge-csi/README.md.
var errHelperLost = status.Error(codes.FailedPrecondition,
	`the helper pod of this volume was lost; follow "When the helper pod is lost" in the README`)

// podGone reports whether the API server itself says that this pod does not exist. A
// proxy or a server that is starting can answer any request with a plain 404.
func podGone(err error, name string) bool {
	var api apierrors.APIStatus
	if !apierrors.IsNotFound(err) || apierrors.IsUnexpectedServerError(err) || !errors.As(err, &api) {
		return false
	}
	details := api.Status().Details
	return details != nil && details.Kind == "pods" && details.Name == name
}

// missingHelper handles the failed lookup of a helper pod that existed before. An
// attachment never gets a second one. If the node may still use the volume, it reports
// the loss and marks the record, which refuses new stage and publish calls until an
// operator clears the mark. It leaves the open volume alone.
func (d *Driver) missingHelper(ctx context.Context, vol *Volume, cause error) error {
	if !podGone(cause, helperName(vol)) {
		return status.Error(codes.Unavailable, "cannot tell whether the helper pod still exists")
	}
	if vol.Status.Stage == "" {
		return status.Error(codes.FailedPrecondition, "the helper pod is gone; the volume must be detached first")
	}
	if vol.Status.HelperLost {
		return errHelperLost
	}
	slog.Error("helper pod is lost", "volume", vol.Name, "node", vol.Status.Node, "pod", helperName(vol))
	now := metav1.Now()
	_, err := d.kube.CoreV1().Events(d.cfg.Namespace).Create(ctx, &core.Event{
		ObjectMeta: metav1.ObjectMeta{Name: helperName(vol) + "-lost", Namespace: d.cfg.Namespace},
		InvolvedObject: core.ObjectReference{
			APIVersion: Group + "/v1alpha1", Kind: "CryptVolume",
			Namespace: d.cfg.Namespace, Name: vol.Name, UID: vol.UID,
		},
		Type: core.EventTypeWarning, Reason: "HelperPodLost",
		Message: "The helper pod " + helperName(vol) + " on node " + vol.Status.Node +
			" is gone, but the volume may still be in use there",
		Source: core.EventSource{Component: d.cfg.Name}, FirstTimestamp: now, LastTimestamp: now, Count: 1,
	}, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		slog.Warn("cannot report the lost helper pod as an event", "volume", vol.Name)
	}
	_, err = d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.Epoch != vol.Status.Epoch || v.Status.HelperUID != vol.Status.HelperUID || v.Status.Stage == "" {
			return status.Error(codes.Aborted, "attachment changed")
		}
		v.Status.HelperLost = true
		return nil
	})
	if err != nil {
		return err
	}
	return errHelperLost
}

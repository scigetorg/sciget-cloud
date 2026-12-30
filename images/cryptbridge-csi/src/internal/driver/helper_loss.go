// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// watchHelpers checks the helper pod of every volume that is open on this node. The
// helper keeps the backing volume attached. Without it, the volume can disappear or
// move to another node while the mapper still accepts writes.
func (d *Driver) watchHelpers(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		entries, err := os.ReadDir(mapper(""))
		if err != nil {
			slog.Warn("cannot list open volumes")
			continue
		}
		for _, entry := range entries {
			if !idPattern.MatchString(entry.Name()) {
				continue
			}
			if err := d.checkOpenVolume(ctx, entry.Name()); err != nil {
				slog.Warn("cannot check an open volume", "volume", entry.Name(), "error", err)
			}
		}
	}
}

func (d *Driver) checkOpenVolume(ctx context.Context, id string) error {
	job, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	unlock, err := d.nodeLock(job, id)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil // The volume is being staged or unstaged. Look again later.
	}
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := os.Stat(mapper(id)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	vol, err := d.store.Get(job, id)
	if err != nil {
		return err
	}
	reason, err := d.helperLoss(job, vol)
	if err != nil || reason == "" {
		return err
	}
	return d.stopVolume(ctx, vol, reason)
}

// helperLoss says why the backing volume is no longer safely attached to this node,
// or nothing if it is. An unreachable API server is an error and not a loss.
func (d *Driver) helperLoss(ctx context.Context, vol *Volume) (string, error) {
	if vol.Status.Node != d.cfg.Node {
		return "the volume is not assigned to this node", nil
	}
	pod, err := d.kube.CoreV1().Pods(d.cfg.Namespace).Get(ctx, helperName(vol), metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return "the helper pod is gone", nil
	case err != nil:
		return "", err
	case string(pod.UID) != vol.Status.HelperUID:
		return "the helper pod was replaced", nil
	case !pod.DeletionTimestamp.IsZero():
		return "the helper pod is being deleted", nil
	case pod.Status.Phase == core.PodFailed || pod.Status.Phase == core.PodSucceeded:
		return "the helper pod has ended", nil
	}
	return "", nil
}

// stopVolume makes all further I/O fail and lets go of the backing device. It does not
// flush first, because the disk may already belong to another node. The volume stays
// failed until its pods are gone and the node has unstaged it.
func (d *Driver) stopVolume(ctx context.Context, vol *Volume, reason string) error {
	if _, err := mapperDir(vol); err != nil {
		return err
	}
	if _, err := run(ctx, "", "dmsetup", "wipe_table", "--noflush", "--nolockfs", vol.Name); err != nil {
		return err
	}
	slog.Error("stopped all I/O of a volume", "volume", vol.Name, "node", d.cfg.Node, "reason", reason)
	if vol.Status.Node != d.cfg.Node || vol.Status.Stage == "failed" {
		return nil
	}
	_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
		if v.Status.Node == vol.Status.Node && v.Status.Epoch == vol.Status.Epoch {
			v.Status.Stage = "failed"
		}
		return nil
	})
	return err
}

// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func count(kube *fake.Clientset, verb, resource string) int {
	n := 0
	for _, action := range kube.Actions() {
		if action.Matches(verb, resource) {
			n++
		}
	}
	return n
}

func removeHelper(t *testing.T, kube *fake.Clientset, vol *Volume) {
	t.Helper()
	err := kube.CoreV1().Pods("system").Delete(context.Background(), helperName(vol), metav1.DeleteOptions{})
	if err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, d *Driver, vol *Volume) *Volume {
	t.Helper()
	after, err := d.store.Get(context.Background(), vol.Name)
	if err != nil {
		t.Fatal(err)
	}
	return after
}

func TestLostHelperIsReportedOnce(t *testing.T) {
	d, kube, vol := helperFixture(t)
	ctx := context.Background()
	removeHelper(t, kube, vol)
	kube.ClearActions()
	for range 3 {
		d.syncVolumes(ctx)
	}
	want := vol.Status
	want.HelperLost = true
	if after := get(t, d, vol); after.Status != want {
		t.Fatalf("got status %+v; want only the mark", after.Status)
	}
	if n := count(kube, "create", "pods"); n != 0 {
		t.Fatalf("created %d replacements", n)
	}
	events, err := kube.CoreV1().Events("system").List(ctx, metav1.ListOptions{})
	if err != nil || len(events.Items) != 1 || count(kube, "create", "events") != 1 {
		t.Fatalf("events: %+v, %v", events, err)
	}
	if e := events.Items[0]; e.InvolvedObject.UID != vol.UID || e.InvolvedObject.Name != vol.Name ||
		e.Reason != "HelperPodLost" {
		t.Fatalf("the event is not about the record: %+v", e)
	}
}

func TestMarkedVolumeDoesNotGrow(t *testing.T) {
	d, kube, vol := helperFixture(t)
	resizePVs(kube)
	ctx := context.Background()
	expand := func() error {
		_, err := d.ControllerExpandVolume(ctx, &csi.ControllerExpandVolumeRequest{
			VolumeId: vol.Name, CapacityRange: &csi.CapacityRange{RequiredBytes: 2 * vol.Spec.Bytes},
		})
		return err
	}
	mark := func(lost bool) {
		t.Helper()
		_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error { v.Status.HelperLost = lost; return nil })
		if err != nil {
			t.Fatal(err)
		}
	}
	refused := func(when string) {
		t.Helper()
		if err := expand(); !errors.Is(err, errHelperLost) {
			t.Fatalf("%s: %v", when, err)
		}
		if after := get(t, d, vol); after.Spec != vol.Spec || after.Status.Bytes != vol.Status.Bytes {
			t.Fatalf("%s: the record grew: %+v", when, after)
		}
		if count(kube, "update", "persistentvolumeclaims") != 0 {
			t.Fatalf("%s: the backing PVC changed", when)
		}
	}
	mark(true)
	refused("marked before")

	// The mark arrives between the first read of the record and the change.
	mark(false)
	api := d.store.api
	d.store.api = conflictOnce{api, new(bool), func() { d.store.api = api; mark(true) }}
	refused("marked meanwhile")
	mark(false)
	if err := expand(); err != nil || get(t, d, vol).Spec.Bytes != 2*vol.Spec.Bytes {
		t.Fatalf("cannot grow without the mark: %v", err)
	}
}

// conflictOnce lets another writer win before the first update.
type conflictOnce struct {
	dynamic.ResourceInterface
	done *bool
	run  func()
}

func (c conflictOnce) Update(
	ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string,
) (*unstructured.Unstructured, error) {
	if !*c.done {
		*c.done = true
		c.run()
		return nil, apierrors.NewConflict(volumeResource.GroupResource(), obj.GetName(), errors.New("changed"))
	}
	return c.ResourceInterface.Update(ctx, obj, opts, sub...)
}

// failOnce loses the first write.
type failOnce struct {
	dynamic.ResourceInterface
	done *bool
}

func (f failOnce) Update(
	ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string,
) (*unstructured.Unstructured, error) {
	if !*f.done {
		*f.done = true
		return nil, errors.New("timeout")
	}
	return f.ResourceInterface.Update(ctx, obj, opts, sub...)
}

func TestLossIsMarkedLater(t *testing.T) {
	d, kube, vol := helperFixture(t)
	removeHelper(t, kube, vol)
	d.store.api = failOnce{d.store.api, new(bool)}
	d.syncVolumes(context.Background())
	if get(t, d, vol).Status.HelperLost {
		t.Fatal("marked although the write failed")
	}
	d.syncVolumes(context.Background())
	if !get(t, d, vol).Status.HelperLost {
		t.Fatal("the next round did not mark the loss")
	}
}

// The mark matters more than the event.
func TestLossIsMarkedWithoutEvent(t *testing.T) {
	d, kube, vol := helperFixture(t)
	removeHelper(t, kube, vol)
	kube.PrependReactor("create", "events", func(ktest.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("no events")
	})
	d.syncVolumes(context.Background())
	if !get(t, d, vol).Status.HelperLost {
		t.Fatal("the loss is not marked")
	}
}

func TestDoubtIsNoLoss(t *testing.T) {
	pods := schema.GroupResource{Resource: "pods"}
	for name, cause := range map[string]func(string) error{
		"plain 404": func(name string) error {
			return apierrors.NewGenericServerResponse(http.StatusNotFound, "get", pods, name, "404 page not found", 0, true)
		},
		"another pod":      func(string) error { return apierrors.NewNotFound(pods, "other") },
		"another resource": func(name string) error { return apierrors.NewNotFound(schema.GroupResource{Resource: "x"}, name) },
		"no details": func(string) error {
			return &apierrors.StatusError{ErrStatus: metav1.Status{Reason: metav1.StatusReasonNotFound}}
		},
		"timeout":       func(string) error { return context.DeadlineExceeded },
		"no connection": func(string) error { return errors.New("connection refused") },
		"server error":  func(string) error { return apierrors.NewInternalError(errors.New("etcd")) },
	} {
		t.Run(name, func(t *testing.T) {
			d, kube, vol := helperFixture(t)
			removeHelper(t, kube, vol)
			kube.PrependReactor("get", "pods", func(ktest.Action) (bool, runtime.Object, error) {
				return true, nil, cause(helperName(vol))
			})
			kube.ClearActions()
			ctx := context.Background()
			d.syncVolumes(ctx)
			if after := get(t, d, vol); after.Status != vol.Status {
				t.Fatalf("changed the record: %+v", after.Status)
			}
			if count(kube, "create", "pods") != 0 || count(kube, "create", "events") != 0 {
				t.Fatalf("acted on it: %v", kube.Actions())
			}
			// Nor does it count as the end of the pod at detach.
			vol.Status.Stage = ""
			if done, err := d.deleteHelper(ctx, vol); err == nil || done {
				t.Fatalf("took the pod for deleted: %t, %v", done, err)
			}
		})
	}
}

// A marked volume accepts nothing new until an operator clears the mark. It can still
// be unstaged and detached.
func TestMarkedVolumeStaysClosed(t *testing.T) {
	d, kube, vol := helperFixture(t)
	ctx := context.Background()
	d.cfg.Kubelet = t.TempDir()
	stage := filepath.Join(d.cfg.Kubelet, "stage")
	_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error { v.Status.Path = stage; return nil })
	if err != nil {
		t.Fatal(err)
	}
	removeHelper(t, kube, vol)
	d.syncVolumes(ctx)
	secrets := map[string]string{"passphrase": testKey}
	calls := map[string]func() error{
		"stage": func() error {
			_, err := d.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{
				VolumeId: vol.Name, StagingTargetPath: stage, VolumeCapability: capability("ext4"), Secrets: secrets,
			})
			return err
		},
		"publish": func() error {
			_, err := d.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{
				VolumeId: vol.Name, StagingTargetPath: stage, TargetPath: filepath.Join(d.cfg.Kubelet, "pod"),
				VolumeCapability: capability("ext4"),
			})
			return err
		},
		"expand": func() error {
			_, err := d.NodeExpandVolume(ctx, &csi.NodeExpandVolumeRequest{
				VolumeId: vol.Name, VolumePath: stage, Secrets: secrets,
				CapacityRange: &csi.CapacityRange{RequiredBytes: vol.Status.Bytes},
			})
			return err
		},
	}
	refused := func(when string) {
		t.Helper()
		for name, call := range calls {
			if err := call(); !errors.Is(err, errHelperLost) {
				t.Fatalf("%s: %s: %v", when, name, err)
			}
		}
	}
	refused("after the loss")

	if _, err := d.NodeUnstageVolume(ctx, &csi.NodeUnstageVolumeRequest{
		VolumeId: vol.Name, StagingTargetPath: stage,
	}); err != nil {
		t.Fatal(err)
	}
	detach := &csi.ControllerUnpublishVolumeRequest{VolumeId: vol.Name, NodeId: "node-a"}
	if _, err := d.ControllerUnpublishVolume(ctx, detach); err != nil {
		t.Fatal(err)
	}
	assertDetached(t, d, vol)
	attach := &csi.ControllerPublishVolumeRequest{
		VolumeId: vol.Name, NodeId: "node-a", VolumeCapability: capability("ext4"),
	}
	if _, err := d.ControllerPublishVolume(ctx, attach); err != nil {
		t.Fatal(err)
	}
	refused("after a new attachment")
	_, err = d.store.Change(ctx, vol.Name, func(v *Volume) error { v.Status.HelperLost = false; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := calls["publish"](); errors.Is(err, errHelperLost) {
		t.Fatal("refused after the mark was cleared")
	}
}

// The README procedure for a dead node: the operator patches the record and deletes
// the pod. Nothing may create it again in between.
func TestDeadNodeRecovery(t *testing.T) {
	d, kube, vol := helperFixture(t)
	ctx := context.Background()
	kube.ClearActions()
	_, err := d.store.Change(ctx, vol.Name, func(v *Volume) error {
		v.Status.Stage, v.Status.Path, v.Status.Detaching = "", "", true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	d.syncVolumes(ctx)
	removeHelper(t, kube, vol)
	d.syncVolumes(ctx)
	if n := count(kube, "create", "pods"); n != 0 {
		t.Fatalf("created %d replacements", n)
	}
	detach := &csi.ControllerUnpublishVolumeRequest{VolumeId: vol.Name, NodeId: "node-a"}
	if _, err := d.ControllerUnpublishVolume(ctx, detach); err != nil {
		t.Fatal(err)
	}
	assertDetached(t, d, vol)
}

// Without a stage, a lost pod is not worth a mark, but the attachment gets no other pod.
func TestAttachmentGetsOneHelper(t *testing.T) {
	d, kube, vol := detachFixture(t)
	ctx := context.Background()
	removeHelper(t, kube, vol)
	kube.ClearActions()
	if _, err := d.ensureHelper(ctx, vol); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v", err)
	}
	if count(kube, "create", "pods") != 0 || get(t, d, vol).Status.HelperLost {
		t.Fatal("replaced or marked it")
	}
	replacement := d.helperPod(vol)
	replacement.UID = "replacement"
	if err := kube.Tracker().Add(replacement); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ensureHelper(ctx, vol); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("adopted a replacement: %v", err)
	}
	detach := &csi.ControllerUnpublishVolumeRequest{VolumeId: vol.Name, NodeId: "node-a"}
	if _, err := d.ControllerUnpublishVolume(ctx, detach); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("detached with a replacement: %v", err)
	}
	removeHelper(t, kube, vol)
	if _, err := d.ControllerUnpublishVolume(ctx, detach); err != nil {
		t.Fatal(err)
	}
	assertDetached(t, d, vol)
}

// kubectl drain evicts only pods with a controller, and the eviction API asks the
// budget. So the budget has to exist for as long as the pod does.
func TestDrainWaitsForHelper(t *testing.T) {
	d, kube, vol := helperFixture(t)
	d.cfg.HelperPriority = "system-node-critical"
	pod := d.helperPod(vol)
	if ref := metav1.GetControllerOf(pod); ref == nil || ref.UID != vol.UID {
		t.Fatalf("the helper has no controller: %+v", pod.OwnerReferences)
	}
	if pod.Spec.PriorityClassName != "system-node-critical" {
		t.Fatalf("priority class is %q", pod.Spec.PriorityClassName)
	}
	order := func(verb string) (budget, helper int) {
		budget, helper = -1, -1
		for i, action := range kube.Actions() {
			if action.Matches(verb, "poddisruptionbudgets") && budget < 0 {
				budget = i
			}
			if action.Matches(verb, "pods") && helper < 0 {
				helper = i
			}
		}
		return budget, helper
	}
	if budget, helper := order("create"); budget < 0 || helper < budget {
		t.Fatalf("budget is request %d, pod is request %d", budget, helper)
	}
	ctx := context.Background()
	if _, err := d.store.Change(ctx, vol.Name, func(v *Volume) error { v.Status.Stage = ""; return nil }); err != nil {
		t.Fatal(err)
	}
	// The kubelet needs a while to stop the pod.
	kube.PrependReactor("delete", "pods", func(ktest.Action) (bool, runtime.Object, error) {
		pod, err := kube.Tracker().Get(core.SchemeGroupVersion.WithResource("pods"), "system", helperName(vol))
		if err != nil {
			return true, nil, err
		}
		pod = pod.DeepCopyObject()
		now := metav1.Now()
		pod.(*core.Pod).DeletionTimestamp = &now
		return true, nil, kube.Tracker().Update(core.SchemeGroupVersion.WithResource("pods"), pod, "system")
	})
	for range 2 {
		if done, err := d.releaseHelper(ctx, get(t, d, vol)); err != nil || done {
			t.Fatalf("finished while the pod runs: %t, %v", done, err)
		}
	}
	if count(kube, "delete", "poddisruptionbudgets") != 0 {
		t.Fatal("removed the budget while the pod runs")
	}
}

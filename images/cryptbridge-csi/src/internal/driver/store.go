// Modified by SciGet Contributors from upstream commit c0b3e12c: the deletion intent is in
// the spec, the status is written through its own subresource, and it holds the CSI
// identity of the backing volume. A change returns an error if an interrupted request
// leaves the update unconfirmed.

package driver

import (
	"context"
	"encoding/json"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/util/retry"
)

const (
	Group             = "cryptbridge.csi.local"
	Finalizer         = Group + "/storage"
	HeaderBytes int64 = 16 * 1024 * 1024
)

var volumeResource = schema.GroupVersionResource{
	Group: Group, Version: "v1alpha1", Resource: "cryptvolumes",
}

type Volume struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata"`
	Spec              VolumeSpec   `json:"spec"`
	Status            VolumeStatus `json:"status,omitempty"`
}

type VolumeSpec struct {
	Name      string `json:"name"`
	BaseClass string `json:"baseClass"`
	Mode      string `json:"mode"`
	FS        string `json:"fs,omitempty"`
	Bytes     int64  `json:"bytes"`
	UUID      string `json:"uuid"`
	Deleting  bool   `json:"deleting,omitempty"`
}

type VolumeStatus struct {
	PVCUID    string `json:"pvcUID,omitempty"`
	PV        string `json:"pv,omitempty"`
	PVUID     string `json:"pvUID,omitempty"`
	Driver    string `json:"driver,omitempty"`
	Handle    string `json:"handle,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	Node      string `json:"node,omitempty"`
	Epoch     int64  `json:"epoch,omitempty"`
	HelperUID string `json:"helperUID,omitempty"`
	Stage     string `json:"stage,omitempty"`
	Path      string `json:"path,omitempty"`
	Init      string `json:"init,omitempty"`
	FSInit    string `json:"fsInit,omitempty"`
	Detaching bool   `json:"detaching,omitempty"`
}

type Store struct{ api dynamic.ResourceInterface }

func NewStore(client dynamic.Interface, namespace string) *Store {
	return &Store{api: client.Resource(volumeResource).Namespace(namespace)}
}

func decode(obj *unstructured.Unstructured) (*Volume, error) {
	data, err := json.Marshal(obj.Object)
	if err != nil {
		return nil, err
	}
	var vol Volume
	if err := json.Unmarshal(data, &vol); err != nil {
		return nil, err
	}
	return &vol, nil
}

func encode(vol *Volume) (*unstructured.Unstructured, error) {
	data, err := json.Marshal(vol)
	if err != nil {
		return nil, err
	}
	obj := &unstructured.Unstructured{}
	if err := json.Unmarshal(data, &obj.Object); err != nil {
		return nil, err
	}
	return obj, nil
}

func (s *Store) Get(ctx context.Context, id string) (*Volume, error) {
	obj, err := s.api.Get(ctx, id, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return decode(obj)
}

func (s *Store) Create(ctx context.Context, vol *Volume) (*Volume, error) {
	vol.APIVersion, vol.Kind = Group+"/v1alpha1", "CryptVolume"
	vol.Finalizers = []string{Finalizer}
	obj, err := encode(vol)
	if err != nil {
		return nil, err
	}
	obj, err = s.api.Create(ctx, obj, metav1.CreateOptions{})
	if err != nil {
		return nil, err
	}
	return decode(obj)
}

// Change writes the status only. It is all that the node account may write.
func (s *Store) Change(ctx context.Context, id string, fn func(*Volume) error) (*Volume, error) {
	return s.change(ctx, id, fn, "status")
}

// ChangeSpec writes everything but the status. Only the controller may do so.
func (s *Store) ChangeSpec(ctx context.Context, id string, fn func(*Volume) error) (*Volume, error) {
	return s.change(ctx, id, fn)
}

// change retries the transaction against current state, never a stale snapshot.
func (s *Store) change(
	ctx context.Context, id string, fn func(*Volume) error, sub ...string,
) (*Volume, error) {
	var result *Volume
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		vol, err := s.Get(ctx, id)
		if err != nil {
			return err
		}
		if err := fn(vol); err != nil {
			return err
		}
		obj, err := encode(vol)
		if err != nil {
			return err
		}
		obj, err = s.api.Update(ctx, obj, metav1.UpdateOptions{}, sub...)
		if err != nil {
			return err
		}
		result, err = decode(obj)
		return err
	})
	// RetryOnConflict hides an expired deadline or a cancellation if no conflict came
	// before it. The API server may or may not have stored the update.
	if err == nil && result == nil {
		err = status.Error(codes.Unavailable, "change of the volume record was interrupted and is not confirmed")
	}
	return result, err
}

func (s *Store) List(ctx context.Context) ([]*Volume, error) {
	list, err := s.api.List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	vols := make([]*Volume, 0, len(list.Items))
	for i := range list.Items {
		vol, err := decode(&list.Items[i])
		if err != nil {
			return nil, fmt.Errorf("decode volume: %w", err)
		}
		vols = append(vols, vol)
	}
	return vols, nil
}

func (s *Store) Delete(ctx context.Context, id string) error {
	vol, err := s.ChangeSpec(ctx, id, func(v *Volume) error { v.Finalizers = nil; return nil })
	if err != nil {
		return err
	}
	return s.api.Delete(ctx, id, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &vol.UID},
	})
}

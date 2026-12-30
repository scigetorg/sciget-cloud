package driver

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestNodeExpandWaits(t *testing.T) {
	d, _, vol := helperFixture(t)
	ctx := context.Background()
	cases := []struct {
		name     string
		required int64
		limit    int64
		want     codes.Code
	}{
		{"backing expansion", vol.Status.Bytes + 4096, 0, codes.Unavailable},
		{"smaller limit", 0, vol.Status.Bytes - 4096, codes.OutOfRange},
		{"missing key", vol.Status.Bytes, vol.Status.Bytes, codes.InvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := d.NodeExpandVolume(ctx, &csi.NodeExpandVolumeRequest{
				VolumeId: vol.Name, VolumePath: filepath.Join(d.cfg.Kubelet, "stage"),
				VolumeCapability: capability("ext4"),
				CapacityRange: &csi.CapacityRange{
					RequiredBytes: tc.required, LimitBytes: tc.limit,
				},
			})
			if status.Code(err) != tc.want {
				t.Fatalf("node expansion precondition: %v; want %v", err, tc.want)
			}
			after, err := d.store.Get(ctx, vol.Name)
			if err != nil {
				t.Fatal(err)
			}
			if after.Status != vol.Status {
				t.Fatal("rejected node expansion changed the volume state")
			}
		})
	}
}

package driver

import (
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/mount-utils"
)

func TestPublishedMounts(t *testing.T) {
	source := mountSource{major: 253, minor: 7, devMajor: 0, devMinor: 5, root: "/dm-7"}
	cases := []struct {
		name  string
		entry mount.MountInfo
		want  codes.Code
	}{
		{"filesystem", mount.MountInfo{Major: 253, Minor: 7, Root: "/", MountPoint: "/data"},
			codes.FailedPrecondition},
		{"subdirectory", mount.MountInfo{Major: 253, Minor: 7, Root: "/subdir", MountPoint: "/data"},
			codes.FailedPrecondition},
		{"block", mount.MountInfo{Major: 0, Minor: 5, Root: "/dm-7", MountPoint: "/data"},
			codes.FailedPrecondition},
		{"filesystem stage", mount.MountInfo{Major: 253, Minor: 7, Root: "/", MountPoint: "/stage"},
			codes.OK},
		{"block stage", mount.MountInfo{Major: 0, Minor: 5, Root: "/dm-7", MountPoint: "/stage/block"},
			codes.OK},
		{"dev mount", mount.MountInfo{Major: 0, Minor: 5, Root: "/", MountPoint: "/dev"}, codes.OK},
		{"other filesystem", mount.MountInfo{Major: 253, Minor: 8, Root: "/", MountPoint: "/data"},
			codes.OK},
		{"other block", mount.MountInfo{Major: 0, Minor: 5, Root: "/dm-8", MountPoint: "/data"},
			codes.OK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			list := []mount.MountInfo{
				{Major: 253, Minor: 7, Root: "/", MountPoint: "/stage"}, tc.entry,
			}
			if err := source.checkMounts(list, "/stage"); status.Code(err) != tc.want {
				t.Fatalf("published mount check: %v; want %v", err, tc.want)
			}
		})
	}
}

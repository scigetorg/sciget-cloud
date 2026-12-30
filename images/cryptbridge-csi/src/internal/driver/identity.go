// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// identity says how the kernel names the volume behind a block device. The files are
// relative to the device in sysfs, and the first one that exists decides. We read
// sysfs and not /dev/disk/by-id, which holds links that udev may update late.
type identity struct {
	files []string
	match func(got, handle string) bool
}

// identities is keyed by the name of the backing CSI driver.
var identities = map[string]identity{
	// Nova sets the Cinder volume ID as the serial number. virtio-blk cuts it to 20
	// bytes, and virtio-scsi reports it in the VPD page 0x80.
	"cinder.csi.openstack.org": {
		files: []string{"serial", "device/vpd_pg80"},
		match: func(got, handle string) bool {
			return len(handle) == 36 && (got == handle || got == handle[:20])
		},
	},
	// The hostpath driver of the k3s proof attaches a file with the name of the volume.
	"hostpath.csi.k8s.io": {
		files: []string{"loop/backing_file"},
		match: func(got, handle string) bool { return handle != "" && filepath.Base(got) == handle },
	},
}

// checkIdentity fails unless the device with this sysfs directory is the backing
// volume that the controller recorded.
func checkIdentity(vol *Volume, dir string, unverified []string) error {
	if vol.Status.Driver == "" || vol.Status.Handle == "" {
		return status.Error(codes.FailedPrecondition, "backing volume identity is not recorded")
	}
	if slices.Contains(unverified, vol.Status.Driver) {
		return nil
	}
	rule, ok := identities[vol.Status.Driver]
	if !ok {
		return status.Errorf(codes.FailedPrecondition,
			"cannot verify the identity of a %s volume; see unverifiedBackingDrivers", vol.Status.Driver)
	}
	for _, file := range rule.files {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if filepath.Base(file) == "vpd_pg80" {
			if data, err = vpdSerial(data); err != nil {
				return err
			}
		}
		if got := strings.Trim(string(data), " \n\x00"); !rule.match(got, vol.Status.Handle) {
			return status.Errorf(codes.FailedPrecondition,
				"block device is volume %q, not the recorded backing volume %q", got, vol.Status.Handle)
		}
		return nil
	}
	return status.Error(codes.FailedPrecondition, "block device does not report which volume it is")
}

// vpdSerial returns the payload of a SCSI unit serial number page.
func vpdSerial(page []byte) ([]byte, error) {
	if len(page) < 4 || page[1] != 0x80 || len(page) < 4+int(binary.BigEndian.Uint16(page[2:4])) {
		return nil, status.Error(codes.FailedPrecondition, "invalid SCSI serial number page")
	}
	return page[4 : 4+int(binary.BigEndian.Uint16(page[2:4]))], nil
}

// sysfsDir returns the sysfs directory of a block device node.
func sysfsDir(device string) (string, error) {
	major, minor, err := deviceID(device)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("/sys/dev/block/%d:%d", major, minor), nil
}

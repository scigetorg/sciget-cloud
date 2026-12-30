// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// hostpathDir is where the hostpath driver of the k3s proof keeps its volumes.
const hostpathDir = "/csi-data-dir/"

var cinderID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// checkRecord refuses a provisioned record without the identity of its volume.
func checkRecord(vol *Volume) error {
	if vol.Status.Driver == "" || vol.Status.Handle == "" {
		return status.Error(codes.FailedPrecondition,
			"the record does not name its backing volume: it comes from an older driver, and there is no upgrade")
	}
	return nil
}

// heldPath names an open device for host tools. The number of a device cannot go to
// another disk while a descriptor is open, and a removed disk cannot be opened again.
func heldPath(file *os.File) string { return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), file.Fd()) }

// holdDevice opens the exported device if it is the backing volume of the record. The
// caller keeps it open for as long as it uses the device, and reaches it by heldPath.
func (d *Driver) holdDevice(vol *Volume, export *Export) (*os.File, error) {
	file, err := os.Open(filepath.Join(d.exportPath(vol), "device"))
	if err != nil {
		return nil, err
	}
	if err := d.checkHeld(vol, export, file); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func (d *Driver) checkHeld(vol *Volume, export *Export, file *os.File) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return err
	}
	if unix.Major(st.Rdev) != export.Major || unix.Minor(st.Rdev) != export.Minor {
		return status.Error(codes.FailedPrecondition, "exported device changed")
	}
	if err := checkRecord(vol); err != nil {
		return err
	}
	dir := filepath.Join(d.sysfs, "dev/block", fmt.Sprintf("%d:%d", export.Major, export.Minor))
	switch {
	case slices.Contains(d.cfg.Unverified, vol.Status.Driver):
		return nil
	case vol.Status.Driver == "cinder.csi.openstack.org":
		return checkCinder(d.sysfs, dir, vol.Status.Handle)
	case vol.Status.Driver == "hostpath.csi.k8s.io":
		return checkFile(dir, vol.Status.Handle)
	}
	return status.Errorf(codes.FailedPrecondition,
		"cannot verify the identity of a %s volume; see unverifiedBackingDrivers", vol.Status.Driver)
}

// checkCinder compares the Cinder volume ID, which Nova sets as the serial number of
// the disk. virtio-blk cuts it to 20 bytes, so no other disk of the node may start with
// the same.
func checkCinder(sysfs, dir, id string) error {
	if !cinderID.MatchString(id) {
		return status.Error(codes.FailedPrecondition, "the volume handle is not a Cinder volume ID")
	}
	got, full, err := diskID(dir)
	if err != nil {
		return err
	}
	if got == "" {
		return status.Error(codes.FailedPrecondition, "block device does not report which volume it is")
	}
	if full {
		if got != id {
			return otherVolume(got, id)
		}
		return nil
	}
	if got != id[:20] {
		return otherVolume(got, id)
	}
	if driver, err := os.Readlink(filepath.Join(dir, "device/driver")); err != nil || filepath.Base(driver) != "virtio_blk" {
		return status.Error(codes.FailedPrecondition, "block device has a cut serial number, but is not a virtio-blk disk")
	}
	return checkUnique(sysfs, got)
}

// diskID returns the SCSI serial number page of a disk, which holds the full ID, or else
// its serial number. We read sysfs and not /dev/disk/by-id, whose links udev may update
// late.
func diskID(dir string) (id string, full bool, err error) {
	page, err := os.ReadFile(filepath.Join(dir, "device/vpd_pg80"))
	if err == nil {
		if len(page) < 4 || page[1] != 0x80 || len(page) < 4+int(binary.BigEndian.Uint16(page[2:4])) {
			return "", false, status.Error(codes.FailedPrecondition, "invalid SCSI serial number page")
		}
		return trimSerial(page[4 : 4+int(binary.BigEndian.Uint16(page[2:4]))]), true, nil
	}
	if !os.IsNotExist(err) {
		return "", false, err
	}
	serial, err := os.ReadFile(filepath.Join(dir, "serial"))
	if err != nil && !os.IsNotExist(err) {
		return "", false, err
	}
	return trimSerial(serial), false, nil
}

func checkUnique(sysfs, prefix string) error {
	disks, err := filepath.Glob(filepath.Join(sysfs, "block/*"))
	if err != nil {
		return err
	}
	count := 0
	for _, dir := range disks {
		id, _, err := diskID(dir)
		if err != nil {
			return err
		}
		if strings.HasPrefix(id, prefix) {
			count++
		}
	}
	if count != 1 {
		return status.Errorf(codes.FailedPrecondition, "%d disks of this node have a serial number that starts with %q", count, prefix)
	}
	return nil
}

func checkFile(dir, handle string) error {
	data, err := os.ReadFile(filepath.Join(dir, "loop/backing_file"))
	if err != nil {
		return err
	}
	if got := strings.TrimSuffix(string(data), "\n"); got != hostpathDir+handle {
		return otherVolume(got, handle)
	}
	return nil
}

func trimSerial(data []byte) string { return strings.Trim(string(data), " \n\x00") }

func otherVolume(got, want string) error {
	return status.Errorf(codes.FailedPrecondition,
		"block device is volume %q, not the recorded backing volume %q", got, want)
}

package driver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

type Export struct {
	Volume    string `json:"volume"`
	VolumeUID string `json:"volumeUID"`
	PVCUID    string `json:"pvcUID"`
	PodUID    string `json:"podUID"`
	Node      string `json:"node"`
	Epoch     int64  `json:"epoch"`
	Major     uint32 `json:"major"`
	Minor     uint32 `json:"minor"`
}

func RunHelper(ctx context.Context, root string, export Export) error {
	if err := checkID(export.Volume); err != nil {
		return err
	}
	if export.PodUID == "" || export.VolumeUID == "" || export.PVCUID == "" || export.Node == "" ||
		export.Epoch < 1 {
		return errors.New("helper identity is incomplete")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	lock, err := fileLock(ctx, filepath.Join(root, ".lock"))
	if err != nil {
		return err
	}
	defer lock()
	major, minor, err := deviceID("/dev/base")
	if err != nil {
		return err
	}
	export.Major, export.Minor = major, minor
	path := filepath.Join(root, "device")
	mounter := newMounter()
	if err := bind(mounter, "/dev/base", path, true, false); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(root, "ready.json"), export); err != nil {
		return err
	}
	<-ctx.Done()
	if err := os.Remove(filepath.Join(root, "ready.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return unmount(mounter, path)
}

func CheckExport(root string) (*Export, error) {
	data, err := os.ReadFile(filepath.Join(root, "ready.json"))
	if err != nil {
		return nil, err
	}
	var export Export
	if err := json.Unmarshal(data, &export); err != nil {
		return nil, err
	}
	path := filepath.Join(root, "device")
	ok, err := mounted(path)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("export is not mounted")
	}
	major, minor, err := deviceID(path)
	if err != nil {
		return nil, err
	}
	if export.Major != major || export.Minor != minor {
		return nil, errors.New("exported device identity changed")
	}
	return &export, nil
}

func fileLock(ctx context.Context, path string) (func(), error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = unix.Flock(int(file.Fd()), unix.LOCK_UN); _ = file.Close() }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			file.Close()
			return nil, fmt.Errorf("lock volume: %w", err)
		}
		select {
		case <-ctx.Done():
			file.Close()
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

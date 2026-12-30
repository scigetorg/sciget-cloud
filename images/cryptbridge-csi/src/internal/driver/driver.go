// Modified by SciGet Contributors from upstream commit c0b3e12c: more settings,
// and the node watches the helper pods.

package driver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes"
	"k8s.io/mount-utils"
)

var Version = "dev"

type Config struct {
	Name         string
	Endpoint     string
	Namespace    string
	Node         string
	Image        string
	Root         string
	Kubelet      string
	HelperCPU    string
	HelperMemory string
	PullSecret   string
	Tolerations  []core.Toleration
	Unverified   []string
	MaxVolumes   int64

	HelperPriority string
}

type Driver struct {
	csi.UnimplementedIdentityServer
	csi.UnimplementedControllerServer
	csi.UnimplementedNodeServer
	cfg   Config
	kube  kubernetes.Interface
	store *Store
	mount *mount.SafeFormatAndMount
	mu    sync.Mutex
	locks map[string]*sync.Mutex

	// verifyDevice is backingDevice. Tests without a block device replace it.
	verifyDevice func(context.Context, *Volume) (string, error)
}

func New(cfg Config, kube kubernetes.Interface, store *Store) *Driver {
	d := &Driver{cfg: cfg, kube: kube, store: store,
		mount: newMounter(), locks: map[string]*sync.Mutex{}}
	d.verifyDevice = d.backingDevice
	return d
}

func (d *Driver) getLock(id string) *sync.Mutex {
	d.mu.Lock()
	lock, ok := d.locks[id]
	if !ok {
		lock = &sync.Mutex{}
		d.locks[id] = lock
	}
	d.mu.Unlock()
	return lock
}

func (d *Driver) lock(ctx context.Context, id string) (func(), error) {
	lock := d.getLock(id)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if lock.TryLock() {
			return lock.Unlock, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (d *Driver) tryLock(id string) (func(), bool) {
	lock := d.getLock(id)
	if !lock.TryLock() {
		return nil, false
	}
	return lock.Unlock, true
}

func (d *Driver) Serve(ctx context.Context, mode string) error {
	path := strings.TrimPrefix(d.cfg.Endpoint, "unix://")
	if !filepath.IsAbs(path) {
		return errors.New("endpoint must be an absolute Unix socket path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := grpc.NewServer(grpc.UnaryInterceptor(logRPC))
	csi.RegisterIdentityServer(server, d)
	if mode == "controller" {
		csi.RegisterControllerServer(server, d)
		go d.reconcile(ctx)
	}
	if mode == "node" {
		csi.RegisterNodeServer(server, d)
		go d.watchHelpers(ctx)
	}
	go func() { <-ctx.Done(); server.Stop() }()
	slog.Info("CSI server listening", "mode", mode, "endpoint", path, "version", Version)
	return server.Serve(listener)
}

func logRPC(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
	start := time.Now()
	resp, err := next(ctx, req)
	err = rpcError(err)
	level := slog.LevelInfo
	if info.FullMethod == csi.Identity_Probe_FullMethodName {
		level = slog.LevelDebug
	}
	if err != nil {
		level = slog.LevelWarn
	}
	// Requests and cryptsetup errors can contain credentials. Log only metadata.
	slog.Log(ctx, level, "CSI call",
		"method", info.FullMethod, "code", status.Code(err), "duration", time.Since(start))
	return resp, err
}

func rpcError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "operation canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "operation timed out; retry")
	case apierrors.IsNotFound(err):
		return status.Error(codes.NotFound, err.Error())
	case apierrors.IsConflict(err):
		return status.Error(codes.Aborted, "resource changed; retry")
	case apierrors.IsForbidden(err):
		return status.Error(codes.PermissionDenied, "Kubernetes permission denied")
	default:
		return status.Error(codes.Internal, err.Error())
	}
}

func (d *Driver) GetPluginInfo(
	context.Context,
	*csi.GetPluginInfoRequest,
) (*csi.GetPluginInfoResponse, error) {
	return &csi.GetPluginInfoResponse{Name: d.cfg.Name, VendorVersion: Version}, nil
}

func (d *Driver) GetPluginCapabilities(
	context.Context,
	*csi.GetPluginCapabilitiesRequest,
) (*csi.GetPluginCapabilitiesResponse, error) {
	return &csi.GetPluginCapabilitiesResponse{Capabilities: []*csi.PluginCapability{
		{Type: &csi.PluginCapability_Service_{Service: &csi.PluginCapability_Service{
			Type: csi.PluginCapability_Service_CONTROLLER_SERVICE}}},
		{Type: &csi.PluginCapability_Service_{Service: &csi.PluginCapability_Service{
			Type: csi.PluginCapability_Service_VOLUME_ACCESSIBILITY_CONSTRAINTS}}},
		{Type: &csi.PluginCapability_VolumeExpansion_{VolumeExpansion: &csi.PluginCapability_VolumeExpansion{
			Type: csi.PluginCapability_VolumeExpansion_ONLINE}}},
	}}, nil
}

func (d *Driver) Probe(context.Context, *csi.ProbeRequest) (*csi.ProbeResponse, error) {
	return &csi.ProbeResponse{}, nil
}

func wait(ctx context.Context, ready func() (bool, error)) error {
	for {
		ok, err := ready()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

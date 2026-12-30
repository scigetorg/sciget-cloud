package driver

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ktest "k8s.io/client-go/testing"
)

func TestCSIWire(t *testing.T) {
	d, _ := fixture(t)
	d.cfg.Endpoint = "unix://" + filepath.Join(t.TempDir(), "csi.sock")
	serverCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Serve(serverCtx, "controller") }()
	t.Cleanup(func() { cancel(); <-done })
	conn, err := grpc.NewClient(d.cfg.Endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, stop := context.WithTimeout(serverCtx, 5*time.Second)
	defer stop()
	info, err := csi.NewIdentityClient(conn).GetPluginInfo(ctx, &csi.GetPluginInfoRequest{}, grpc.WaitForReady(true))
	if err != nil || info.GetName() != Group {
		t.Fatalf("identity: %v, %v", info, err)
	}
	client := csi.NewControllerClient(conn)
	_, err = client.CreateVolume(ctx, &csi.CreateVolumeRequest{})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid request: %v", err)
	}
	req := createReq("wire", "ext4")
	first, err := client.CreateVolume(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.CreateVolume(ctx, req)
	if err != nil || first.Volume.VolumeId != second.GetVolume().GetVolumeId() {
		t.Fatalf("wire retry: %v", err)
	}
	_, err = client.CreateSnapshot(ctx, &csi.CreateSnapshotRequest{})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("snapshot capability: %v", err)
	}
}

func TestCanceledLock(t *testing.T) {
	d, _ := fixture(t)
	unlock, err := d.lock(context.Background(), "busy")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.lock(ctx, "busy"); !errors.Is(err, context.Canceled) {
		t.Fatalf("lock ignored cancellation: %v", err)
	}
}

func TestRPCLogsHideKeys(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	key := "test-secret-must-not-appear"
	_, err := logRPC(context.Background(), &csi.NodeStageVolumeRequest{
		Secrets: map[string]string{"passphrase": key},
	}, &grpc.UnaryServerInfo{FullMethod: "NodeStageVolume"}, func(context.Context, any) (any, error) {
		return nil, status.Error(codes.PermissionDenied, key)
	})
	if status.Code(err) != codes.PermissionDenied || strings.Contains(buf.String(), key) {
		t.Fatalf("unexpected RPC log: %s", buf.String())
	}
}

func TestRPCLogLevels(t *testing.T) {
	cases := []struct {
		name, method string
		level        slog.Level
		err          error
		want         string
	}{
		{name: "quiet probe", method: csi.Identity_Probe_FullMethodName},
		{name: "debug probe", method: csi.Identity_Probe_FullMethodName,
			level: slog.LevelDebug, want: "DEBUG"},
		{name: "failed probe", method: csi.Identity_Probe_FullMethodName,
			err: status.Error(codes.Unavailable, "not ready"), want: "WARN"},
		{name: "storage call", method: csi.Node_NodeStageVolume_FullMethodName, want: "INFO"},
		{name: "failed storage call", method: csi.Node_NodeStageVolume_FullMethodName,
			err: status.Error(codes.PermissionDenied, "wrong key"), want: "WARN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			old := slog.Default()
			opts := &slog.HandlerOptions{Level: tc.level}
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, opts)))
			defer slog.SetDefault(old)
			resp, err := logRPC(context.Background(), nil,
				&grpc.UnaryServerInfo{FullMethod: tc.method}, func(context.Context, any) (any, error) {
					return "reply", tc.err
				})
			if resp != "reply" || status.Code(err) != status.Code(tc.err) {
				t.Fatalf("RPC result changed: %v, %v", resp, err)
			}
			got := buf.String()
			if tc.want == "" {
				if got != "" {
					t.Fatalf("successful probe logged at INFO: %s", got)
				}
				return
			}
			for _, field := range []string{"level=" + tc.want, "method=" + tc.method,
				"code=" + status.Code(tc.err).String()} {
				if !strings.Contains(got, field) {
					t.Fatalf("RPC log missing %q: %s", field, got)
				}
			}
		})
	}
}

func TestCreateResumesAfterConflict(t *testing.T) {
	d, kube := fixture(t)
	ctx := context.Background()
	req := createReq("conflict", "ext4")
	failed := false
	kube.PrependReactor("get", "persistentvolumeclaims", func(ktest.Action) (bool, runtime.Object, error) {
		if failed {
			return false, nil, nil
		}
		failed = true
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "persistentvolumeclaims"},
			volumeID(req.Name), nil)
	})
	if _, err := d.CreateVolume(ctx, req); !apierrors.IsConflict(err) {
		t.Fatalf("missing injected conflict: %v", err)
	}
	vol, err := d.store.Get(ctx, volumeID(req.Name))
	if err != nil {
		t.Fatal(err)
	}
	// A new process resumes the existing durable record after a partial create.
	d = New(d.cfg, kube, d.store)
	resp, err := d.CreateVolume(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := d.store.Get(ctx, resp.Volume.VolumeId)
	if vol.UID != after.UID || vol.Spec.UUID != after.Spec.UUID {
		t.Fatal("partial create changed durable identity")
	}
	claims, _ := kube.CoreV1().PersistentVolumeClaims(d.cfg.Namespace).List(ctx, metav1.ListOptions{})
	if len(claims.Items) != 1 {
		t.Fatal("partial create duplicated backing storage")
	}
}

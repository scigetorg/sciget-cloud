// Added by SciGet Contributors; not part of upstream CryptBridge CSI.

package driver

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"k8s.io/apimachinery/pkg/runtime"
	ktest "k8s.io/client-go/testing"
)

// The controller has to look for a loss by itself.
func TestControllerFindsLostHelper(t *testing.T) {
	d, kube, vol := helperFixture(t)
	removeHelper(t, kube, vol)
	d.cfg.Endpoint = "unix://" + filepath.Join(t.TempDir(), "csi.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, "controller") }()
	t.Cleanup(func() { cancel(); <-done })
	for !get(t, d, vol).Status.HelperLost {
		if ctx.Err() != nil {
			t.Fatal("the running controller did not mark the loss")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// A rollout of the node plugin must not cut off a format that has begun.
func TestShutdownFinishesCalls(t *testing.T) {
	d, kube := fixture(t)
	d.cfg.Endpoint = "unix://" + filepath.Join(t.TempDir(), "csi.sock")
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	serverCtx, shutdown := context.WithCancel(ctx)
	defer shutdown()
	kube.PrependReactor("create", "persistentvolumeclaims", func(ktest.Action) (bool, runtime.Object, error) {
		shutdown()
		time.Sleep(500 * time.Millisecond)
		return false, nil, nil
	})
	done := make(chan error, 1)
	go func() { done <- d.Serve(serverCtx, "controller") }()
	conn, err := grpc.NewClient(d.cfg.Endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := csi.NewControllerClient(conn).CreateVolume(ctx, createReq("late", ""), grpc.WaitForReady(true)); err != nil {
		t.Fatalf("the shutdown cut off a running call: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

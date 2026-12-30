// Modified by SciGet Contributors from upstream commit c0b3e12c: more settings.

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/cryptbridge-csi/cryptbridge-csi/internal/driver"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	if err := start(ctx, os.Args[1:]); err != nil {
		slog.Error("cryptbridge stopped", "error", err)
		os.Exit(1)
	}
}

func start(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: cryptbridge controller|node|helper|check|version")
	}
	mode := args[0]
	if mode == "version" {
		fmt.Println(driver.Version)
		return nil
	}
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	var cfg driver.Config
	var export driver.Export
	var kubeconfig, tolerations string
	flags.StringVar(&cfg.Name, "driver", driver.Group, "CSI driver name")
	flags.StringVar(&cfg.Endpoint, "endpoint", "unix:///csi/csi.sock", "CSI Unix socket")
	flags.StringVar(&cfg.Namespace, "namespace", "cryptbridge-system", "backing resource namespace")
	flags.StringVar(&cfg.Node, "node", os.Getenv("NODE_NAME"), "Kubernetes node name")
	flags.StringVar(&cfg.Image, "image", "", "helper image, including tag or digest")
	flags.StringVar(&cfg.Root, "root", "/var/lib/cryptbridge", "persistent host state directory")
	flags.StringVar(&cfg.Kubelet, "kubelet", "/var/lib/kubelet", "kubelet root directory")
	flags.StringVar(&cfg.HelperCPU, "helper-cpu", "100m", "helper CPU request and limit")
	flags.StringVar(&cfg.HelperMemory, "helper-memory", "64Mi", "helper memory request and limit")
	flags.StringVar(&tolerations, "helper-tolerations", "[]", "helper scheduling tolerations as JSON")
	flags.StringVar(&cfg.PullSecret, "pull-secret", "", "helper image pull Secret")
	flags.Func("unverified-driver", "backing CSI driver whose volumes need no identity check; repeatable",
		func(name string) error { cfg.Unverified = append(cfg.Unverified, name); return nil })
	flags.StringVar(&cfg.HelperPriority, "helper-priority-class", "", "helper priority class")
	flags.Int64Var(&cfg.MaxVolumes, "max-volumes", 0, "volumes per node that the scheduler may place, 0 for no limit")
	flags.StringVar(&kubeconfig, "kubeconfig", "", "kubeconfig for local testing")
	flags.StringVar(&export.Volume, "id", "", "volume ID")
	flags.StringVar(&export.VolumeUID, "volume-uid", "", "volume record UID")
	flags.StringVar(&export.PVCUID, "pvc-uid", "", "backing PVC UID")
	flags.Int64Var(&export.Epoch, "epoch", 0, "attachment generation")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if mode == "check" {
		_, err := driver.CheckExport(cfg.Root)
		return err
	}
	if mode == "helper" {
		export.Node, export.PodUID = cfg.Node, os.Getenv("POD_UID")
		return driver.RunHelper(ctx, cfg.Root, export)
	}
	if mode != "controller" && mode != "node" {
		return fmt.Errorf("unknown mode %q", mode)
	}
	if err := driver.ValidateRoots(cfg); err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(tolerations), &cfg.Tolerations); err != nil {
		return fmt.Errorf("invalid helper tolerations: %w", err)
	}
	for name, value := range map[string]string{"cpu": cfg.HelperCPU, "memory": cfg.HelperMemory} {
		q, err := resource.ParseQuantity(value)
		if err != nil || q.Sign() <= 0 {
			return fmt.Errorf("invalid helper %s quantity", name)
		}
	}
	if mode == "controller" && cfg.Image == "" {
		return fmt.Errorf("--image is required for controller mode")
	}
	if cfg.MaxVolumes < 0 {
		return fmt.Errorf("--max-volumes must not be negative")
	}
	if mode == "node" && cfg.Node == "" {
		return fmt.Errorf("--node is required for node mode")
	}
	config, err := rest.InClusterConfig()
	if kubeconfig != "" {
		config, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	if err != nil {
		return err
	}
	config.QPS, config.Burst, config.UserAgent = 30, 60, "cryptbridge-csi/"+driver.Version
	kube, err := kubernetes.NewForConfig(config)
	if err != nil {
		return err
	}
	client, err := dynamic.NewForConfig(config)
	if err != nil {
		return err
	}
	d := driver.New(cfg, kube, driver.NewStore(client, cfg.Namespace))
	return d.Serve(ctx, mode)
}

# Operator Maintenance

Day-2 operator notes that were previously scattered across ad hoc shell scripts
now live here as durable documentation.

## Cluster Access

Use the Magnum kubeconfig documented in `docs/install.md`:

```bash
export KUBECONFIG=~/.kube/cluster/config
kubectl get nodes
```

## Common Inspection Commands

List pods:

```bash
kubectl get pods --all-namespaces
kubectl get pods -n jupyter
```

Inspect a problematic pod:

```bash
kubectl describe pod <pod-name> -n <namespace>
kubectl logs <pod-name> -n <namespace> --all-containers
```

AppArmor status on a node:

```bash
sudo aa-status
sudo aa-enabled
sudo aa-status | grep notebook
```

## Teardown

Full teardown is destructive. Only run it when that is the explicit operator
task. Deleting the `argo` Application cascade-deletes every resource Argo
manages; the Magnum cluster itself is managed through OpenStack.

```bash
kubectl delete app argo
```

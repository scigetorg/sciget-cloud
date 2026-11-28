# JupyterHub Spawn Failures

JupyterHub must stay up even when single-user notebook pods fail to start. The
cluster sets `jupyterhub.hub.consecutiveFailureLimit: 0` so repeated spawn
failures do not make the Hub process exit and restart.

The upstream chart default is `5`, which means five consecutive user spawn
failures cause JupyterHub to abort. In this cluster that produced misleading Hub
`CrashLoopBackOff` alerts even though the underlying fault was a user notebook
pod that timed out while starting.

## Default notebook environment

play-australia offers Small (4 CPUs, 8G RAM), Medium (8 CPUs, 16G RAM), and
Large (16 CPUs, 32G RAM), with Neurodesktop or the full AI Ready stack at each
size. Small remains the default, requesting 2 CPUs and 8G RAM. The FUSE device
and 10Gi ephemeral-storage limit are retained. See
[AI Ready notebook sessions](runbooks/ai-ready-notebooks.md) for image selection,
service isolation, persistence, and validation.

With exactly one static profile and no profile suboptions, the spawner skips
the profile chooser and starts that environment automatically. Saved choices for retired profiles fall back to the only environment.
Storage-resize and previous-session OOM notices can still show an acknowledgement page.
Environments with multiple profiles or profile suboptions keep their chooser.
Run `python3 scripts/test_jupyter_spawn_form.py` to check these paths.

## Startup progress messages

The waiting page translates scheduler capacity and node-selector events into:

> We are starting a machine for your session. This can take up to 20 minutes.
> Your session will start automatically when the machine is ready.

The Hub progress handler applies this wording to plain-text and HTML events.
It describes the expected autoscaler response, not a confirmed VM state.
Check the environment's autoscaler when a wait persists. This wording does
not enable autoscaling or extend startup deadlines. Other progress messages
and existing spawner behavior are preserved.

## Alerting

Single-user startup failures are covered by the Jupyter pod alerts:

- `PodStartFailure` reports non-transient waiting containers outside normal
  `ContainerCreating` and `PodInitializing`.
- `PodPending` reports notebook pods that remain pending.
- `OOMKilled` reports notebook containers that were killed for memory pressure.

The pod alerts join against `kube_pod_info` so deleted pods do not continue to
match after Kubernetes has removed them.

## Triage

When a spawn failure alert fires, inspect the named single-user pod first:

```bash
kubectl -n jupyter describe pod <pod>
kubectl -n jupyter logs <pod> --all-containers --tail=200
```

If users report spawn timeouts but no pod alert is active, check the Hub logs
for the timed-out user and then inspect recent Jupyter namespace events:

```bash
kubectl -n jupyter logs deploy/hub --tail=300
kubectl -n jupyter get events --sort-by=.lastTimestamp
```

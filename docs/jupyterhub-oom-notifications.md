# JupyterHub OOM Notifications

`FriendlyKubeSpawner` in `charts/jupyter/values.yaml` remembers why the last workspace stopped and which environment and size it started with.

## Behavior

Single-user pods set:

```yaml
restartPolicy: Never
```

An out-of-memory kill can end the entire workspace, including every kernel and terminal. A kernel restart cannot recover a stopped server.

## Detection

`poll()` and `stop()` check the KubeSpawner pod reflector before parent polling/delete logic can remove stopped pods.

An explicit `OOMKilled` reason on the notebook container records a memory kill. Exit code `137` alone records an interruption. A normal stop that outlasts its grace period can also end with that code. Sidecar terminations do not trigger either notice.

Detection checks both:

- `state.terminated`
- `lastState.terminated`

This allows the hub to recognize OOM kills even if a container restarted before the pod was cleaned up.

## Persistence

`get_state()` saves the stop reason, last event key and launch description in the Hub database. `load_state()` restores them even if the Hub restarts before the notebook pod exits. The key prevents counting the same termination twice. Older records need an explicit `OOMKilled` event to show a memory warning.

## User Notification

Home shows a notice for the stopped server and offers a new launch. Returning to a background Home tab checks the default server with the Hub. A failed check leaves Home alone. Saving work in the home folder is described as persistent only for configured persistent storage.

The profile form repeats the notice. Viewing either page or failing to launch leaves the warning in place. A successful `start()` clears it. The launch label records the initial allocation. Use the resources panel for live changes.

## Ops Alerting

`config/alerts.yaml` defines the `OOMKilled` Prometheus alert for ops email.

`FriendlyKubeSpawner` increments:

```text
neurocloud_jupyterhub_singleuser_oom_kills_total
```

The alert also keeps these fallbacks:

- cAdvisor `container_oom_events_total`
- kube-state-metrics `kube_pod_container_status_last_terminated_reason{reason="OOMKilled"}`

Only a confirmed memory kill increments the Hub counter. If a blank console or an untouched notebook fails, check server memory during kernel connections before advising users to request a larger profile.

The download policy must assign a concrete `ServerApp.extra_services` list. With a lazy list insertion, a Jupyter extension adding traits at runtime can cause Traitlets to merge the list with itself on each connection. A larger allocation only delays that failure. Use the [desktop release check](omop-vre-workshop.md#check-a-desktop-image) with the chart policies enabled. Running servers load the new configuration on their next launch. Give users a chance to save work first.

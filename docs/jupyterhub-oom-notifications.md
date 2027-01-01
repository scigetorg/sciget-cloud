# JupyterHub OOM Notifications

The `FriendlyKubeSpawner` class in `charts/jupyter/values.yaml` persists single-user Out Of Memory kill state across user sessions.

## Behavior

Single-user pods set:

```yaml
restartPolicy: Never
```

This means notebook container OOM kills stop the server instead of silently restarting the container in place. The user is routed back through the spawn/profile form, where a warning can be displayed.

## Detection

`poll()` and `stop()` check the KubeSpawner pod reflector before parent polling/delete logic can remove stopped pods.

OOM state is recorded when Kubernetes gives an OOM-related reason (`OOMKilled`) for the notebook container's termination. Exit code `137` alone is not enough: a stop that outlasts the pod's grace period ends with it too.

Detection checks both:

- `state.terminated`
- `lastState.terminated`

This allows the hub to recognize OOM kills even if a container restarted before the pod was cleaned up.

## Persistence

OOM state is saved to the JupyterHub database via `get_state()` and restored via `load_state()`.

## User Notification

When a user starts a new session after an OOM kill, a warning banner is prepended to the normal spawn/profile form through `get_options_form()`.

The flag is cleared in `start()` after the user sees the warning.

## Ops Alerting

`config/alerts.yaml` defines the `OOMKilled` Prometheus alert for ops email.

`FriendlyKubeSpawner` increments:

```text
neurocloud_jupyterhub_singleuser_oom_kills_total
```

The alert also keeps these fallbacks:

- cAdvisor `container_oom_events_total`
- kube-state-metrics `kube_pod_container_status_last_terminated_reason{reason="OOMKilled"}`

This feature helps users understand why their previous session ended and encourages selecting a larger resource profile.

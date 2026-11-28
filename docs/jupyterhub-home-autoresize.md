# JupyterHub Home Auto-Resize

JupyterHub automatically grows user home PVCs when they are nearly full.

## Behavior

The Hub runs a background reconciler when `homeResize.enabled` is true. The
default configuration is:

```yaml
homeResize:
  enabled: true
  thresholdPercent: 95
  increment: 20Gi
  maxSize: 500Gi
```

Keep the operator-facing config surface intentionally small:

- `enabled`: turn automatic home PVC growth on or off.
- `thresholdPercent`: usage percentage that makes a PVC eligible for growth.
- `increment`: how much extra storage to add on each successful resize.
- `maxSize`: hard cap for automatic growth.

The chart owns the implementation defaults:

- reconcile interval: `300` seconds
- per-PVC cooldown: `21600` seconds
- Prometheus URL: `http://monitor-prometheus.monitoring.svc:9090`
- eligible storage class: `standard` (Cinder)
- PVC name filter: `^claim-.+`

Every check queries Prometheus for kubelet PVC usage metrics in the `jupyter`
namespace. A PVC is eligible when:

- its name matches `pvcNameRegex`;
- its storage class is `storageClassName`;
- usage is at or above `thresholdPercent`;
- Kubernetes has finished any previous resize;
- the PVC is below `maxSize`;
- the PVC has not been resized within `perPvcCooldownSeconds`.

Eligible PVCs are patched by `increment`, capped at `maxSize`.

## Resize Pacing

Only one PVC is resized per reconcile loop. The per-PVC cooldown also prevents
rapid repeat growth for a single user.

## User Notification

After a successful resize, the Hub annotates the PVC with the previous size,
new size, usage percentage, timestamp, notice id, and
`home-resize-notice-pending=true`.

On the next spawn/profile page, `FriendlyKubeSpawner` reads the current user's
home PVC annotations and displays a warning that the home directory was nearly
full and was increased automatically. The notice is acknowledged only after a
successful server start. If acknowledgement fails, the notice may be shown
again, but the resize is not repeated until the cooldown and threshold allow it.

## Metrics And Alerts

The Hub exports:

```text
neurocloud_jupyterhub_home_resize_attempts_total{namespace,pvc,result}
neurocloud_jupyterhub_home_resize_last_success_timestamp_seconds{namespace,pvc}
neurocloud_jupyterhub_home_resize_notice_pending{namespace,pvc}
```

Important `result` values include:

- `resized`
- `max_size`
- `patch_failed`
- `prometheus_failed`
- `read_failed`
- `invalid_size`
- `skipped_pending`
- `skipped_cooldown`

`config/alerts.yaml` keeps the existing `PodFSFull` alert and adds alerts for
PVCs that reached the automatic resize cap and for repeated resize failures.
`PodFSFull` waits for 10 minutes before firing so the 5-minute resize loop and
kubelet volume metrics can settle after a successful expansion.

## Operations

If a user's PVC remains full after reaching `maxSize`, free space manually,
increase `homeResize.maxSize`, or resize the PVC manually after confirming
the project has enough Cinder volume quota.

If a PVC request is larger than its reported capacity for an extended period,
check the PVC events and the Cinder CSI controller logs. User pods may need to
be restarted before the filesystem shows the new size.

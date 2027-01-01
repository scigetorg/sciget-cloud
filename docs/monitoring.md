# Monitoring

NeuroCloud uses the `charts/monitoring` chart for Prometheus, Alertmanager,
Grafana, Loki, and Alloy.

## Optional Hub home page analytics

Leave `jupyterhubGoogleAnalytics.measurementId` empty or omit it in the private
fleet's `config/server.yaml` to disable analytics. A GA4 measurement ID such as
`G-EXAMPLE123` enables a hidden frame only on the authenticated Hub home page.
Sign-in, OAuth consent, approval, spawn, token, administration and error pages do
not load the tag. Users who go directly to their workspace may never be counted.

The frame loads `/hub/static/ga4.html` with `sandbox="allow-scripts"` and an
origin-only referrer. Keep the frame isolated from the Hub DOM and storage.
The loader requires an opaque origin, honors Do Not Track and Global Privacy
Control, and sets analytics and advertising storage to denied before loading
gtag. It supplies the site origin as the page location and clears the reported
referrer. Enabling the feature still sends requests to Google. Review the site's
privacy and consent requirements before enabling it.

After an upgrade, old parent-domain analytics cookies may remain until expiry
or browser cleanup. Check in a fresh browser profile that login makes no Google
requests, and that visiting home creates no analytics cookies. Blocking the tag
must leave sign-in, consent and launch working. Compare these counts separately
from historical site-wide analytics. Use the Prometheus `jupyter-analytics`
user and server gauges from `/hub/metrics` for operational reporting.

## Prometheus Retention Split

The main kube-prometheus-stack Prometheus is the operational metrics store. It
scrapes cluster, Kubernetes, Loki, Grafana, and JupyterHub metrics and
keeps the upstream default retention unless overridden. Do not extend this store
to multi-year retention without also budgeting for all high-cardinality cluster
metrics.

Long-term JupyterHub user-count analytics are kept in a separate Prometheus
instance rendered by `charts/monitoring/templates/jupyter-analytics.yaml`. The
app-of-apps template enables it for deployed environments and passes the current
domain plus the JupyterHub metrics token into the monitoring chart.

Default analytics settings:

- Prometheus CR: `jupyter-analytics`
- Grafana datasource UID: `jupyter-analytics`
- Retention: `1095d` (three years)
- Scrape interval: `15m`
- PVC size: `10Gi`
- Scraped endpoint: `https://<domain>/hub/metrics`
- Retained metrics:
  - `jupyterhub_active_users`
  - `jupyterhub_running_servers`
  - `jupyterhub_total_users`

The analytics Prometheus intentionally does not select ServiceMonitors,
PodMonitors, ScrapeConfigs, Probes, or PrometheusRules. Its only scrape target is
the static Hub metrics endpoint, and metric relabeling drops everything except
the three JupyterHub user-count gauges above.

The analytics Prometheus scrapes every 15 minutes, so Grafana dashboard queries
use `last_over_time(...[30m])` around the retained gauges. This avoids empty
panels between scrapes, because plain instant-vector queries become stale after
about five minutes.

## Grafana

The standard Prometheus datasource remains the default datasource for
operational dashboards. The Jupyter dashboard uses the `jupyter-analytics`
datasource for long-range daily/monthly user count panels and the default
Prometheus datasource for current pod-state panels that depend on
kube-state-metrics. Grafana datasources are mounted from chart-managed
`datasources` config, not the datasource sidecar, so datasource changes roll the
Grafana pod instead of depending on a runtime sidecar reload.

Setting `monitoring.strictRoleMapping: true` enables `role_attribute_strict` in
Grafana's GitHub OAuth configuration and drops the `Viewer` fallback, restricting
Grafana (and its Loki datasource) to users listed in `GrafanaAdmins`. This is
required by `charts/apps` whenever `tre.enabled` and `security.logging` are both
enabled (see `docs/tre-hub.md`).

## Operator Checks

Check the analytics Prometheus:

```bash
kubectl get prometheus -n monitoring jupyter-analytics
kubectl get pods,pvc -n monitoring -l operator.prometheus.io/name=jupyter-analytics
```

Check retention and oldest sample after the pod is running:

```bash
kubectl exec -n monitoring prometheus-jupyter-analytics-0 -c prometheus -- \
  wget -qO- http://127.0.0.1:9090/api/v1/status/runtimeinfo

kubectl exec -n monitoring prometheus-jupyter-analytics-0 -c prometheus -- \
  wget -qO- 'http://127.0.0.1:9090/api/v1/query?query=prometheus_tsdb_lowest_timestamp_seconds'
```

Check retained JupyterHub metrics:

```bash
kubectl exec -n monitoring prometheus-jupyter-analytics-0 -c prometheus -- \
  wget -qO- 'http://127.0.0.1:9090/api/v1/query?query=last_over_time(jupyterhub_active_users[30m])'
```

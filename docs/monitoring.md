# Monitoring

NeuroCloud uses the `charts/monitoring` chart for Prometheus, Alertmanager,
Grafana, Loki, and Alloy.

## Public Page-View Analytics

JupyterHub page-view tracking is opt-in per environment with
`jupyterhubGoogleAnalytics.measurementId` in `config/server.yaml`. When set, the
app-of-apps Jupyter template adds a small static page, `/hub/static/ga4.html`,
that loads the GA4/gtag snippet. It also mounts a `page.html` override that embeds
the static page in Hub pages as a hidden frame. The snippet honors browser Do Not
Track before loading gtag.

Do not load gtag in a Hub page. gtag reports the address, address changes, and
referrer of the page it runs in, and Hub addresses contain usernames and OAuth
codes. The static page has a neutral address, and it loads gtag only inside the
frame. This separation relies on how gtag behaves today: the browser does not stop
a script in a same-origin frame from reading the Hub page around it.

The snippet reports the page address as `/`, so GA4 counts visits per host, not per
Hub page. The Hub admin page is not counted.

Keep this separate from the Prometheus-based JupyterHub user-count analytics
below: GA4 measures browser page views by host, while `jupyter-analytics`
measures actual Hub user/server gauges from `/hub/metrics`.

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

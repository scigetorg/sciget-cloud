# Networking

## Exposed Services

Currently exposed services are:

- ArgoCD
- Grafana
- JupyterHub

Ingress is path/domain-based on a single domain from `global.domain` in `config/server.yaml`.

## Ingress And TLS

The `traefik` Argo app (`charts/apps/templates/traefik.yml`) installs Traefik
behind an Octavia load balancer. Its settings live under `traefik` in
`config/server.yaml`:

- `loadBalancerIP` pins the load balancer to the pre-allocated floating IP
  203.0.113.10, which the play.example.org DNS record points at.
  The `keep-floatingip` annotation keeps that IP allocated if the Service is
  deleted.
- `externalTrafficPolicy` is `Cluster`. Octavia's OVN provider adds no health
  checks for `Local`, so `Local` would send traffic to nodes without a Traefik
  pod. With `Cluster`, Traefik sees in-cluster source addresses, so
  `userApproval` GeoIP lookups would not see the public client IP.

cert-manager provisions TLS certificates. Relevant chart locations:

- `charts/jupyter/templates/cert.yml`
- `charts/argo/templates/cert-manager.yml`
- `charts/argo/values.yaml`

JupyterHub's cert-manager Issuer is configurable through `jupyterTls` values
passed into the Jupyter chart. Normal environments keep the default production
Let's Encrypt ACME server; CI rebuilds override that to staging so repeated
tests do not exhaust duplicate-certificate limits for `staging.example.org`.

Every public ingress on `global.domain` should declare a TLS entry explicitly.
Do not rely on another ingress on the same host to attach the certificate
implicitly; ArgoCD and Grafana should reference the shared `jupyter-tls` secret
when they are exposed on the main domain.

## DNS Override

Optional DNS override is controlled by `DNSOverride` in `config/server.yaml` and rendered by `charts/argo/templates/dns.yaml`.

## Webhook

The GitHub webhook should point to:

```text
https://DOMAIN/argo/api/webhook
```

Use `application/json` as the content type and the decrypted webhook secret from `config/secrets.yaml`.

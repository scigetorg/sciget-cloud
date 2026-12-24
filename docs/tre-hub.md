# Trusted Research Environment (TRE) hub

Status: design for the first version. This page is the contract the
implementation and its tests follow.

## Goal

A dedicated, sealed JupyterHub where approved researchers analyse OMOP data in
a remote desktop. Nothing but pixels reaches the researcher's browser. There is
no download, upload, outbound clipboard, or network path out of a session. A
later airlock service (not part of this version) is the only way results leave,
after a human approves a review written from a recorded re-run of the
researcher's code.

## Threat model

The adversary is a researcher with a valid TRE account who runs arbitrary code
in their session and controls their own browser. They must not be able to move
data out in bulk or without review. Other platform users, and pods in other
namespaces, must not reach TRE data at all.

Accepted residual risk: the researcher can read the screen, photograph it, or
capture the video stream and decode it. No pixel-streaming design prevents
this. User agreements and attributable query logs cover it.

Out of scope for this version: the airlock, the review agent (a model hosted
in this cluster and reached through an in-cluster API, never from session
pods), ATLAS, WebAPI, Ares, Shiny and Data2Evidence.

## Components

| Component | Namespace | Source |
|---|---|---|
| TRE hub, proxy, session pods | `tre` | new `charts/tre` (upstream `jupyterhub` chart as a dependency) |
| TRE CDM Postgres | `tre-data` | second install of `charts/omop` with every web app disabled |
| Session image | n/a | new `images/tre-desktop`, a thin layer on a digest-pinned `omopdesktop` |
| Login | n/a | the existing hub acts as the OAuth identity provider |

`charts/jupyter` is not reused: most of its templates hard-code the `jupyter`
namespace and its hub configuration carries features a sealed hub must not
have. `charts/tre` has no option for a feature it does not need, so there is
nothing to misconfigure.

## Session pod

One pod per researcher, two containers that share a network namespace and one
small `emptyDir` for the X11 socket.

**`gateway`** is the KubeSpawner main container, so it alone receives the hub
token and OAuth client settings.

- Runs Xvfb, Selkies in WebSocket mode, and a small Hub-OAuth reverse proxy.
- The proxy only serves the pod owner. Admin access to servers is off.
- Selkies is configured server-side: no file transfer in either direction, no
  printing, no audio, clipboard inbound only (`SELKIES_ENABLE_CLIPBOARD=in`).
  The second streamer (`voxl`) and JupyterLab are never started.
- Listens on port 80. Selkies sits behind the proxy on a Unix socket in a
  gateway-private directory.
- Runs as UID 0 with every capability dropped except `NET_BIND_SERVICE`,
  read-only root filesystem, no privilege escalation.

**`desktop`** is an extra container and is the only place researcher code runs.

- Runs the window manager, terminal and analysis tools as X clients of the
  gateway's display.
- UID 1000, all capabilities dropped, no privilege escalation, `RuntimeDefault`
  seccomp, no service-account token, no hub token.
- Mounts the researcher's workspace volume. The gateway does not mount it.
- Receives a per-session database username and password.

**Why the researcher cannot take over the stream.** Containers in a pod share
ports. The pod sets `net.ipv4.ip_unprivileged_port_start=1024`, so only a
process with `NET_BIND_SERVICE` can bind port 80. The `desktop` container has
no capabilities, so it cannot bind the port the hub proxies to, even if the
gateway crashes. The pod's network policy admits ingress on port 80 only, from
the hub proxy only.

## Network

All session-pod policy is written in `charts/tre` as `CiliumNetworkPolicy`.
The chart refuses to render unless `cni` is `cilium`. The upstream chart's own
single-user network policy is disabled, because a plain port-53 allow would
widen the DNS rule below.

Session pods may:

- receive TCP 80 from the hub proxy pod;
- reach the hub API (gateway login flow and activity reports);
- reach `omop-cdm-postgres` in `tre-data` on TCP 5432;
- resolve DNS through `kube-dns`, limited by a Cilium DNS rule to names under
  the cluster domain.

Everything else is denied: internet, cloud metadata, other namespaces, the
Kubernetes API, Traefik, package mirrors, LLM gateways, CVMFS proxies.

The hub pod may reach the Kubernetes API, the TRE Postgres (to issue
credentials), and the identity provider's public HTTPS endpoint. `tre-data`
keeps the default-deny policy from `charts/omop` and admits only session pods
and the hub from `tre`.

## Identity

- Login uses `GenericOAuthenticator` against the existing hub, registered there
  as an OAuth client in the same way as `omop_oauth`. No external identity
  provider change is needed. Any OIDC provider can replace it through values.
- `allow_all` is false. Access is an explicit `allowedUsers` list. The chart
  refuses to render with an empty list. The existing hub's `allow_all` and its
  approval bypass for AAF users therefore do not grant TRE access.
- Named servers, admin access to user servers, and user-chosen images or
  profiles are off. There is exactly one image, pinned by digest.

Trust assumption: an administrator of the existing hub who can act as another
user there can log in to the TRE as that user. A dedicated identity-provider
client removes this and is a values-only change.

## Data access and audit

- `omop_reader` becomes a `NOLOGIN` group role that holds the read grants.
- At spawn, a hub hook connects as a broker role (`CREATEROLE`, no data
  grants) and creates or rotates `tre_<user-hash>`: member of `omop_reader`,
  random password, `VALID UNTIL` the maximum session lifetime. On stop it sets
  the role `NOLOGIN` and terminates its sessions. The mapping from hub user to
  role name is logged by the hub.
- Postgres runs the stock digest-pinned image with `log_statement=all`,
  `log_connections=on`, `log_disconnections=on`, and a `log_line_prefix`
  carrying time, role, database and client address.
- The `data_classification` stamp becomes a value. The first deployment keeps
  `synthetic-and-open-only`.

Logs go to the cluster log pipeline, which today keeps 14 days and has no
tenant separation. That is enough to attribute a query during testing. The
durable, access-controlled evidence store arrives with the airlock.

## Storage

Each researcher gets one workspace volume in `tre`, on an encrypted storage
class, mounted only into `desktop`. Because the TRE is its own hub and
namespace, no other profile or hub can mount it.

## Tools

The image ships what `omopdesktop` bakes in (Python OMOP environment with
`psycopg`, a terminal, a browser-less desktop) plus `psql`. The existing
platform delivers WhiteRabbit, Usagi, dbt, HADES and RStudio as Apptainer
containers from CVMFS, which needs a CVMFS mount, unprivileged user
namespaces and relaxed seccomp/AppArmor. The first version does not mount
CVMFS and keeps `RuntimeDefault` seccomp. Baking R and HADES into the image is
the follow-up.

## Guards

`charts/tre` fails to render when: `cni` is not `cilium`; `allowedUsers` is
empty; the image is not pinned by `@sha256:`; the hostname equals the existing
hub's host; or any upstream single-user egress rule is enabled.
`charts/apps` fails to render the TRE data install with ATLAS, WebAPI, Ares,
Shiny, Data2Evidence access, notebook access from the `jupyter` namespace, or
reader login enabled.

## Tests

Unit tests render the charts and assert each guard and each policy above.

Live tests run against a deployed hub, as a logged-in test researcher, from
inside the `desktop` container and from a browser:

1. Login as an allowed user reaches a working desktop. A user not on the list
   is refused. Another allowed user cannot open someone else's session.
2. From `desktop`: no route to the internet, cloud metadata, the Kubernetes
   API, Traefik, the existing hub's pods, `omop` or `jupyter` namespaces.
3. From `desktop`: external DNS names do not resolve; cluster names do.
4. From `desktop`: binding port 80 fails, including while the gateway is
   restarting. A server on any other port is unreachable through the hub.
5. In the browser: no download, upload or file panel; text copied in the
   desktop does not reach the local clipboard; text pasted in does arrive.
6. The session's database role can read the CDM, cannot write, expires, and
   cannot log in after the session stops. The shared reader cannot log in.
   Each query appears in the Postgres log under the per-user role.
7. The workspace survives a restart and is not mountable from the `jupyter`
   namespace.

# Trusted Research Environment (TRE) hub

Status: design for the first version, revised after two independent security
reviews. This page is the contract the implementation and its tests follow.

## Goal

A dedicated, sealed JupyterHub where approved researchers analyse OMOP data in
a remote desktop. Only pixels reach the researcher's browser. A session has no
download, upload, clipboard, or network path out. A later airlock service (not
part of this version) is the only way results leave, after a human approves a
review written from a recorded re-run of the researcher's code.

## Threat model

The adversary is a researcher with a valid TRE account who runs arbitrary code
in their session and controls their own browser. They must not be able to move
data out through any channel other than the screen. Other platform users, and
pods in other namespaces, must not reach TRE data at all.

**Accepted residual risk: the screen is a data channel.** A researcher can
read, photograph, or record the video stream, and can render data in a
machine-readable form and decode it automatically. No pixel-streaming design
prevents this. The stream is capped in resolution and frame rate, every query
is attributable, and users sign an agreement. The data custodian must accept
this risk explicitly before sensitive data is loaded. Two researchers who are
both inside the TRE can also signal each other through the shared database
(`NOTIFY`, lock timing). That stays inside the perimeter and is accepted.

Trusted parts. These are inside the trust boundary, and a compromise of any
of them compromises the TRE:

- The hub. It creates session pods and issues database roles, so whoever
  controls the hub process controls the TRE. The gate stands in front of it.
- The session image. Its gateway serves the stream page in the hub's origin.
- Each node's host network. Cilium lets a node's own host reach pods on that
  node, which is also how kubelet probes work. Only cluster infrastructure may
  run with `hostNetwork`.
- Cluster administrators and the identity provider.

Out of scope for this version: the airlock, the review agent (a model hosted
in this cluster and reached through an in-cluster API, never from session
pods), ATLAS, WebAPI, Ares, Shiny, Data2Evidence, CVMFS and Apptainer tools.

## Components

One chart, `charts/tre`, renders everything into two namespaces.

| Component | Namespace | Notes |
|---|---|---|
| Hub, proxy, gate, session pods | `tre` | upstream `jupyterhub` chart as a dependency |
| CDM Postgres, audit-log volume | `tre-data` | small purpose-built StatefulSet, stock digest-pinned image |
| Session image | n/a | `images/tre-desktop`, a thin layer on a digest-pinned `omopdesktop` |
| Login | n/a | the existing hub acts as the OAuth identity provider |

`charts/jupyter` and `charts/omop` are not reused. Both carry features and
roles a sealed hub must not have. `charts/tre` has no option for a feature it
does not need, so there is nothing to misconfigure. Database secrets and
volumes live in `tre-data`, out of reach of the hub's spawner service account.

## Request path

```text
browser -> Traefik -> gate -> hub proxy -> hub            (/hub/...)
                                        -> session pod:80 (/user/<name>/...)
```

**The gate** is the only Ingress backend. It is a small tornado service that
runs in the stock hub image and is registered with the hub as an OAuth
service.

- `/hub/...` passes through unchanged.
- `/user/<name>/...` requires a hub OAuth login whose user is `<name>` and who
  holds access to that server. Everything else gets 403. Cookies and
  `Authorization` headers are stripped before forwarding, so a session pod
  never sees a hub credential.
- It rejects cross-origin WebSocket upgrades and sets `Cache-Control:
  no-store` and a strict `Content-Security-Policy`.

The hub proxy accepts connections only from the gate and the hub. Session pods
accept connections only from the hub proxy and the hub (readiness check).
Idle culling uses the hub proxy's own activity records.

## Session pod

One pod per researcher. No hub token, no service-account token, no route to
the hub, `RuntimeDefault` seccomp on every container.

**`gateway`** is a native sidecar (an init container with `restartPolicy:
Always` and a startup probe), so it owns the display and port 80 before any
researcher code starts.

- Runs Xvfb and Selkies in WebSocket mode, from dedicated entrypoints. GLX and
  indirect GLX are off and Xvfb has no TCP listener. MIT-SHM and RECORD stay
  on, because screen capture and input injection fail without them. MIT-SHM
  uses System V shared memory, which the pod's containers share, so `desktop`
  can attach the capture segment. It holds only the screen that `desktop`
  already draws.
- Refuses every connection from inside its own pod (loopback or the pod's own
  address), so researcher code cannot act as a stream client.
- Sends the browser an explicit allowlist of message types: video and the
  minimum needed to stay connected. Pointer positions, statistics, settings
  echoes and notifications are not sent.
- Selkies listens on port 80 under the session's URL prefix. Every setting is
  fixed and locked server-side: no file transfer in either direction, no
  clipboard in either direction (text or binary), no printing, audio,
  microphone, gamepad, sharing links or remote commands. The second streamer
  (`voxl`), JupyterLab, kernels and terminals-over-HTTP are never started.
- Runs as UID 0 with every capability dropped except `NET_BIND_SERVICE`,
  read-only root filesystem, no privilege escalation. It holds no secret.
- Owns the X11 socket directory (`0755`), a size-capped `emptyDir`.

**`desktop`** is the pod's main container and the only place researcher code
runs.

- Runs the window manager, terminal and analysis tools as X clients, using the
  path socket. The X11 directory is mounted read-only.
- UID 1000, all capabilities dropped, no privilege escalation. The spawner
  removes every `JUPYTERHUB_*` variable from its environment.
- Mounts the researcher's workspace volume. The gateway does not.
- Receives the database address as an IP, plus a per-session username and
  password.

**Why the researcher cannot take over the stream.** Containers in a pod share
ports. The pod sets `net.ipv4.ip_unprivileged_port_start=1024`, so only a
process with `NET_BIND_SERVICE` can bind port 80. `desktop` has no
capabilities, so it cannot bind the port the hub proxy connects to, even while
the gateway restarts. The pod admits ingress on port 80 only.

## Network

Every policy is a `CiliumNetworkPolicy` written in `charts/tre`, applied
before any workload. The chart refuses to render unless `cni` is `cilium`. The upstream chart's own network
policies are disabled so nothing widens these rules.

| Pod | May receive from | May connect to |
|---|---|---|
| session | hub proxy, hub, TCP 80 | TRE Postgres, TCP 5432. Nothing else, and no DNS. |
| gate | Traefik | hub proxy, hub API, DNS |
| hub proxy | gate, hub | hub, session pods TCP 80 |
| hub | hub proxy, gate | Kubernetes API, TRE Postgres, the identity provider, DNS for cluster names |
| Postgres | session pods, hub, its own jobs | nothing |

Session pods have no DNS at all. The hub resolves the Postgres service address
at spawn and passes it as an IP.

## Identity

- Login uses `GenericOAuthenticator` against the existing hub, registered there
  as an OAuth client that shows a consent page. Token and user-info calls use
  the in-cluster hub API; only the browser redirect uses the public URL. Any
  OIDC provider can replace it through values.
- `allow_all` and `allow_existing_users` are false. Access is an explicit
  `allowedUsers` list, and the chart refuses to render with an empty list. At
  startup the hub stops the session and deletes the account of anyone no
  longer listed.
- Named servers, admin access to user servers, user options, and user-chosen
  images or profiles are off. There is exactly one image, pinned by digest.

Trust assumption: the existing hub is the identity authority, so its
administrators and its account-naming rules are trusted for TRE identity. A
dedicated identity-provider client bound to issuer and subject removes this
and is a values-only change. It should be in place before sensitive data.

## Data access and audit

Roles in the TRE database:

- `tre_owner`: owns the schemas; used by operator load jobs only.
- `tre_reader`: `NOLOGIN` group role holding `SELECT` on the CDM and
  vocabulary schemas. Read-only by grants, not by a session setting.
- `tre_broker`: `LOGIN CREATEROLE`, no data grants, member of `tre_reader`
  `WITH ADMIN TRUE, INHERIT FALSE, SET FALSE`, plus `pg_signal_backend`.
- `tre_s_<hash>`: one per researcher, created or rotated by a hub hook at
  spawn. Member of `tre_reader` `WITH INHERIT TRUE, SET FALSE`, connection
  limit, statement timeout, temp-file limit, `VALID UNTIL` the maximum session
  lifetime. The password reaches Postgres only as a SCRAM verifier.

On stop, and from a periodic reaper for anything expired or orphaned, the hub
sets the role `NOLOGIN` and terminates its connections, retrying until none
remain. Each session pod also carries a hard deadline equal to the maximum
session age, which the kubelet enforces even if the hub is down. The hub logs
the mapping from user to role.

`PUBLIC` loses `CONNECT` on every other database, `TEMP` and `CREATE`
everywhere, and `EXECUTE` on large-object, advisory-lock and `pg_notify`
functions. No `dblink`, FDW or untrusted language is installed.

Postgres runs with `log_statement=all`, connection and disconnection logging,
and a line prefix carrying time, role, database and client address.
`auto_explain` logs nested statements, so SQL built at run time inside a `DO`
block is recorded too. Connections require TLS. The logging collector writes to a dedicated audit volume in `tre-data`. These logs
hold researcher-typed values, so they do not go to the shared log pipeline,
and session pods and `tre-data` are excluded from it. If the audit volume
reaches its limit, Postgres stops within seconds and refuses to start, so no
statement runs unlogged. Durable, access-controlled evidence storage arrives
with the airlock.

The `data_classification` stamp is a value. The first deployment keeps
`synthetic-and-open-only` and loads only a generated test fixture.

## Storage

Each researcher gets one workspace volume in `tre`, on an encrypted storage
class, mounted only into `desktop`. The Postgres data and audit volumes, the
workspace volumes and both namespaces are prune- and delete-protected.

## Guards

`charts/tre` fails to render when: `cni` is not `cilium`; `allowedUsers` is
empty; an image is not pinned by `@sha256:`; the hostname equals the existing
hub's host; a required secret is missing; or an upstream network policy or
single-user egress rule is enabled.

## Tests

Unit tests render the chart and assert each guard, policy and security
context above, and exercise the gate's routing and authorisation.

Live tests run against a deployed hub as a logged-in test researcher, from
inside `desktop` and from a browser:

1. An allowed user reaches a working desktop. A user not on the list is
   refused. An allowed user cannot open another user's session, with or
   without a valid cookie of their own.
2. From `desktop`: no connection to the internet, cloud metadata, the
   Kubernetes API, Traefik, the TRE hub, proxy or gate, or any pod in the
   `jupyter`, `omop` or `monitoring` namespaces. No name resolves.
3. From `desktop`, holding a hub token minted in the browser: the hub API is
   unreachable, so no note, option or other field can be written.
4. From `desktop`: binding port 80 fails, including while the gateway
   restarts. A server on any other port is unreachable through the hub. The
   X11 socket cannot be replaced or squatted, on the path or abstract name.
5. In the browser: no download, upload or file panel. Text copied in the
   desktop does not reach the local clipboard and local text does not arrive.
   Forged WebSocket settings messages and direct file-transfer requests are
   refused.
6. The session role can read the CDM; cannot write, create large objects,
   connect to another database, or assume the group role; expires; and cannot
   log in after the session stops. Statements, including those inside `DO`
   blocks and prepared statements, appear in the audit log under the session
   role. No password appears in any log.
7. Removing a user from the allowlist ends their session and access.
8. The workspace survives a restart and cannot be mounted from `jupyter`.

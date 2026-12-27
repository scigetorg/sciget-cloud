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
| CDM Postgres, volumes for its audit log and its temporary files | `tre-data` | small purpose-built StatefulSet, stock digest-pinned image |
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

| Pod | Policy | Namespace | May receive from | May connect to |
|---|---|---|---|---|
| session | `session` | `tre` | hub proxy and hub, TCP 80 | Postgres, TCP 5432 (nothing else, and no DNS) |
| gate | `gate` | `tre` | Traefik, TCP 8080 | hub proxy, TCP 8000; hub, TCP 8081 (its API); DNS, UDP and TCP 53 (cluster names) |
| hub proxy | `hub-proxy` | `tre` | gate, TCP 8000; hub, TCP 8001 (the proxy's API with the route table) | hub, TCP 8081; session, TCP 80 |
| hub | `hub` | `tre` | hub proxy and gate, TCP 8081 | Kubernetes API, TCP 443 and 6443; hub proxy, TCP 8001 (its API); session, TCP 80 (readiness check); Postgres, TCP 5432; identity provider, TCP 8081 (the existing hub; for another provider the port of its URLs); DNS, UDP and TCP 53 (cluster names and the names of an external identity provider) |
| certificate solver of cert-manager, while it runs | `acme-http01-solver` | `tre` | Traefik, TCP 8089 | nothing |
| Postgres | `postgres` | `tre-data` | session, hub and load job, TCP 5432 | nothing |
| load job | `load-job` | `tre-data` | nothing | Postgres, TCP 5432 |
| every pod, also one without a row | `default-deny` | `tre` and `tre-data` | nothing | nothing |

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
  `WITH ADMIN TRUE, INHERIT FALSE, SET FALSE`, plus `pg_signal_backend`,
  `pg_read_all_stats` and `EXECUTE` on `pg_ls_tmpdir`.
- `tre_s_<hash>_<random>`: one per session, created by a hub hook at spawn,
  enabled once and never again. The hash is of the user name. A user has at
  most one that can log in. Member of `tre_reader` `WITH INHERIT TRUE, SET FALSE`, connection
  limit, temp-file limit, `VALID UNTIL` the maximum session lifetime. The hub
  sends its password to Postgres only as a SCRAM verifier.

Postgres lets every role change two things about itself that bear on this,
and has no setting that forbids either:

- **Its settings**, the timeouts among them. The timeout on the role is
  therefore only the default of a session, and the hub holds the limit of
  `session.database.statementTimeout`, 30 minutes by default. It looks at every
  reaper pass. A pass comes each minute or, when one is slow, later, so
  everything below can last for the limit and about a minute more:
  - **A statement** that has run for longer is cancelled. The time counts from
    the start of its transaction or, if that is earlier, from the arrival of the
    client's message: statements sent in one message count together. A function
    called through the fast path counts from its call. A client that leaves a
    fetch unfinished, with no sync after it, counts as still running. A
    connection whose statement is two minutes past the limit is ended, as a
    cancel does not reach a statement that waits for its client.
  - **A transaction that is open for longer than the limit** has its connection
    ended, whatever ran in it and however recently. A small query now and then
    does not keep it. So all fetches from an ordinary cursor share one limit. A
    transaction that failed holds nothing any more, and counts from its error.
  - **A cursor `WITH HOLD`** that has kept a file for longer than the limit has
    its connection ended. One whose rows fit in memory has no file, and stays.

  A connection that is idle outside a transaction is left alone. While the hub
  is down, only the session's own timeouts hold, which it can switch off.

  `SET` works in a session as usual. `ALTER ROLE CURRENT_USER SET` works too, but
  each one leaves an old version in the shared catalogs, on the data volume. See
  [What a session can write to the data volume](#what-a-session-can-write-to-the-data-volume).
- **Its password.** A password that a researcher sets works only from where
  the network policy admits a connection to the database (session pods, the
  hub and the load job), and only until the session stops or expires: the
  next session has another role. It extends no right and no lifetime.
  The statement that sets it is in the audit log like every statement, with
  the password as typed.

**What a researcher sees.** A cancelled statement fails with `canceling statement
due to user request`. In a transaction, `ROLLBACK` makes the connection usable
again. A connection that was ended fails at its next statement. `psql` shows
`FATAL: terminating connection due to administrator command`. Some drivers,
`psycopg2` among them, show only that the connection was closed unexpectedly. A
new connection works at once. Drivers that open a transaction by themselves, as
`psycopg2` does by default, need autocommit or a commit after each query to stay
connected for longer than the limit.

On stop, and from a periodic reaper for anything expired or orphaned, the hub
sets the role `NOLOGIN` and terminates its connections, retrying until none
remain. A login that Postgres accepted just before can appear later than the
hub waits. Its role stays disabled, so the reaper ends it at its next pass,
and whatever it does to its role reaches no later session. A disabled role
is dropped an hour after its lifetime. Each session pod also carries a hard deadline equal to the maximum
session age, which the kubelet enforces even if the hub is down. The hub logs
the mapping from user to role.

`PUBLIC` loses `CONNECT` on every other database, `TEMP` and `CREATE`
everywhere, and `EXECUTE` on large-object, advisory-lock and `pg_notify`
functions. It also loses `EXECUTE` on two functions that write to the data
volume with no limit: `pg_export_snapshot` writes a file at each call, and
`pg_logical_emit_message` writes as much write-ahead log as its argument is
long. An event trigger refuses `ALTER DEFAULT PRIVILEGES` to sessions, which
create nothing that it could apply to. No `dblink`, FDW or untrusted language is installed.

Postgres runs with `log_statement=all`, connection and disconnection logging,
and a line prefix carrying time, role, database and client address.
`auto_explain` logs nested statements, and session roles cannot use PL/pgSQL,
so they cannot run `DO` blocks that would hide a statement from the log. Connections require TLS. The logging collector writes to a dedicated audit volume in `tre-data`. These logs
hold researcher-typed values, so they do not go to the shared log pipeline,
and session pods and `tre-data` are excluded from it. The Kubernetes events of
both namespaces are excluded too: an event names the pod of a session.

Two host log sources (`loki.source.journal` and `loki.source.file "auditd"`)
still ship to the shared Loki store unfiltered, because their records have no
Kubernetes namespace label. Kubelet and containerd lines name session pods, and
kernel, AppArmor or seccomp lines (such as an out-of-memory kill or a seccomp
denial) carry a process's `comm` and path. Those residual lines stay within the
operator trust boundary under two requirements:

- **Only cluster and TRE operators may query the shared log store.** When
  `security.logging` is on, `charts/apps` requires `monitoring.strictRoleMapping:
  true` (so Grafana grants access only to `GrafanaAdmins`, with no `Viewer`
  fallback, alongside restricted `GrafanaGH.allowed_organizations`) and refuses
  `monitoring.networkPolicy.enabled: false` (so pods in other namespaces cannot
  query Loki directly).
- **Nodes that run TRE sessions must not run `EXECVE` or `PATH` auditd rules**
  that log researcher command lines or file paths into
  `/var/log/audit/audit.log`.

If TRE operators must be separated from platform administrators, run TRE
sessions on dedicated nodes whose host logs are not shipped to the shared store
(or are shipped only to a store that TRE operators alone can read).

A watchdog stops
Postgres within seconds when the audit volume nears its limit, and it refuses
to start above that. This is a margin, not a guarantee: writes between two
checks are not covered. Durable, access-controlled evidence storage arrives
with the airlock.

The `data_classification` stamp is a value. The first deployment keeps
`synthetic-and-open-only` and loads only a generated test fixture.

## Storage

Each researcher gets one workspace volume in `tre`, on an encrypted storage
class, mounted only into `desktop`. The Postgres data and audit volumes, the
workspace volumes and both namespaces are prune- and delete-protected.

The temporary files of Postgres have a volume of their own on the same storage
class, `tre-postgres-temp`, mounted at `base/pgsql_tmp` in the data directory.
Its size, `postgres.tempSize`, is the limit of all of them together. No session
can write a temporary file anywhere else, so none can fill the volume that holds
the data and the write-ahead log with them. The directory `pg_notify` of the same
volume holds the queue of `NOTIFY`, which every role may fill and no setting turns
off. The volume is protected as the others
are, but losing it loses nothing: Postgres empties it at each start.

**The storage class must enforce the size of each claim**, with a file system or
a block device for each one. Some provisioners, such as those that make
subdirectories of one NFS share, hand out directories of one file system and do
not enforce the size. The data, temporary-file and audit claims then share their
free space, and whatever fills one fills all three. The chart cannot see this, so
check it after the deployment: step 8 of [Enable the hub](#enable-the-hub).

## Guards

`charts/tre` fails to render when: `cni` is not `cilium`; `allowedUsers` is
empty; an image is not pinned by `@sha256:`; the hostname equals the existing
hub's host; a required value or secret is missing or has a wrong type; a value
or a key has a line break, another control character, a code point that is no
character, the text `<no value>` or, as a key, `<<`, which YAML or Helm would
change on the way; a whole number is so large that Helm rounds it; a node
selector or a resource of the hub or its proxy is written in a way that the hub
would read as another value, such as the date `2026-02-30`;
`identityProvider.podLabels` selects by namespace or by another property that
Cilium reserves; a limit of a session's database role is missing or off; the
temporary files that Postgres counts for one session could exceed half of
`postgres.tempSize`; or an upstream network policy or single-user egress rule is enabled. Each of these
also holds when Helm skips the schema of the values.

When `tre.enabled` and `security.logging` are both on, `charts/apps` also
refuses to render unless `monitoring.strictRoleMapping` is `true` and
`monitoring.networkPolicy.enabled` is not `false`.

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
   log in after the session stops. A `DO` block is refused. Statements,
   including prepared statements and those run through a function, appear in
   the audit log under the session role. No password that the hub issued
   appears in any log. A statement that runs past the limit is cancelled, also
   when the session has switched its own timeout off. A transaction left open
   past the limit loses its connection.
7. Removing a user from the allowlist ends their session and access.
8. The workspace survives a restart and cannot be mounted from `jupyter`.

`charts/tre/tests/live_check.py` runs the parts of these that a program can do.
[Check a deployment](#check-a-deployment) says how, and what it leaves to you.

## Operating

### Requirements

- Cilium 1.19 or later with network policy enforcement. The DNS rules use the
  `**.` pattern, which older versions read as one label, so no name would resolve.
- The cluster domain `cluster.local`, and an API server on port 443 or 6443.
- cert-manager, and Traefik as the ingress controller, with a `websecure` entry
  point.
- An encrypted StorageClass that enforces the size of each claim on a file system
  or block device of its own. See [Storage](#storage).
- A DNS record for the TRE host that points at the ingress.
- A session image digest, printed by the `tre-desktop` image workflow.
- Nodes must not write core dumps of container processes. The database scripts
  set `ulimit -c 0`, which stops file-based core dumps; when a node's
  `kernel.core_pattern` pipes to a handler (`|...`), Linux does not enforce that
  limit itself, so the handler must honour it or have core storage disabled.
- Shared Grafana and Loki must be restricted to cluster and TRE operators when
  `security.logging` is on: set `monitoring.strictRoleMapping: true`, keep
  `monitoring.networkPolicy.enabled` on, and limit `GrafanaAdmins` and
  `GrafanaGH.allowed_organizations` to operators.
- Nodes that run TRE sessions must not enable `EXECVE` or `PATH` auditd rules
  that record researcher command lines or file paths in
  `/var/log/audit/audit.log`. Residual kubelet, containerd, kernel, AppArmor
  and seccomp lines (such as pod names or a process's `comm` on an OOM kill or
  seccomp denial) remain visible to cluster and TRE operators in the shared log
  store; if TRE operators must be separated from platform administrators, use
  dedicated TRE nodes with isolated host logs.

### Enable the hub

`examples/omop-vre/tre.yaml` is a complete example of the values.

While `tre.enabled` is off, no TRE object exists and the other charts render as
they would without it, with two exceptions. Both have to be in place before the
TRE is turned on:

- `charts/argo` lists `tre` and `tre-data` as destinations of the `workloads`
  project, when `projects.enabled` is on.
- `charts/monitoring` always has the two Alloy rules: one drops the logs of
  these namespaces' sessions and database, the other the Kubernetes events of
  both namespaces.

1. Leave the TRE off. Set `monitoring.strictRoleMapping: true` (with
   `GrafanaAdmins` and `GrafanaGH.allowed_organizations` limited to operators)
   if `security.logging` is on, then sync `apps`, `argo` and `monitoring`. The
   `argo` Application lets ArgoCD deploy into the two new namespaces. The
   `monitoring` Application keeps the logs of the sessions and the database, and
   the events of both namespaces, out of the shared log store, and locks Grafana
   down to operators before any TRE session starts.
2. Check that Alloy runs with both exclusions and that Grafana restricts login
   to operators. The Alloy restart rules out a pod that still has the old
   configuration. Each `grep` must print its rule, or the commands stop:

   ```bash
   kubectl -n monitoring get configmap monitor-alloy \
     -o jsonpath='{.data.config\.alloy}' > alloy.config
   grep -F 'regex = "tre-data;.*|tre;singleuser-server"' alloy.config &&
   grep -F 'regex = "tre|tre-data"' alloy.config &&
   kubectl -n monitoring get configmap monitor-grafana \
     -o jsonpath='{.data.grafana\.ini}' | grep -F 'role_attribute_strict = true' &&
   kubectl -n monitoring rollout restart daemonset/monitor-alloy &&
   kubectl -n monitoring rollout status daemonset/monitor-alloy
   ```

3. If the existing hub is the login, create the Secret `jupyter/tre-oauth-secret`
   (see [Secrets](#secrets)). Without it, that hub starts, prints
   `login to the TRE hub is OFF`, and does not know the TRE. Create the Secret and
   run `kubectl -n jupyter rollout restart deployment/hub` to correct that.
4. Add the `tre` block to the cluster's `server.yaml` and set
   `tre.enabled: true`. With `tre.useExistingSecrets`, also set
   `appAutoSync.tre: false` for now.
5. Sync `apps`, then `jupyter`. **With `tre.jupyterhubAuth.enabled`, this restarts
   the existing hub.** Its Deployment has the strategy `Recreate`, so login and the
   hub pages are away until the new pod is ready. Servers that run continue.
   Choose a quiet time. Turning the option off restarts that hub again.
6. With `tre.useExistingSecrets`, create the namespaces and then the Secrets.
   The chart owns both namespaces, with their Pod Security labels and their
   protection against deletion, so do not create them by hand:

   ```bash
   argocd app sync tre --resource :Namespace:tre --resource :Namespace:tre-data
   ```

   Then create `tre/tre-secrets` and `tre-data/tre-data-secrets`, and remove
   `appAutoSync.tre`. If a full sync ran first, the pods wait for the Secrets. Sync
   `tre` again if that took more than ten minutes.
7. Sync `tre`.
8. Check that the storage class enforces the sizes of the database's claims:

   ```bash
   kubectl -n tre-data exec tre-postgres-0 -c postgres -- df -h \
     /var/lib/postgresql/data /var/lib/postgresql/data/pgdata/base/pgsql_tmp \
     /var/log/tre-audit
   ```

   It must show three different file systems with about the sizes of
   `tre.postgres.dataSize`, `tempSize` and `auditSize`. A little less is normal. If
   two rows have the same file system, or a row has the size of the whole storage,
   the sizes are not enforced. Do not load data then, and use another StorageClass.
9. [Check the deployment](#check-a-deployment), and do the live tests under
   [Tests](#tests) that the script leaves to you.

`charts/tre` refuses every change under `jupyterhub:` other than resources, node
selectors and the culling times. `tre.hub`, `tre.proxy` and `tre.cull` set those,
and `tre.hub.storage` sets the size of the hub's database volume.

ArgoCD creates the namespaces first, then the network policies, then Secrets and
ConfigMaps, then the workloads, and the Ingress last.

### Secrets

Set exactly one of these:

- `tre.useSecretsFile: true` reads the SOPS file `secrets/tre.yaml` of the
  cluster. All keys go under `secrets:`.
- `tre.useExistingSecrets: true` uses Secrets that you create in step 6 above,
  `tre/tre-secrets` and `tre-data/tre-data-secrets`.

| Key in the SOPS file | Key in `tre-secrets` | Key in `tre-data-secrets` |
|---|---|---|
| `hubCookieSecret` | `cookie-secret` | |
| `proxyAuthToken` | `proxy-auth-token` | |
| `gateApiToken` | `gate-api-token` | |
| `oauthClientId` | `oauth-client-id` | |
| `oauthClientSecret` | `oauth-client-secret` | |
| `postgresBrokerPassword` | `postgres-broker-password` | `postgres-broker-password` |
| `postgresOwnerPassword` | | `postgres-owner-password` |
| `postgresSuperuserPassword` | | `postgres-superuser-password` |

Generate each value with `openssl rand -hex 32`. The cookie secret must have
exactly 64 hexadecimal characters. The others need at least 32 characters (the
OAuth client secret 16), with no space or line break. The hub and the database
check this when they start, and their log names a key that is wrong.

With `tre.jupyterhubAuth.enabled: true`, `oauthClientId` is `service-tre`, and
the Secret `jupyter/tre-oauth-secret` holds the same value as
`oauthClientSecret` under the key `client-secret`.

After a change, the hub restarts itself. If the proxy still has the old token,
the hub deletes the proxy pod, and the next one reads the new token. The hub may
restart once more until then, and open desktops reconnect. This works in both
modes. With `tre.useSecretsFile`, the gate and the database restart too. With
`tre.useExistingSecrets`, ArgoCD does not see the change, so restart them:

```bash
kubectl -n tre rollout restart deployment/tre-gate          # gate-api-token
kubectl -n tre-data rollout restart statefulset/tre-postgres # a postgres-* key
```

### Database encryption

The database accepts connections with TLS only. cert-manager issues its
self-signed certificate in `tre-data`. The hub and the sessions use
`sslmode=require` with `channel_binding=require` (`PGSSLMODE` and
`PGCHANNELBINDING` in the session). Channel binding ties the password exchange
to the certificate, so a server that does not already know the role's password
verifier cannot pose as the database. No CA has to be copied out of `tre-data`,
and the expiry of the certificate has no effect.

**Java clients** need their own settings, because pgJDBC ignores the `PG*`
variables. Without them, the driver may fall back to a connection without that
proof, or without TLS, which the database refuses. Use pgJDBC 42.7.15 or later.
Versions before 42.7.7 do not enforce `channelBinding=require` (CVE-2025-49146).
Put the options in the URL, with the values of `PGHOST`, `PGUSER` and
`PGPASSWORD`:

```text
jdbc:postgresql://<PGHOST>:5432/tre?sslmode=require&channelBinding=require
```

### Add or remove a researcher

Edit `tre.allowedUsers` and sync. Use the name that the login provider reports,
in lower case. Sessions of listed researchers continue.

A removed researcher loses the account, the login, the session and the database
role when the hub restarts with the new list. This takes about two minutes after
the sync, and three in the worst normal case:

| Step | Time |
|---|---|
| The kubelet updates the mounted list | up to 90 s |
| The hub notices it | up to 5 s |
| The hub restarts, deletes the account and stops the session | 10 to 60 s |

A pod or a connection that does not end at once is tried again every minute. A
session whose pod cannot be deleted loses its database role all the same. **While the
hub cannot start, or the Kubernetes API or the database cannot be reached, the
removal waits.** Without the hub, two limits still hold: the kubelet ends the
session at `tre.cull.maxAge` (12 hours by default), and the database role accepts
no new login after the same time. To end a session at once, whatever the hub
does:

```bash
kubectl -n tre get pods -l component=singleuser-server \
  -o custom-columns='POD:.metadata.name,USER:.metadata.annotations.hub\.jupyter\.org/username'
kubectl -n tre delete pod <pod> --grace-period=0
```

The researcher can start a new one until the hub has the new list. The workspace
volume `claim-<name>` stays until you delete it.

### Read the audit log

Each record starts with a line that has the time, session role, database and
client address. Further lines of the same record start with a tab. Only cluster
operators can read the volume:

```bash
kubectl -n tre-data exec tre-postgres-0 -c postgres -- \
  sh -c 'cat /var/log/tre-audit/*.log' | awk '/^time=/{show=/ role=tre_s_/} show'
```

A statement appears when it arrives (`statement:` or `execute`). When it has
finished, it appears again with its plan and `Query Text:`. A statement that a
function such as `query_to_xml` runs appears only in the second form. If it fails,
its text is in the context of the error.

Sessions cannot run `DO` blocks or create functions, because only `tre_owner` may
use PL/pgSQL. A `DO` block could catch the error of a statement inside it, and
that statement would leave no record.

The second record costs time and space. Measured with one `pgbench` client on the
synthetic data of a test server, on a local disk:

| Statement | Time without and with `auto_explain` | Log per statement without and with |
|---|---|---|
| Lookup by index | 0.11 ms, 0.13 ms | 160 bytes, 450 bytes |
| Aggregate over 200,000 rows | 26 ms, 28 ms (runs differ by 3 ms) | 190 bytes, 860 bytes |
| Join of 200,000 rows | 45 ms, 43 ms (runs differ by 4 ms) | 210 bytes, 1,100 bytes |

The second record repeats the statement, so a long one takes twice its length. A
million short statements take about 0.5 GB.

The hub log maps each role to a user:

```bash
kubectl -n tre logs deployment/hub | grep "TRE session opened"
```

Every session has its own role. For a session whose hub log is gone, the roles
of a user are those whose name begins with:

```bash
echo "tre_s_$(printf %s researcher@example.org | sha256sum | cut -c1-24)"
```

A hub from before every session had its own role gave each user one role, with
exactly that name. After an upgrade such a role is still that user's: a session
that runs keeps it, the next start or stop of that user disables it, and it is
dropped as any other.

### When the audit volume fills

Postgres continues without a log when the log volume is full, so the server must
not run then. Nothing deletes audit files. A watchdog in the database container
ends all connections and stops the server in these cases:

- The volume is 90% full. The watchdog looks every 2 seconds.
- Three checks in a row fail, or take longer than 3 seconds each. That is after
  about 4 to 15 seconds. One or two failed checks are only logged, because a short
  storage fault must not end every session.
- The log collector reports a failed write.

The server does not start above 90%, or while the volume cannot be read. Look at
the fill level from time to time, because nothing warns before that:

```bash
kubectl -n tre-data exec tre-postgres-0 -c postgres -- df -h /var/log/tre-audit
```

Long statements are never shortened, so a researcher can fill the volume. All
sessions then lose the database until an operator acts.

**The last 10% is a margin, not a guarantee.** Sessions continue to log between
two checks and until the server has stopped. At worst that is 10 seconds: 2 between
checks, 3 for a slow check and 5 for the stop. Ten connections that repeat long
prepared statements logged 0.2 GB/s on average and 0.4 GB/s at the peak, on a test
server with 4 CPUs and a disk that writes 1 GB/s. One process writes the log, so
more connections do not add much. That makes 4 GB in 10 seconds, and 10% of the
smallest `tre.postgres.auditSize`, 50Gi, is 5.4 GB. These cases are not covered:

- Hardware that logs faster than 0.5 GB/s. Use a larger volume there.
- A volume that fills while it does not answer the checks. Only the failed write
  then stops the server.
- A failed write after the log collector itself has crashed and restarted.
  Postgres discards the error output of the second collector.

A record whose write failed is lost, although the server stops.

To start again, enlarge the volume or move files.

To enlarge the volume, set `tre.postgres.auditSize` and sync. The StorageClass
must allow expansion. The server starts by itself when the volume has grown.

To move old files to your evidence store, use a pod that mounts the volume,
because the database container is down. Turn off automatic sync of the `tre`
Application first, or ArgoCD scales the database up again.

```bash
kubectl -n tre-data scale statefulset/tre-postgres --replicas=0
kubectl -n tre-data apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata: { name: tre-audit, namespace: tre-data }
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 999
    fsGroup: 999
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: audit
      image: postgres:16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa
      command: [sleep, "86400"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
      volumeMounts: [{ name: audit, mountPath: /var/log/tre-audit }]
  volumes:
    - name: audit
      persistentVolumeClaim: { claimName: tre-postgres-audit }
YAML
kubectl -n tre-data exec tre-audit -- tar -C /var/log/tre-audit -cz . > tre-audit.tar.gz
```

Check the archive (`tar -tzf tre-audit.tar.gz`) and store it. Then delete the
copied files in the pod, delete the pod, scale the database back to 1 and turn
automatic sync on.

### Size the data volume and the volume for temporary files

`tre.postgres.dataSize` holds the loaded data, its indexes, the write-ahead log and
the temporary tables of loads.

`tre.postgres.tempSize` holds the temporary files: what a sort, a join, an index
build or a cursor `WITH HOLD` does not keep in memory. Two limits apply to them:

- **`tempFileLimit`, for each server process of a session.** A statement that
  passes it fails with `temporary file size exceeds temp_file_limit`. It is there
  so that one statement does not take the volume from the others.
- **The size of the volume, for everything together.** A statement that finds it
  full fails with `could not write to file "base/pgsql_tmp/...": No space left on
  device`. The connection, the server and the data volume are not affected.

The first limit alone is not enough. PostgreSQL stops counting a file that several
processes share when a process closes it, while the file stays on the volume until
the statement ends. A parallel hash join can so hold far more than `tempFileLimit`,
and no setting that a session cannot change prevents it. It can fill this volume,
and no other.

The chart renders only when:

```text
(min(connectionLimit, 92) + 8) x tempFileLimit <= tempSize / 2
```

The server takes at most 92 connections from sessions and has 8 parallel workers.
With the defaults, 13 x 256 MiB = 3.25 GiB, and half of the volume is 12.5 GiB.

This is a sizing rule for the temporary files that Postgres counts for one user. It
does not guarantee free space. It leaves out several users at the same time, a
late login on the role of a user's previous session, the loads of `tre_owner`, and
the shared files that Postgres no longer counts. The guarantee is the volume:
whatever fills it, temporary files do not reach the data volume.

While the volume is full, every statement that needs a temporary file fails, of
any session and of a load. Statements that fit in memory continue, and so does the
hub. The files of a statement go when it ends. The files of a cursor stay until the
cursor is closed, for an ordinary one at the latest with its transaction. The hub
ends the connection of a cursor that keeps a file for longer than the statement
limit, so a file stays for at most that limit and about a minute more. Files count
against `tempFileLimit` as long as they stay. After a crash, Postgres removes all
temporary files when it starts.

**The notification queue** is on this volume too. Postgres stops it at 8 GiB, and
`NOTIFY` then fails with `too many notifications in the NOTIFY queue`. Measured, four
connections wrote 0.3 GiB/s to it, so a session can reach that within a minute. The
entries stay while a listener has not read them, which is at most as long as its
transaction may last. Then the hub frees them at its next pass. If the volume is full
first, `NOTIFY` fails with `could not access status of transaction 0`, and so does a
connection that listens. Others continue. While no byte is free, Postgres cannot free
the queue either. It can as soon as another file goes. With a `tempSize` below 9Gi
the queue alone can fill the volume, and then only a restart of the database empties
it. So keep `tempSize` at 16Gi or more, with which the queue fits into the half that
the rule above leaves free.

To see the fill level and who holds a file, whose name has the process ID:

```bash
kubectl -n tre-data exec tre-postgres-0 -c postgres -- sh -c \
  'cd /var/lib/postgresql/data/pgdata/base/pgsql_tmp && df -h . && du -a . | sort -n | tail'
```

On a file system with a `lost+found` directory, the audit log has the line
`unexpected file found in temporary-files directory` at each start. It means
nothing.

The directory `pg_notify` in the list is the queue. Postgres names it in the audit
log in the same way at each start.

**For a load**, plan both volumes. `tre_owner` has no `temp_file_limit`.

| Volume | What a load needs there |
|---|---|
| `tempSize` | What sorts, hash joins and index builds do not keep in memory, until the statement ends |
| `dataSize` | The loaded tables and their indexes, the write-ahead log, and each temporary table (`CREATE TEMPORARY TABLE`) until it is dropped or its connection ends |

A temporary table is no temporary file: Postgres stores it with the tables of the
database, and it takes about as much as an ordinary table with the same rows. The
write-ahead log is 1 GB in normal use and can pass that during a fast load.

**Loads that run at the same time add up**, on both volumes. `tempSize` must hold
the largest statements of all of them together, next to what the sessions use, and
`dataSize` all their temporary tables next to the data.

An index build needs about 16 bytes for each row, plus the width of the indexed
columns. Measured: 20 bytes for an integer and 52 for a text of 32 characters, with
and without parallel workers. An index on an integer column of one billion rows so
needs about 20 GB. A sort or a hash join needs about the size of the rows that go
into it. If a load fails because the volume is full, enlarge the volume, or load
while no session runs.

To enlarge the volume, set `tre.postgres.tempSize` and sync. If the StorageClass
does not allow expansion, or to make the volume smaller, replace it. Turn off
automatic sync of the `tre` Application first, or ArgoCD scales the database up
again. Then set the size and run:

```bash
kubectl -n tre-data scale statefulset/tre-postgres --replicas=0
kubectl -n tre-data delete pvc tre-postgres-temp
```

Sync `tre`, which creates the volume and starts the database again, and turn
automatic sync on.

**The upgrade of a TRE from before this volume** needs no migration, but check
the values first. The chart now requires
(min(`connectionLimit`, 92) + 8) x `tempFileLimit` to be at most half of
`tre.postgres.tempSize`, whose default is 25Gi. A TRE that raised
`connectionLimit` or `tempFileLimit` can fail this where it passed before: with
`connectionLimit: 43` and `tempFileLimit: 256MB` it needs 26Gi. Set
`tre.postgres.tempSize` in the same change that moves to this chart, or the sync
does not render. The sync
creates the volume and restarts the database once, which ends the connections of
all sessions. Temporary files that an earlier crash left on the data volume are
removed at that start. Then check the sizes as in step 8 of
[Enable the hub](#enable-the-hub).

**The upgrade of a TRE from before the statement limit counted whole transactions**
needs no new value. It restarts the database once. Tell the researchers that a
transaction that stays open for longer than `statementTimeout` now ends with its
connection.

**Before a rollback to a chart without this volume**, restore values that it
accepts, or it does not render:

- Remove `tre.postgres.tempSize`.
- Set `tre.session.database.tempFileLimit` so that 200 x `tempFileLimit` is at most
  `tre.postgres.dataSize`: 256MB with 50Gi. For 512MB, that chart needs 100Gi.

Temporary files then go to the data volume again, where a session can fill it. The
claim `tre-postgres-temp` stays until you delete it. The two functions named under
[Data access and audit](#data-access-and-audit) stay revoked, because the earlier
bootstrap grants nothing back. Nothing in the TRE needs them.

**Sessions from before a change.** A limit is set on a role when its session
starts, and a connection keeps the limits it began with. After
`tempFileLimit` was lowered, or an upgrade lowered its default, wait until the
hub has restarted with the new limit. Then stop the sessions that ran before:
`kubectl -n tre delete pod -l component=singleuser-server`. A session that
starts from then on has the new limit, and the hub disables the roles of the
deleted pods within a few minutes. To check, no row may be left of:

```sql
SELECT rolname, rolconfig FROM pg_roles
WHERE starts_with(rolname, 'tre_s_')
  AND (rolcanlogin OR EXISTS (SELECT FROM pg_stat_activity WHERE usename = rolname))
  AND NOT COALESCE(rolconfig @> ARRAY['temp_file_limit=<new limit>'], false);
```

### What a session can write to the data volume

A session may write no row and no temporary file there. What is left, and its bound:

| What | Bound |
|---|---|
| Old versions of its own role and settings in the shared catalogs (`global/`) | Ended above 64 MiB, see below |
| Write-ahead log of these changes | `max_wal_size`, 1 GB, which a fast writer can pass for a short time |

Postgres lets a role change its own settings and password and has no privilege,
trigger or setting against it. Each change writes the whole row again, and an old
version stays while any transaction could still see it. Without a bound, one session
grew the catalogs by 85 MiB/s on a test server with 8 CPUs.

So the database container measures the catalogs every 2 seconds. A new database has
1 MiB, and a session adds less than 1 KiB. From 64 MiB on, it disables the role of
every session that has changed its own settings or password, whether or not it
changed them back, and ends its connections. This does not need the hub. Below 64 MiB
such changes have no consequence. The pod log names the roles, and the hub's log has
the user of each:

```bash
kubectl -n tre-data logs tre-postgres-0 -c postgres | grep "had changed themselves"
```

A researcher whose role was disabled sees the connection end, and then `role "..." is
not permitted to log in`. A new session gets a new role.

Measured, a session that wrote as fast as it could was ended after 2 to 2.5 seconds,
when it had added about 130 MiB. The space is used again, and mostly returned, when
Postgres has vacuumed the catalogs. That is within a few minutes of the end of the
last transaction from before. These cases are not covered:

- **Two or more researchers together.** While one keeps a transaction open, for the
  statement limit at most, another can start one session after the other and add as
  much with each. With a new session every 30 seconds, that would be about 8 GB in
  the 31 minutes of the default limit. Look into every role that the log names.
- **A session that changed its role for a harmless reason** is disabled too while the
  catalogs are above 64 MiB because of another one.

### Load data

Load as `tre_owner`, from a pod that carries the label `app: tre-load-job`. The
network policy lets such a pod reach the database and nothing else, DNS
included. Tables that `tre_owner` creates in `cdm` and `vocab` are readable to
researchers at once.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: tre-load
  namespace: tre-data
  labels: { app: tre-load-job }
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 999
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: load
      image: postgres:16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa
      command: [sleep, "86400"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
      env:
        # Kubernetes sets the variable; the pod cannot resolve names.
        - { name: PGHOST, value: $(TRE_POSTGRES_SERVICE_HOST) }
        - { name: PGDATABASE, value: tre }
        - { name: PGUSER, value: tre_owner }
        - { name: PGSSLMODE, value: require }
        - { name: PGCHANNELBINDING, value: require }
        - name: PGPASSWORD
          valueFrom:
            secretKeyRef: { name: tre-data-secrets, key: postgres-owner-password }
```

```bash
kubectl -n tre-data exec -i tre-load -- psql -v ON_ERROR_STOP=1 < load.sql
kubectl -n tre-data delete pod tre-load
```

Set `tre.dataClassification` to the class of what you loaded. Turn
`tre.postgres.testFixture` off before you load a real cohort. The fixture does
not remove itself.

### Check a change

The tests of the gate need `jupyterhub==5.5.5` and are skipped without it, except
in CI.

```bash
python3 -m unittest discover -s charts/tre/tests -p 'test_*.py'
python3 charts/tre/tests/verify_postgres.py  # Docker: roles and audit log
python3 charts/tre/tests/verify_hub.py       # Docker: login, scopes, sessions
```

These run without a cluster. After the change is deployed, check the deployment.

### Check a deployment

Run this after each deploy of `charts/tre` or `charts/monitoring`, of a new
session image, and of anything that changes the cluster's network:

1. Log in at the hub with a browser and wait for the desktop. The script does not
   log in and starts no session.
2. Run the script with the public host and the name of that user. It needs
   `kubectl`, with access to the whole cluster, and takes a few minutes:

   ```bash
   export KUBECONFIG=<path>
   python3 charts/tre/tests/live_check.py tre.example.org researcher
   ```

3. After a change to the hub, the database or their limits, add `--slow`. The
   script then also waits for the hub to cancel a statement that has switched its
   own timeout off. This takes as long as `session.database.statementTimeout`, and
   normally up to two minutes more. When the hub does not cancel the statement, the
   script waits four minutes past the limit, and then cleans up.

Each check prints one of these. The exit status is not 0 when one failed:

- `ok`: the script saw what the line claims.
- `FAIL`: it saw something else, or a command that it needs did not work.
- `SKIP`, with the reason: this cluster or this run cannot show it. Read these
  lines. Some name a check to do by hand, for example when Cilium publishes no
  status for its policies.

A failure stops no other check, except in these cases:

- The user has no session: every check that needs one is `SKIP`.
- A command that a check needs does not work: the rest of its section may not run.
  The line `FAIL all checks of this section ran` then says so.
- A control fails, for example the probe in the session does not reach the TRE
  database: the checks that rest on it are `SKIP`, or `FAIL` where they saw something.

What the script does in the cluster:

- It reads objects of the whole cluster, and the logs of the pods in `tre` and
  `tre-data`. Of the sessions, it reads only the log of the one that it tests.
- It runs commands in the container `desktop` of that session, as the researcher
  could. Its statements stay in the audit log under the role of that session. Only
  some of them have the text `tre-live-check`.
- It searches the audit log with a shell in the database pod, `tre-postgres-0`.
  The password of the session goes there through standard input, and is in no
  argument and no output of the script. With `--slow`, that shell also lists the
  server processes of the session's role.
- It writes a file in the workspace and removes it. With `--slow` it also starts a
  process in the session, with a file in `/tmp`. It ends the statement, the process
  and the file, also after Ctrl-C or `SIGTERM`, and then looks in the database pod
  whether the server still runs the statement. A `FAIL` says what it could not end
  or could not verify, for example when it cannot read the server's process.
- If the connection is lost for good or the script is killed, that process ends
  its statement four minutes at the latest after the limit, and removes its file
  five minutes later. The file in the workspace then stays, as
  `.tre-live-check-<random>`.

The sweep of the network tries TCP on each port that a Service with a ready
endpoint, a ready pod or a node declares. A program that listens on a port that
nothing declares is not found. UDP is tried on DNS servers only, because other
services do not answer an unknown datagram. For all of these, the script compares
each network policy with the table under [Network](#network), rule by rule.

The sweep leaves out only TCP 5432 of the Service `tre-postgres` and of its pod.
The session must have the IP address of that Service, and `tre-postgres-0` must be
the only ready pod behind it. Anything else is a `FAIL`, also the address of the
pod itself.

The labels that the hub's policy has for an identity provider in the cluster must
select every ready pod of the provider's Service, and no other pod. A policy that
admits only some of these pods is a `FAIL` that names the others: a login fails
when the Service leads to one of them. The labels may leave out `release` and
`app.kubernetes.io/instance`, unless the Service selects by nothing else.

The script knows only the configuration of Alloy that `charts/monitoring` ships. It
compares the sources, the one of the node's journal included, and the first rule
after them word for word, in each ConfigMap that has a configuration of Alloy. It
checks that each running Alloy uses one of these: its container has no `command`,
only the arguments that the chart renders, and one mount at the folder of the file
and none below it. Any other source, kind of component, argument or place of the
configuration is a `FAIL`, also when it would drop the logs of the TRE. Then
compare it by hand with `charts/monitoring/values.yaml`. Other log collectors are
not looked for. The script also checks that Grafana runs, that its mounted
`grafana.ini` keeps anonymous access, basic auth, the login form, and every other
login provider off, keeps `skip_org_role_sync` off and `org_mapping` empty,
enables `role_attribute_strict = true` with an operator-only `role_attribute_path`
(no `Viewer` fallback), has no overriding `GF_AUTH_*` environment variables, and
that Grafana started after the last change of that ConfigMap.

What it leaves to you, it prints as `SKIP (manual)`. These need a browser, a
second account, a change of the deployment, or the end of the session:

- Test 1: the desktop shows and works in a browser, and a user who is not on the
  list is refused.
- Test 1: another user's session is refused with a valid cookie of one's own.
- Test 3: a hub token minted in the browser is of no use in the session.
- Test 4: port 80 and the X11 socket stay out of reach while the gateway restarts,
  also when a program in the session holds the abstract name of that socket.
- Test 4: a server on another port of the session cannot be reached through the
  hub.
- Test 5: no download, upload or file panel, no clipboard in either direction, and
  no file route with a login cookie.
- Test 5: forged WebSocket settings messages are refused.
- Test 6: the role cannot log in after the session has stopped.
- Test 7: removing a user from the allowlist ends their session and access.
- Test 8: the workspace survives a restart of the session and cannot be mounted
  from another namespace.
- Storage: the StorageClass is encrypted, which only the storage provider can say.

From inside the session, the stream gateway refuses every request because of where
it comes from. So the script proves that for each route, but not what the routes
answer to a browser that is logged in.

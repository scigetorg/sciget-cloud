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

The hub inherits JupyterHub's sign-in form. A fixed stylesheet in the mounted
`login.html` template fits the form to narrow screens, increases sign-in
contrast and makes keyboard focus visible. It adds no scripts, external
resources or configuration options.

The Hub issues its anti-forgery cookie with `Secure` and `SameSite=Lax` on
`/hub/`. The login response sets `Cache-Control: no-store`,
`Referrer-Policy: same-origin` and `X-Content-Type-Options: nosniff`, retaining
JupyterHub's frame policy. TLS terminates at the ingress. The gate forwards
these Hub responses unchanged. Updating the mounted Hub code restarts the Hub.
Verify the login cookie flags and headers, then complete consent and open a
session through the gate after a rollout.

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
| hub | `hub` | `tre` | hub proxy and gate (with the airlock on, also its page in `tre-airlock`), TCP 8081 | Kubernetes API, TCP 443 and 6443; hub proxy, TCP 8001 (its API); session, TCP 80 (readiness check); Postgres, TCP 5432; identity provider, TCP 8081 (the existing hub; for another provider the port of its URLs); DNS, UDP and TCP 53 (cluster names and the names of an external identity provider) |
| certificate solver of cert-manager, while it runs | `acme-http01-solver` | `tre` | Traefik, TCP 8089 | nothing |
| Postgres | `postgres` | `tre-data` | session, hub and load job (with the airlock on, also the airlock controller of `tre-airlock` and every pod of `tre-run`), TCP 5432 | nothing |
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
- With the airlock on, its page is a second OAuth service of this hub, `tre-airlock`, and every user
  gets one more scope, `access:services!service=tre-airlock`. The token that the page gets carries the
  user's name and groups and can do nothing else. See [the airlock](tre-airlock.md#identity).
- Named servers, admin access to user servers, user options, and user-chosen
  images or profiles are off. There is exactly one image, pinned by digest.

Trust assumption: the existing hub is the identity authority, so its
administrators and its account-naming rules are trusted for TRE identity. A
dedicated identity-provider client bound to issuer and subject removes this
and is a values-only change. It should be in place before sensitive data.

## Data access and audit

Roles in the TRE database:

- `tre_owner`: owns the schemas; used by operator load jobs only. With
  [the airlock](tre-airlock.md) on, it can log in only while a load is open, see
  [Load data](#load-data).
- `tre_reader`: `NOLOGIN` group role holding `SELECT` on the CDM and
  vocabulary schemas. Read-only by grants, not by a session setting. With the
  airlock on there is one exception, `tre_submitter` below.
- `tre_broker`: `LOGIN CREATEROLE`, no data grants, member of `tre_reader`
  `WITH ADMIN TRUE, INHERIT FALSE, SET FALSE`, plus `pg_signal_backend`,
  `pg_read_all_stats` and `EXECUTE` on `pg_ls_tmpdir`.
- `tre_s_<hash>_<random>`: one per session, created by a hub hook at spawn,
  enabled once and never again. The hash is of the user name. A user has at
  most one that can log in. Member of `tre_reader` `WITH INHERIT TRUE, SET FALSE`, connection
  limit, temp-file limit, `VALID UNTIL` the maximum session lifetime. The hub
  sends its password to Postgres only as a SCRAM verifier.
- `tre_submitter`: only with the airlock on. `NOLOGIN` group
  role that may insert into three columns of `airlock.submission`, and may read
  nothing there. The broker has it as it has `tre_reader`, and makes each new
  session role a member of both. When it drops a session role, it revokes both.
- `tre_airlock`: `LOGIN CREATEROLE` only with the airlock on, for its controller.
  It reads and deletes the submissions and what a run leaves, and may make, end and
  drop the roles of runs as the broker does for sessions. Each of the two administers its
  own groups and the roles that it made, and cannot alter or drop those of the other. Postgres
  would let each grant one of its groups to a role of the other. The code of neither does.
- `tre_r_<execution>` and `tre_w_<execution>`: the reader and the writer of one run of
  the airlock. The reader has the rights of `tre_reader` with the
  limits of a session, and `tre_runner`, which may claim a run. The writer has only
  `tre_run_writer`, which may insert the outputs. The full table of rights is in
  [the airlock](tre-airlock.md#database-roles).
- `tre_log_reader`: `NOLOGIN`, with the airlock on. It owns the one function that reads
  the audit log for the airlock.

The bootstrap makes the schema `airlock`, its tables and functions, and these roles when
the airlock is on. When it is off again, the next start of the database takes the
login of `tre_airlock`, the grants and memberships of all of them and the membership of
every session role, drops every run role, empties the tables of submissions and runs, and
gives `tre_owner` its login back. The table of the loads stays. A database that never had
the airlock gets none of this. A session from before the airlock was turned on
cannot submit: its researcher starts a new one.

Postgres lets every role change two things about itself that bear on this,
and has no setting that forbids either:

- **Its settings**, the timeouts among them. The timeout on the role is
  therefore only the default of a session, and the hub holds the limit of
  `session.database.statementTimeout`, 30 minutes by default. It looks at every
  reaper pass. A pass comes each minute or, when one is slow, later, so
  everything below can last for the limit and about a minute more, or longer where it
  says so:
  - **A statement** that has run for longer is cancelled. The time counts from
    the start of its transaction or, if that is earlier, from the arrival of the
    client's message: statements sent in one message count together. A function
    called through the fast path counts from its call. A client that leaves a
    fetch unfinished, with no sync after it, counts as still running. A
    connection whose statement is two minutes past the limit is ended, as a
    cancel does not reach a statement that waits for its client.
  - **A transaction that is open for longer than the limit** has its connection
    ended, whatever ran in it and however recently. A small query now and then
    does not keep it. If a statement is running at that moment, it is only cancelled,
    and a later pass ends the connection if there is no `ROLLBACK`.
  - **A transaction that has failed** and was not rolled back counts from the first
    pass that sees it so, and then has its connection ended. Postgres has released
    its locks and files, but a connection that listens still holds back the queue of
    `NOTIFY`. Further statements do not extend the time. Together with the time before
    the error, such a transaction can last for twice the limit and about three minutes.
    The hub sees only the state at each pass. If every pass finds the connection in a
    failed transaction, they count as one, also when it was rolled back and another one
    failed in between. A pass that finds it in any other state ends the count, and a hub
    that restarts counts anew.
  - **A cursor `WITH HOLD`** that has kept a file for longer than the limit has
    its connection ended, also while a later statement runs. The time of a file has
    whole seconds. So if a statement began within about a second after the file and is past
    the limit too, the hub cannot tell which of the two the file belongs to. It then only
    cancels the statement, and ends the connection at the next pass. A cursor whose rows
    fit in memory has no file, and stays.
  - **A queue of `NOTIFY` that is held back** for longer than the limit ends every
    session connection that has a statement or a transaction at that moment,
    or that waits for its client to take what it sent, **also of researchers who did
    not use `NOTIFY`**. Postgres does not show which
    connection holds the queue back. Held back means that at every pass more than 1
    percent of it, about 80 MiB, waited for a listener. A listener that is idle reads
    at once, so normal use stays far below that. The time counts from the first pass
    that sees the queue so. The connections therefore end at the latest two passes after
    the limit, about two minutes, and a hub that restarts counts anew. Of the idle
    connections, this ends those with an open transaction and those that wait to write to
    their client. It leaves those that only wait for the next message of their client.

  Otherwise, a connection that is idle outside a transaction is left alone. While the hub
  is down, only a session's own timeouts hold for it, which it can switch off.

  The hub does all of this for the runs of the airlock too: one of them could hold back what
  the sessions wait for. The airlock's controller does the same for the runs alone, except for
  the queue of `NOTIFY`. Every controller does it, also one that waits for another or has no connection to
  the airlock's records. So while the hub is down, their statements, transactions and cursors
  still end.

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

A result that is fetched in parts is one transaction, so all parts together share
one limit. Examples are a named cursor in `psycopg2`, `dbFetch` on a cursor in R, and
`setFetchSize` without autocommit in JDBC. If the limit comes during a fetch, that
fetch is cancelled. If it comes between two, the connection ends. Fetch a large
result faster than the limit, or split it into several queries.

If the connection ends and a new one fails with `role "..." is not permitted to log
in`, the session itself was ended: it expired, or the database has restarted or ended all
sessions as described under
[What a session can write to the data volume](#what-a-session-can-write-to-the-data-volume).
Files in the workspace are kept, and the desktop stays open, but it gets no access to the
database back. **Save your work to the workspace first.** Then stop the session in the hub
and start it again. That replaces the desktop: what an editor has not saved, what programs
such as R or Python hold in memory, and jobs that run there are lost.

While the database starts, or cleans up as described there, a new connection fails with
`pg_hba.conf rejects connection`, normally for a few seconds. If it goes on, tell the operator.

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
long. An event trigger refuses `ALTER DEFAULT PRIVILEGES` to sessions and to the runs of
the airlock, which create nothing that it could apply to. A dump of the whole database has this trigger, and
only the superuser can restore it: for a restore as `tre_owner`, dump the schemas
`cdm` and `vocab` only (`pg_dump -n cdm -n vocab`). No `dblink`, FDW or untrusted language is installed.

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
class, `tre-postgres-temp`. Its directory `pgsql_tmp` is mounted at `base/pgsql_tmp`
in the data directory.
Its size, `postgres.tempSize`, is the limit of all of them together. No session
can write a temporary file anywhere else, so none can fill the volume that holds
the data and the write-ahead log with them. The directory `pgsql_tmp.notify` of the
same volume is mounted at `pg_notify`. It holds the queue of `NOTIFY`, which every role
may fill and no setting turns off. The volume is protected as the others
are, but losing it loses nothing: Postgres empties it at each start.

**The storage class must enforce the size of each claim**, with a file system or
a block device for each one. Some provisioners, such as those that make
subdirectories of one NFS share, hand out directories of one file system and do
not enforce the size. The data, temporary-file and audit claims then share their
free space, and whatever fills one fills all three. The chart cannot see this, so
check it after the deployment: step 8 of [Enable the hub](#enable-the-hub).

## Guards

`charts/tre` fails to render when: `cni` is not `cilium`; `allowedUsers` is
empty or has an entry that is no user name; an image is not pinned by `@sha256:`; the hostname equals the existing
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
6. The session role can read the CDM; cannot write, except that with the airlock
   on there is one table that it can insert into and not read; cannot create large objects,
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

- `charts/argo` lists `tre`, `tre-data` and the two namespaces of
  [the airlock](tre-airlock.md), `tre-airlock` and `tre-run`, as destinations of the
  `workloads` project, when `projects.enabled` is on. It also allows that project
  the admission policies that the airlock will use.
- `charts/monitoring` always has the two Alloy rules: one drops the logs of the
  sessions, of the database and of every pod of the airlock, the other the
  Kubernetes events of all four namespaces.

1. Leave the TRE off. Set `monitoring.strictRoleMapping: true` (with
   `GrafanaAdmins` and `GrafanaGH.allowed_organizations` limited to operators)
   if `security.logging` is on, then sync `apps`, `argo` and `monitoring`. The
   `argo` Application lets ArgoCD deploy into the new namespaces. The
   `monitoring` Application keeps the logs of the sessions, the database and the
   airlock, and the events of all four namespaces, out of the shared log store,
   and locks Grafana down to operators before any TRE session starts.
2. Check that Alloy runs with both exclusions and that Grafana restricts login
   to operators. The Alloy restart rules out a pod that still has the old
   configuration. Each `grep` must print its rule, or the commands stop:

   ```bash
   kubectl -n monitoring get configmap monitor-alloy \
     -o jsonpath='{.data.config\.alloy}' > alloy.config
   grep -F 'regex = "tre-data;.*|tre-airlock;.*|tre-run;.*|tre;singleuser-server"' alloy.config &&
   grep -F 'regex = "tre|tre-data|tre-airlock|tre-run"' alloy.config &&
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

With `tre.airlock.enabled: true` there are more, in `tre-airlock/tre-airlock-secrets`. Two of them are also in a
Secret of the hub: `postgresAirlockPassword` in `tre-data-secrets`, as `postgres-airlock-password`, and
`airlockApiToken` in `tre-secrets`, as `airlock-api-token`. See
[the airlock](tre-airlock.md#values-and-secrets).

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
modes. With `tre.useSecretsFile`, the gate and the database restart too, and a restart of
the database ends all research sessions. Tell the researchers to
[save their work](#what-a-restart-costs-a-researcher) before. With
`tre.useExistingSecrets`, ArgoCD does not see the change, so restart them:

```bash
kubectl -n tre rollout restart deployment/tre-gate          # gate-api-token
kubectl -n tre-data rollout restart statefulset/tre-postgres # a postgres-* key
kubectl -n tre-airlock rollout restart deployment/airlock-controller # postgres-airlock-password, with the airlock on
kubectl -n tre-airlock rollout restart deployment/airlock-web # airlock-api-token, with the airlock on
```

The passwords of the airlock's own database are in the Secret `tre-airlock/tre-airlock-secrets`, that of the page
under the key `web-password`. The database takes them over when it starts, so it restarts too: see "Change a
secret" in [tre-airlock.md](tre-airlock.md).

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
limit, so a file stays for that limit and about a minute more, or two if a statement
began [within about a second after it](#data-access-and-audit). Files count
against `tempFileLimit` as long as they stay. After a crash, Postgres removes all
temporary files when it starts.

**The notification queue** is on this volume too. Postgres stops it at 8 GiB, and
`NOTIFY` then fails with `too many notifications in the NOTIFY queue`. Measured, four
connections wrote 0.3 GiB/s to it, so a session can reach that within a minute. The
entries stay while a listener has not read them. A listener reads between two
transactions, if its client takes what it sends. The hub ends a transaction that is too
old. It also ends every connection at work when the queue was above 1 percent at each
pass for longer than the limit, because a client can begin a new transaction in the same
message that ends the last one. [Data access and audit](#data-access-and-audit) has the
times. At its next pass the hub frees what every listener that is left has read. Below 1 percent, about 80 MiB, the
entries can stay for as long as the session. If the volume is full
first, `NOTIFY` fails with `could not access status of transaction 0`, and so does a
connection that listens. Others continue. While no byte is free, Postgres cannot free
the queue either. It can as soon as another file goes. With a `tempSize` below 9Gi
the queue alone can fill the volume, and then only a restart of the database empties
it. So keep `tempSize` at 16Gi or more, with which the queue fits into the half that
the rule above leaves free.

To see the fill level, what takes the space, and who holds a file:

```bash
kubectl -n tre-data exec tre-postgres-0 -c postgres -- sh -c \
  'cd /var/lib/postgresql/data/pgdata && df -h pg_notify && du -sh base/pgsql_tmp pg_notify && du -a base/pgsql_tmp | sort -n | tail'
```

`base/pgsql_tmp` has the temporary files, each with the process ID in its name.
`pg_notify` is the queue of `NOTIFY`, whose files do not show who filled it.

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
automatic sync on. This ends all research sessions, see
[What a restart costs a researcher](#what-a-restart-costs-a-researcher).

**The upgrade of a TRE from before this volume** needs no migration, but check
the values first. The chart now requires
(min(`connectionLimit`, 92) + 8) x `tempFileLimit` to be at most half of
`tre.postgres.tempSize`, whose default is 25Gi. A TRE that raised
`connectionLimit` or `tempFileLimit` can fail this where it passed before: with
`connectionLimit: 43` and `tempFileLimit: 256MB` it needs 26Gi. Set
`tre.postgres.tempSize` in the same change that moves to this chart, or the sync
does not render. The sync
creates the volume and restarts the database once, which ends all research sessions, see
[What a restart costs a researcher](#what-a-restart-costs-a-researcher). Temporary files that an earlier crash left on the data volume are
removed at that start. Then check the sizes as in step 8 of
[Enable the hub](#enable-the-hub).

**The upgrade of a TRE from before the statement limit counted whole transactions**
needs no new value and no migration. It restarts the database once. Tell the
researchers that a transaction that stays open for longer than `statementTimeout` now
ends with its connection.

- From this chart on, every start of the database ends all sessions and disables their
  roles, see [What a restart costs a researcher](#what-a-restart-costs-a-researcher).
- The volume for temporary files was mounted as a whole before, and now two of its
  directories are. The bootstrap makes them, after it has removed the temporary files
  and the queue of `NOTIFY` that a crash left. So the upgrade also works when these had
  filled the volume.
- The hub and the database restart independently. Until the database has restarted,
  the new hub logs `TRE files of cursors not checked for the time limit`. All its
  other checks work meanwhile.

**A rollback of that upgrade** needs no preparation. The earlier chart mounts the
whole volume at `base/pgsql_tmp` again. The names of the two directories begin like
those of temporary files, so Postgres removes them with all they hold when it starts,
also from a full volume. Only a chart whose bootstrap makes `pg_notify` on that volume
cannot start on a full one: replace the volume first, as described above. The event trigger stays, and so does the right of the hub to
list the temporary files. Neither has an effect on the earlier chart.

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

### What a restart costs a researcher

Every restart of the database ends all research sessions, also those that did nothing, and
disables their roles. The desktop stays open, without the database. To get access again, a
researcher stops the session in the hub and starts it again, which makes a new role and a
new desktop. Files in the workspace stay. Lost are the running queries, and with the old
desktop everything that is not saved: documents, what R or Python hold in memory, and jobs
that run there. With the airlock on, a run that still reads the database ends too. Its export fails,
usually as `system`, `code-failed` or `evidence`, and the researcher submits it again from the new session.
[The airlock](tre-airlock.md#the-controller) has all reasons and their order. A restart after the controller
has read the evidence and the outputs does not by itself stop an export from finishing, and it goes to review
only if the remaining checks pass. So look at its state on the page first. One that waits runs after the restart.

So tell the researchers before a planned restart to save their work to the workspace. After
an unplanned one, they can still save it, as long as they do so before they stop the session.

### When the hub restarts itself

The hub compares the files in `/etc/tre/hub` and `/etc/tre/secrets` with those it started from,
every 5 seconds. When one differs, it ends itself, and the kubelet starts it again with the new
files. This covers the values and the secrets, and also the hub's own code (`tre_hub.py`,
`tre_spawner.py`, `tre_db.py`, `tre_reaper.py`). So an upgrade of the chart that changes only that
code needs no manual step, although the hub's pod stays the same and only the restart count of its
container goes up. As [for a new list of researchers](#add-or-remove-a-researcher), it takes about
two minutes after the sync. Files that cannot be read restart nothing: the hub logs
`TRE configuration cannot be read, retrying`.

The reason is in the log from before the restart, for the code too:

```bash
kubectl -n tre logs deployment/hub --previous | grep 'TRE configuration changed on disk'
```

**Research sessions go on.** Their pods and database roles stay. Until the hub is back, nobody
can log in or start a session.

**What becomes of a session that is just starting** depends on what the new hub finds when it first
looks at its pod, while it starts:

- The pod is ready: the session goes on, with the same database role.
- The pod exists but is not ready: the hub waits for two minutes and then stops it, even if the pod
  becomes ready during that wait. Until then the hub refuses a new start. After it, the researcher
  starts the session again.
- There is no pod: the hub gives up the start and disables the database role. The researcher can
  start again as soon as the hub is back.

### When an upgrade changes the configuration of Alloy

Alloy does not restart by itself. After an upgrade that changes its configuration, for example the
rules that drop the logs of the TRE, a sidecar in its pod tells it to load the new one, normally
within about two minutes. So the new rules do not need a restart to apply. But when Alloy cannot load
the new file, it goes on with the old rules. Its log then says `failed to reload config`, and the
sidecar gets the answer HTTP 400. The [live check](#check-a-deployment) reads neither. It says
`NOT SHOWN` for `each running Alloy started after the last change of its configuration`, and ends as
`INCOMPLETE` if nothing failed, until you restart Alloy after the sync:

```bash
kubectl -n monitoring rollout restart daemonset/monitor-alloy &&
kubectl -n monitoring rollout status daemonset/monitor-alloy
```

### What a session can write to the data volume

A session may write no row, no temporary file and no notification there. What is left:

| What | Bound |
|---|---|
| Old versions of its own role and settings and of the row of the database, and rows of a refused `GRANT ... ON PARAMETER`, in the shared catalogs (`global/`) | All sessions end when they have grown by 64 MiB, see below |
| Write-ahead log of these changes (`pg_wal/`) | No hard one. Postgres aims at `max_wal_size`, 1 GB. Measured, 45 seconds of small changes without a pause took it to 1.0 GiB |
| The number of each transaction (`pg_subtrans/`, `pg_xact/`) | 4 bytes for each since the oldest one that is still open, and 2 bits for each until Postgres has frozen the tables. Measured, four connections made 37,000 in a second. At that rate the 31 minutes that a transaction can stay open make 69 million, which is about 279 MiB by calculation: 263 MiB in `pg_subtrans/` and 16 MiB in `pg_xact/`. The audit log grew four times as fast |

Postgres lets a role change its own settings and password and has no privilege,
trigger or setting against it. Each change writes the whole row again. The old version
stays until Postgres vacuums the table and, if the change was committed, until every
transaction from before it has ended. A change that is rolled back takes the same space.
A session has no right to grant anything, but Postgres can write before it refuses:

- `GRANT ... ON PARAMETER` writes a row for each name in the statement. Measured, 100,000
  names in one statement took 18 MiB.
- `GRANT` or `REVOKE ... ON DATABASE` writes the row of the database again, although it
  changes nothing and is only a warning. Measured, 20,000 of them took 4.6 MiB and 12 seconds.

**So the database ends every research session, and every run of the airlock, when the
catalogs have grown by 64 MiB.**
The database container measures them every second: every shared catalog of Postgres 16,
with its TOAST table and its indexes. The file `files/postgres/shared_catalogs` lists
them, for the measurement and for the cleanup. None is left out.

**Every start begins with a cleanup,** steps 1 to 3 below. The restart has ended every
transaction, so no old version has to stay. The size after it is the base until the next
restart: the rows in use, and small remnants. A table with its TOAST table, or an index, is
not rewritten below 256 KiB, so it can keep free space inside, all together less than 12 MiB.
The size is that of the files on the volume, rounded up to whole MiB. The base is kept in memory only, and nothing has to be remembered
about growth or about a cleanup that did not finish. A session in normal use adds about 1 KiB.

**No research session can log in while a cleanup is due,** at a start or later. The rule for
them is not in `pg_hba.conf`, which only includes the file `pg_hba_sessions.conf`:

- **To shut them out,** the container removes that file and lets Postgres load its rules
  again. At a start it does so before Postgres runs. The cleanup begins only after a login
  was refused by the rules. A session that the hub starts meanwhile cannot connect.
- **To let them in,** which happens only after a cleanup that succeeded, it puts the file
  there and tries a login that this rule decides. When Postgres shows that it has loaded the
  rule, the container logs `research sessions can log in`, with the base.
- **It tries that login again every minute,** as long as sessions may log in. If a reload has
  lost the rule, the container loads it again and logs that. Until then nobody gets in, which
  is the safe side.

The owner and the hub can log in all the time, except as described in step 2 below.
Postgres reads copies of `postgresql.conf`, `pg_hba.conf` and that rule, which the container
makes at each start and checks. So a change of the ConfigMap has no effect before the pod
restarts, and the chart restarts it. If `pg_hba.conf` is the one of an earlier chart, which
can happen for a moment during an upgrade, the container does not start Postgres.

**One pod uses the volume at a time.** The StatefulSet has one replica, and it replaces a pod
only after the old one has ended. The claim is `ReadWriteOnce`, which keeps other nodes
out, but not a second pod on the same node. That can only happen when somebody deletes the
pod by force, or runs another one with the claim. For this case the server and the bootstrap
hold a lock on the file `pgdata.lock` on the volume. The second one waits for up to 130
seconds, logs `another container still has the data volume`, and does not start before the
first has ended.

**That lock has two limits:**

- **It protects from this version of the chart on.** The database of an earlier version does
  not take it, so nothing stops a second server beside such a pod, and two servers on one
  volume destroy the data. At the first rollout of this version, and at a rollback to an
  earlier one, let the old pod end normally, and never delete it by force. If it stays in
  `Terminating`, make sure first that its containers have ended on the node.
- **The file system must enforce `flock` between the pods of a node.** The volume is a claim
  on the StorageClass in `storageClassName`, which the operator chooses. ext4 and XFS on a
  block device of its own, as [Storage](#storage) asks for, enforce it. With another file
  system, above all one on the network, look that up first: some accept a lock and ignore
  it, which the container cannot see. If the file system refuses locks, the container logs
  `the data volume cannot be locked` with the error, and Postgres does not start.

A lock file that a killed server left does not stop the next start: the container removes it
if no process of Postgres runs there. If the log still has `lock file ... already exists`,
delete the pod.

**How long a start takes** depends on what the catalogs have to give back. The pod log has
that size when the cleanup begins (`no research session can log in until the shared
catalogs are cleaned up. They have ... MiB now`). Measured after a kill, from the start of
the container until sessions could log in, the recovery of Postgres included:

| Catalogs before the cleanup | 8 CPUs | 0.15 of a CPU |
|---|---|---|
| 1 MiB | 3 s | 17 s |
| About 110 MiB, a session that passed the limit | 5 s | 9 s |
| More than 300 MiB, old versions of settings | 19 s | 35 to 83 s |
| 1 GiB, the same | 82 s | Not measured |

The cleanup itself took 1 to 71 s, and 2 to 19 s on the slowed container. Each of these
starts succeeded at the first try. A slow disk was not measured. A statement may take one
second for each MiB, so by calculation a disk that reads and writes a few MiB in a second
is enough.

**No probe restarts the container meanwhile,** however long the rewrite of a table takes. A
login waits as long as `pg_authid` is locked, so the probes of start and liveness do not log
in: they send a value that Postgres refuses before it looks up the role. The readiness probe
does log in. While it fails, the Service `tre-postgres` has no address for new connections.

**So a restart of the database ends all research sessions,** see
[What a restart costs a researcher](#what-a-restart-costs-a-researcher).

At a start, and when the limit is passed, the container shuts the sessions out as described
above. Then it:

1. ends the connections of all session roles and disables these roles, whoever made the
   catalogs grow. The file `files/postgres/session_roles` says what their names begin with:
   those of the sessions, and with the airlock on those of its runs, which end too. The owner,
   the hub, the airlock's controller and a running load are not touched. If a connection
   or a role that can log in is left, or anything else fails, it logs the error and tries
   again after the pauses described below, until it has succeeded.
2. resets the settings of the disabled roles, except their limit for temporary files and
   what makes the plans of a run readable (`auto_explain`), and gives the space back with
   `VACUUM`. Then it rewrites with `VACUUM FULL` each
   table that still has more than 256 KiB together with its TOAST table, and with
   `REINDEX` each index over 256 KiB. `VACUUM` alone cannot shorten a table with a row in use
   on its last page, which is where small changes leave it. If such a table still has old
   versions, by the count of Postgres, step 2 fails instead of copying them. That count is
   an estimate, so a success does not mean that no old version is left.
   A rewrite needs free space for the rows in use, their indexes and the write-ahead log,
   beside the old files.
   Each table and each index has its own statement, small ones first, with its own limit of
   8 seconds and one more for each MiB. So no limit covers the whole cleanup, and a try that
   fails keeps what it has done: the next one goes on with what is still large.
   A login can wait meanwhile: for up to two seconds while a `VACUUM FULL` or a `REINDEX`
   waits for its lock, and then until that table or index is rebuilt, at most until the
   limit of that statement. Measured under constant logins, the slowest `REINDEX` took
   0.16 seconds. A `VACUUM FULL` of every catalog in turn, of the usual size, made no login take
   longer than 0.14 seconds.
3. measures at once. At a start, that is the base. Later, the cleanup has succeeded only if
   less than 12 MiB above the base are left. What is left still counts as growth.

**If a step fails,** the container tries again after 1 second, then after 2, 4 and so on, up
to 60. Each try has one line in the pod log. **Research sessions stay closed until the
cleanup succeeds:** one that the hub starts meanwhile cannot connect, and can when the
cleanup has succeeded. Step 1 is not repeated, unless it failed or a login showed that the
sessions were not shut out. A role that the hub makes while step 1 itself still fails can be
disabled by its next try, and the user then stops the session and starts it again.

**If the sessions cannot be shut out, the server stops.** Each try of a cleanup first shows
that Postgres refuses them. If a login does not show that, or the file with their rule cannot
be removed, the container ends the sessions that are there and tries again for 5 seconds.
With the last answer that can take about 10. Then it logs `no login shows that new research
sessions are refused. So the server must stop`, and stops, because there would be nothing to
keep them out. A load of the owner that runs then ends with the server, and must be started
again. Kubernetes starts the server again, with the sessions shut out before Postgres runs. A
server that is only starting, recovering or stopping lets nobody in, and is waited for.

**If the watch over the catalogs itself ends,** for whatever reason, the container stops
the server, logs `stopping: the watch over the shared catalogs ended`, and Kubernetes
starts both again. The server gets 110 seconds to stop, about as when the pod is deleted.
Apart from sessions that cannot be shut out, what an operator must repair does not end the
watch, so it causes no loop of restarts: the sessions stay closed, and the database stays up. If only the size cannot be read while the
sessions are open, the container logs that, and the limit does not hold meanwhile.

`VACUUM` reports no error when it must keep the old versions because a transaction is
open that may still see them. That is why the container looks at what is left. A very short transaction is
enough, if it began while an older one that writes was open. Seen in a test: an
`ANALYZE` of autovacuum that took 0.4 seconds kept 81 MiB. The next try then succeeds. A
long transaction, such as a load of the owner, keeps the sessions closed until it ends.

This does not need the hub. It ends the sessions of researchers who did nothing, because
Postgres cannot tell who did it: a change that was rolled back leaves no trace in the
catalogs.

**What a researcher sees:** the connection ends, and a new one fails with `role "..." is
not permitted to log in`, or `pg_hba.conf rejects connection` until the cleanup is done.
The researcher saves the work to the workspace, then stops the session in the hub and starts
it again, as after [a restart](#what-a-restart-costs-a-researcher).

**What the operator does:** the pod log has one line for each cleanup, whether it
succeeded or failed, and for each try that failed before the cleanup began. It also says when the size cannot be read, and
whether research sessions can log in.

```bash
kubectl -n tre-data logs tre-postgres-0 -c postgres | grep -E "shared catalogs|research sessions can log in"
```

The line of a cleanup that is not that of a start names up to five roles with `ALTER`, `GRANT` or `REVOKE` in their
statements in the two newest files of the audit log. That is only a hint. A harmless
`ALTER ROLE` is named too, and a session can write the statement so that it is not found.
The audit log has the proof. Look for the sessions that repeat `ALTER ROLE`, `ALTER USER`,
or `GRANT` or `REVOKE` on a parameter or a database, before the time of that line:

```bash
kubectl -n tre-data exec tre-postgres-0 -c postgres -- sh -c \
  "grep -hiE 'role=tre_[srw]_.*(alter|grant|revoke)' /var/log/tre-audit/audit-*.log | cut -c1-300 | tail -n 50"
```

The hub's log has the user of each session role, `tre_s_…` (`TRE session opened`). It does
not have the roles of a run of the airlock, `tre_r_<execution>` and `tre_w_<execution>`. The
airlock's records say whose execution that is:

```bash
kubectl -n tre-airlock exec airlock-postgres-0 -c postgres -- psql -U postgres -d airlock -c \
  "SELECT e.requester, e.id AS export FROM airlock.execution x JOIN airlock.export_state e ON e.id = x.export_id WHERE x.execution = '<execution>'"
```

Remove that user from `tre.allowedUsers`. Otherwise their next session or export can do the
same again.

If the line says `The cleanup failed`, it also says why. The container tries again by
itself, at the latest after a minute. To see the error at once, run the cleanup by hand with the
command below. **That ends every research session,** also when the cleanup has succeeded by
itself in the meantime. Their roles stay enabled, so programs can connect again.

| The line has | What to do |
|---|---|
| `old versions that an open transaction may still see` | Find that transaction, as described next |
| `MiB are left, with a base of` | Something was written meanwhile, or rows in use have grown. If the next lines say it too, see **Accept a new base** |
| `canceling statement due to lock timeout` | Something holds a lock on the catalogs. Look for an old transaction of `tre_owner` in `pg_stat_activity` |
| `No space left on device` | Enlarge `tre.postgres.dataSize` |
| `their size cannot be read` | The script worked. Look at the data volume |
| `the list of the shared catalogs is not whole`, or `the list of the session roles is not whole` | Restart the pod. If that does not help, look at the ConfigMap `tre-postgres-scripts` |
| `canceling statement due to statement timeout` | One table or index took longer than 8 seconds and one for each MiB. The next try goes on from there. If it comes again, look at the load of the database and at the disk |
| `So the server must stop` | The volume of the pod for `/var/run/postgresql` cannot be written, Postgres did not load its rules, or it gave no answer. The container starts again by itself. If the line comes again, delete the pod, and look at the node and at the load of the database |
| No reason at all | The cleanup got no answer for ten minutes and more. Look at the load of the database |

If the log repeats `no login shows that research sessions can log in`, the cleanup has
succeeded, and what is missing is the rule or an answer. The container tries again, at least
every minute. As `postgres`, look for the reason:

```sql
SELECT file_name, line_number, error FROM pg_hba_file_rules WHERE error IS NOT NULL;
SELECT count(*) AS connections, current_setting('max_connections') AS limit FROM pg_stat_activity;
```

With an error in the first, or no reason in either, restart the pod. When the connections are
at the limit, end some of them.

If it says once that `postmaster.pid cannot be read or has no status`, 30 seconds after a start, the
container cannot see that Postgres has started. It waits for that, so no cleanup begins and no
research session can log in. Look at the data volume and at the owner of that file, and restart the pod.

If it repeats `not started: pg_hba.conf is not the one for this script`, the two ConfigMaps
of the database are not from the same chart. Sync `tre`. Do the same for `not started: the
list of the session roles is not whole`.

**Find the transaction.** The line names up to three connections that had the oldest open
transactions when the cleanup began, by process, role or kind, and time. That is a hint:
one of them can have ended since, and not each of them keeps old versions. Compare the
process, the role and the time with what is there now, before you do anything:

```sql
SELECT pid, usename, backend_type, state, xact_start, state_change, wait_event
FROM pg_stat_activity WHERE backend_xmin IS NOT NULL OR backend_xid IS NOT NULL
ORDER BY xact_start;
```

Wait for that transaction to end. If it is a load that must not go on, end it as
`postgres` with `SELECT pg_terminate_backend(<pid>)`. What it has not committed is lost.

**Accept a new base.** A restart takes all rows in use into the base. It is the right step
when rows that somebody wants have grown while the database ran, such as roles or long
settings that an operator made. No cleanup can remove these. Look at them first, as
`postgres` in the database `tre`:

```sql
SELECT starts_with(rolname, 'tre_s_') AS of_a_session, count(*),
  pg_size_pretty(sum(pg_column_size(rolpassword))) AS passwords FROM pg_authid GROUP BY 1;
SELECT CASE WHEN setrole = 0 THEN 'all roles' ELSE pg_get_userbyid(setrole) END AS role,
  pg_size_pretty(sum(pg_column_size(setconfig))) AS settings
FROM pg_db_role_setting GROUP BY 1 ORDER BY sum(pg_column_size(setconfig)) DESC LIMIT 10;
SELECT count(*) AS parameters FROM pg_parameter_acl;
SELECT relname, pg_size_pretty(pg_total_relation_size(oid)) AS size, pg_stat_get_dead_tuples(oid) AS old_versions
FROM pg_class WHERE relisshared AND relkind = 'r' ORDER BY pg_total_relation_size(oid) DESC LIMIT 5;
```

Run them again after a minute. If the numbers go up, somebody writes now: find out who,
as described above, before you accept anything.

It is the wrong step in these cases:

- The line has `old versions that an open transaction may still see`. That space comes
  back by itself.
- The rows belong to roles that begin with `tre_s_`. The hub drops these by itself, as
  described next.
- Rows are there that nobody can explain. Find out who made them. If nobody needs them,
  remove them, and the next try succeeds.

**When the roles of sessions go.** The hub keeps the disabled role of a session that has
ended until an hour after the end of its lifetime, `rolvaliduntil`, which is the maximum
session age after its start. So it is normal that such roles are there. Something is wrong
only with those that this lists. Look into the hub's log for them:

```sql
SELECT rolname, rolcanlogin, rolvaliduntil, (SELECT count(*) FROM pg_stat_activity WHERE usename = rolname) AS connections
FROM pg_roles WHERE starts_with(rolname, 'tre_s_') AND rolvaliduntil < now() - interval '1 hour 10 minutes';
```

Then restart the database, which ends all research sessions:

```bash
kubectl -n tre-data delete pod tre-postgres-0
```

It worked when the log of the new pod has `research sessions can log in`, with the new
base, and a session that you start in the hub can run `SELECT 1` in the database.

**What a restart takes into the base.** The rows in use, and the small remnants that the
cleanup of every start may leave, all together less than 12 MiB. Of its rows in use, a session
can keep almost none:

| Statement of a session | Rows in use that it leaves | After the next cleanup |
|---|---|---|
| `ALTER ROLE CURRENT_USER SET ...`, in `pg_db_role_setting` | Five rows, one for all databases and one for each. All together less than 64 MiB, or the limit is passed | Gone: step 2 resets the settings, before it measures |
| `ALTER ROLE CURRENT_USER PASSWORD ...`, in `pg_authid` | One value, with the same limit | Gone from 1,000 characters on: step 1 removes such a password |
| `GRANT` and `REVOKE` on a database (`pg_database`) or a parameter (`pg_parameter_acl`) | None. The row of the database stays as large as it is, and those of a parameter are rolled back | |

So about 2 KiB for each role are left, until the hub drops the role. Measured, a session
left 18 MiB of settings before a restart, and the base after it did not have them. **The base
is normally 1 or 2 MiB.** If the log shows a much larger one after a start, look at the rows
as described above: only the owner, the hub or an operator can have made them.

**How much can be added.** Measured on a test server with 8 CPUs, until the space was
given back:

| Who writes | Catalogs grew by |
|---|---|
| One session, one connection | 76 MiB |
| One session, five connections on the five rows that a role can have | 100 MiB |
| Three sessions with five connections each | 97 to 105 MiB |
| One session that rolls back and rests whenever the database looks | no more than the others |
| One session, five connections, one savepoint for each change | 65 MiB, and `pg_subtrans/` by 3 MiB |
| One session, four connections that repeat a refused `GRANT ... ON PARAMETER` with 20,000 names | 71 MiB |
| One session, four connections that repeat `GRANT ... ON DATABASE`, on a database with rights for 1,000 more roles | 65 MiB |

These are observations, not a guarantee. The worst case is 64 MiB plus what is written
until the sessions have ended, which took up to two seconds. The fastest writers reached
about 110 MiB/s here, which makes about 300 MiB. That is for the sessions that were there
when the limit was passed, and for a first try that succeeds. A faster disk and processor
make it more. Each second that ending the sessions fails adds to it, although every try
first ends the connections.

These cases take more:

- **While a transaction of the owner is open,** such as a load, committed changes from
  after its start cannot be given back. The cleanup then fails until the load ends, see
  below. It succeeds by itself within about a minute afterwards. To do it at once, with the
  effect that every research session that is connected loses its connection and its queries:

  ```bash
  kubectl -n tre-data exec tre-postgres-0 -c postgres -- psql -X -v ON_ERROR_STOP=1 \
    -U postgres -d tre -f /opt/tre-postgres/reclaim_catalogs.sql
  ```

- **A login that Postgres let in before the sessions were shut out** can appear up to 36
  minutes later, on a disabled role. The cleanup therefore ends the connections of all
  session roles again before each of its statements. While it waits for its next try, the
  container ends their processes every second, by the role in the name of the process. So such
  a login can write for as long as one statement takes. Whole cleanups after 64 MiB took up to 1.7
  seconds here. At 110 MiB/s that makes about 190 MiB. What it writes counts as growth, and
  from 12 MiB on the cleanup has failed. On a loaded server a statement can take longer, up
  to its limit, and the writer is slower too. Each such login has one try, and there are at
  most as many as Postgres admits connections.

**What this adds to the audit log.** Reading the size of the files adds nothing. Measured:

| What | Adds |
|---|---|
| The login of every minute, while sessions may log in | 150 bytes each time, about 0.2 MB in a day |
| The probes of start, liveness and readiness | About 0.5 to 0.8 KB each time, about 6 MB in a day |
| A start, or the first try of a cleanup | About 40 KB, and 0.6 KB for each session role that is disabled or reset |
| Each further try, while a cleanup fails | 1.7 KB, after pauses of 1, 2, 4 and so on up to 60 seconds. Measured in one hour: 62 tries and 107 KB. By calculation 77 MB (74 MiB) in 30 days |

Postgres writes a line for every connection before it knows anything about it, so there is no
way to try a login without one. The attempts of clients to log in come on top, as always.

**What the audit log has of a cleanup.** Its statements are in two files, `end_sessions.sql`
for step 1 and `reclaim_catalogs.sql` for step 2. The log gets the statements of each file in
full the first time that the file runs in a cleanup, also when that is a later try because
step 1 failed before, or because there was no connection or the file could not be opened. When a file runs again in the same cleanup, its statements are left
out, also those that the earlier run did not reach because of an error. Its connection, and an
error of Postgres, are in the log every time.

What the container itself decides is not in the audit log, only in the pod log: that the size
could not be read, that too much was left above the base, that the sessions could not be shut
out, and when the next try comes. The command under **What the operator does** above shows
these lines. After a restart of the container, add `--previous` to see those from before it.
They are gone when the pod is deleted.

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

**With the airlock on**, each load has a number, so that a run starts only on the data that it
was meant for. `tre_owner` can log in only while a load is open. So a load has one command
before it and two after it, all as the superuser through the socket of the pod:

```bash
tre_psql() { kubectl -n tre-data exec tre-postgres-0 -c postgres -- psql -U postgres -d tre "$@"; }
tre_psql -Atc "SELECT generation FROM airlock.dataset WHERE sealed_at IS NULL AND dataset IS NULL"
tre_psql -Atc "SELECT airlock.open_load()"      # prints the number of a new load
# the load job, as above. Without it, if the data that is there is what you name
tre_psql -c "SELECT airlock.close_load(<number>, '<dataset>', '<version>', '<vocabulary version>')"
kubectl -n tre-data rollout restart statefulset/tre-postgres
kubectl -n tre-data rollout status statefulset/tre-postgres
tre_psql -c "SELECT * FROM airlock.dataset ORDER BY generation DESC LIMIT 1"   # sealed_at is set
```

A load can be open already, as after the airlock was turned on. Then the first command
prints its number, and you leave the second one out. The restart
[ends all research sessions](#what-a-restart-costs-a-researcher), so announce it. It is needed: closing the load stops new logins, and only the
restart ends those that are there. The restart then seals the load with the class in
`tre.dataClassification`. A test fixture that the database makes itself is sealed already
only if no load was open and `cdm` and `vocab` had no other table or view. Otherwise you close the load.

If the data may have changed while an older version of the chart ran, for example after a
rollback, the seal from before says nothing about it. Then open and close a new load before
exports go on.

### Check a change

The tests of the gate need `jupyterhub==5.5.5` and are skipped without it, except
in CI.

```bash
python3 -m unittest discover -s charts/tre/tests -p 'test_*.py'
python3 charts/tre/tests/verify_postgres.py  # Docker: roles and audit log
python3 charts/tre/tests/verify_hub.py       # Docker: login, scopes, sessions
python3 charts/tre/tests/verify_airlock_frame.py  # Docker: the airlock's namespaces and its database in k3s
python3 charts/tre/tests/verify_airlock_job.py  # Docker: a run of the airlock in k3s, its admission and its programs
python3 charts/tre/tests/verify_airlock_controller.py  # Docker: the airlock's controller at work, its crashes, and the live tests in k3s
python3 charts/tre/tests/verify_airlock_records.py  # Docker: the airlock's records, backup and restore
python3 charts/tre/tests/verify_airlock_tre_db.py  # Docker: submissions, loads, runs and the airlock's controller
python3 charts/tre/tests/verify_airlock_page.py  # Docker: the airlock's page, its login and its records, in Chromium and Firefox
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

4. With the airlock on, announce a break and add `--airlock <another user>`, whose session runs as well.
   The script first reads whether everything is as these tests need it. **If not, it changes nothing, runs no other check
   either, and says what is wrong.** It then submits programs as both, which are the live tests 2, 4 to 8 and 14 to 17 of
   [the airlock](tre-airlock.md#live-tests). **It deletes pods of the airlock, drains the node of one run
   and restarts the TRE database**, which [ends all research sessions](#what-a-restart-costs-a-researcher), also those of the
   two users. The data must be synthetic. It needs
   9 of the 10 exports that the first user has in 24 hours and 9 of those of the second, a sealed load, and about
   `airlock.run.maxSeconds` and 20 minutes. Nobody else may submit meanwhile. Three of its checks need something
   of the cluster: Loki in `monitoring`, a run on the node of one of the two sessions, and a run on another node than the
   TRE database. The scheduler decides the last two. **Without them the script fails**, and says which one was not there.
5. To test the page of the airlock too, add `--page <folder>` to `--airlock`, for the live tests 1 and 9 to 13. The
   first user must not be in `airlock.reviewers`. The second one must be, and so must a third person, who needs no session.
   The script logs nobody in: open the page in three browser profiles, log in as each of the three, and copy the value of the
   cookie `__Host-service-tre-airlock` from the browser's developer tools into the files `requester`, `reviewer`
   and `reviewer2` of a new folder that only you can read (`umask 077`). **Each file is a login. Delete the folder afterwards.**
   The script reads and decides exports on the page, only its own. It submits one more, so it needs all 10 exports of the first user.
   **This one it approves and downloads**: a count by year of birth, with no count below 10. It then withdraws the approval, and rejects
   all others. For a moment it suspends the CronJob `airlock-backup`. A backup of the last 6 hours must be on record.
   Because the requester sees nothing before a full hour is over, it waits three times for a certain part of an hour or for
   the next one, **each time for up to an hour**. Near its end **it asks you to log the third person out** of the hub in their
   browser, and waits up to an hour more for it. No limit is for all of this together.
6. On an installation of its own only, whose state is synthetic and disposable, add `--turn-off` too, for live test
   19. The second user then needs all 10 exports. The test begins when you have stopped the session of the second user and started it
   again, because the restart before has ended it. The script asks for that too. **You make each change of the values and each sync** of
   [Turn off](tre-airlock.md#turn-off) and then of [Turn on](tre-airlock.md#turn-on), when the script asks for it. The script changes no value. It starts a run,
   waits up to an hour for each sync, and checks after the first one that the airlock is drained as `DRAINED` says, with
   the policies of the run still there. After a failure in that step it does not ask for the second one. After the
   second it checks what is gone and what stays. Then you turn the airlock on again, still draining, and the script checks that no page is
   there, although with `--page` an approval from before is good again. **Only after that you close the load** that is open since the
   airlock was off, and **make a new backup**. When it is on record, and no page was there until then, the script asks for `airlock.drain: false`.
   The airlock is on when it ends. With `--page` and without `--restore`, one export of the
   second user stays approved, which nobody downloaded. It has three lines that these tests made up, and the last line of the output names it.
7. On the same kind of installation, add `--restore` to `--page` for live test 18, with or without `--turn-off`. **It voids every approval.** It is the
   last test. You make a backup and do each step of [Restore](tre-airlock.md#restore), in three parts, when the script asks for it. During this test,
   wait for any unfinished backup Job and leave backup Jobs in place until the test has given its verdict; do not delete them. Between them
   the script reads in the records that they are from the backup that you just made, that the manifests are the same and the approval is there, and that
   nothing of this approval can be delivered: not before
   `airlock.recover`, not after it, and not after a new backup. If the old database stops before the script sees the final backup notes after the backup jobs have stopped, or a new backup Job appears or cannot be checked, whether the restored dump is the newest is `NOT SHOWN`. A new approval can be given before that backup, but a delivery under it has to wait for the backup, and works after it. For all of this it asks
   the database, in transactions that it takes back, because the page is away or has forgotten the logins. When all is there again, it
   checks that the backup is not suspended any more. It does not resume it itself.

**With the airlock on, exit status 0 needs `--airlock`, `--page`, `--turn-off` and `--restore`.** The last two are only for an installation of its own
whose state is synthetic and disposable, before anybody else has access. So on any other installation the best result is `INCOMPLETE`, with live tests 18
and 19 as `NOT SHOWN` and nothing else.

Each check prints one of these:

- `ok`: the script saw what the line claims.
- `FAIL`: it saw something else, or a command that it needs did not work.
- `NOT SHOWN`, with the reason: the contract asks for it, and what the script found neither shows it nor breaks it. It does not
  count as passed.
- `SKIP`, with the reason: this cluster has no such thing, or `--slow` is missing, or a control failed, which is a `FAIL` of its
  own. Read these lines. Some name a check to do by hand.

The last lines are the result, with each check that failed or was not shown. After them come a `NOTE` for you, and last of all what is `TO DO BY HAND`.
The first row that fits counts:

| What the run had | Result | Exit status |
|---|---|---|
| it could not start: a wrong argument, no `kubectl`, or no hub with this host in the cluster | none | 2 |
| a signal ended it: Ctrl-C, SIGTERM or SIGHUP, **whatever it had found until then** | `FAILED`, with all that it had until then | 130, 143 or 129 |
| something open that must be closed, as below | `STOPPED`, then `FAILED` | 1 |
| at least one `FAIL`, or something of these tests that you must undo (`TO DO BY HAND`) | `FAILED` | 1 |
| at least one `NOT SHOWN` | `INCOMPLETE` | 1 |
| only `ok` and `SKIP` | `OK` | 0 |

So after a signal read the result, and not only the exit status: a `STOPPED` or a `FAIL` from before it is there.

**Exit status 0 does not say that nothing was skipped.** These can be skipped in a run that ends with 0, because this cluster has
no such thing or does not show it, or because you did not ask for it:

- the session has no IPv6 address, so nothing is tried over IPv6;
- the cluster has no other hub, no proxy of it or no log store, so no connection to that one is tried;
- port 80 of a public host does not answer at all from where the script runs, so nobody can say what it serves elsewhere;
- no Alloy runs, so nobody can say that a running one has the right configuration. The configuration itself is checked all the same, and a
  cluster in which no ConfigMap has one is a `FAIL`;
- Cilium publishes no status for its policies. **Then look at them by hand**, as the line says;
- a container has not started or has no earlier log any more, and the logs of the sessions of other researchers are not read;
- the budget of submissions was used up before the script came to it. It waits until the budget is back, and then the same checks run;
- the airlock is off, so nobody can submit;
- `--slow` is missing;
- what `SKIP (manual)` lists, at the end of this section.

With the airlock on, only a run with `--airlock`, `--page`, `--turn-off` and `--restore` can end with 0. Without one of them, what it would show is `NOT SHOWN`. The
airlock counts as on when its controller is in the cluster or the hub has a page for it. One without the other is a `FAIL`.

A failure stops no other check, except in these cases:

- **The script finds that something is open that must be closed**, so that a next step could show or send what it must
  not: a session can read or write submissions, has another right too many there or can become another role, a run
  reaches a network or resolves names, a login is let in that must be refused, a log or an event has something of a
  run, or the log store has something of the airlock. A cookie, a password or a form token of these tests is in the log of the page or
  of the Ingress. The hub or the page has another host in its configuration than the one that these tests know, which
  they look at before each request that has a login, also the first one. The page tells somebody what they must not see, for example the
  requester a finding or an export of this hour, or a reviewer an output that is not in their view, or anybody a file that is not one that these tests approved for them. A second look never takes that back. A view that the page opened is not on record for the
  export and the person that asked for it, so a decision with it could be about the export of somebody else. The same holds if the audit log has another role or another
  address for a run or a session than its own, which is looked at for each of them as soon as it is known, if a run
  ends because its login was used from elsewhere and the script did not do that, and if the login of the second
  session is not one of that user. It then sends nothing more, disrupts nothing, undoes what it did, and ends. **The first line of the result is `STOPPED`** and names
  the check. Close what is open before you run it again. The comment at `Unsafe` in `live_check.py` lists these checks, and says why the others are none.
- Another check failed before the programs of `--airlock`: nothing is submitted, and these tests are `SKIP`.
- The user has no session: every check that needs one is `SKIP`.
- `--page` is missing: what needs people who are logged in on the page is `NOT SHOWN`. What a stranger sees there, its certificate and
  its paths for approval and download, is checked on every run while the airlock has a page.
- `--turn-off` or `--restore` is missing: live test 19 or 18 is `NOT SHOWN`.
- A full hour began between steps of live test 10 that have to be in the same one: what they would show is `NOT SHOWN`, and a `NOTE` at the end says so. It
  says nothing about the airlock. Start the script again.
- The log of the Ingress lacks one of the views that these tests opened, as that of Traefik does without an access log or with a
  filter: that part of live test 7 is `NOT SHOWN`, and so is the part that no login is in that log. Only a `GET` of exactly this view with the
  answer 200 counts, not an address that looks like it and not an attempt that was refused. The line says which views are there. A login or a
  name of a file in what the log does have is a `FAIL` all the same. A log that cannot be read is a `FAIL`. Without `--page` nobody reads an
  export, and it is `NOT SHOWN`.
- The log of the page is lost, or its pod is replaced:
  - Log truncation, or a pod replaced after the last request with a login (so the logins stayed valid through the run): a log that cannot be
    read is a `FAIL` (`FAILED`), one that lacks an expected request — or has extra indistinguishable lines for a request with a login — makes
    "no login is in that log" `NOT SHOWN` (`INCOMPLETE`), and one that also lacks the last request, which has no login, is a `FAIL` of its
    form (`FAILED`).
  - A pod restarted while requests with a login are still sent: a new pod forgets every login cookie of the run, so the next request with a
    login is refused (`302` or `403`), its section fails (`FAIL`), the sections after it are `SKIP`, and the result is `FAILED`. If an export
    of these tests was already approved, the script cannot withdraw it with the old cookies and lists it under `TO DO BY HAND`.
- Nothing proves that the certificate which the page serves was asked for after its namespace had the label `restricted`: live test 20 is
  `NOT SHOWN`. The script compares the certificate with the requests of cert-manager, and the time of its request with the one
  that the API server has for the label. That time can be too late, for example after another change of the labels, and never too early. Both
  are whole seconds, so two that are equal show no order and are `NOT SHOWN` too. **To
  show it, renew the certificate**, with `cmctl renew airlock-web-tls -n tre-airlock`, and run the script again. This does not show that a
  solver ran: an issuer that still remembers an earlier proof for this host asks for none.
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
- With `--airlock`, both sessions must have exactly the rights to submit, be able to become no other role, and
  pass every check of what must be refused, before a program is sent as either. When the controller is missing or
  drains at that moment, that is a `FAIL`.
- With `--airlock` it reads the names of all Secrets, and never their content, and asks the API server for each of
  them, and for the log of each pod, whether the controller may read it, and for each pod whether it may run a
  command in it.
- With the airlock on, it inserts submissions as the session and rolls each back, so
  nothing is submitted. It uses up the budget of all sessions on purpose, and waits until
  the controller has set it back: for up to two minutes nobody can submit. When the
  budget was used up before, it first waits for that, up to two minutes more. While the
  airlock drains, or when the controller's setting for that is not clear, it sends no
  insert and no reset at all, not even one that must be refused. What must be refused is then `NOT SHOWN`.
- An Alloy that has not restarted since its configuration changed can still use the old one. That is `NOT SHOWN`, until you restart it.
- With `--airlock` it first reads the state, and goes on only when both sessions are there, the controller runs and is told not
  to drain, the load is sealed, nothing waits or runs, `tre-run` is empty, its quota has room, and the exports are enough. It
  looks again before it uses up the budget, before each submission, and before it deletes, drains or restarts anything, and then
  only its own runs and its own load may be there. When a section does not come to its end, no other one begins. After any check that
  failed it disrupts nothing more, except when it failed for want of something in the cluster, such as Loki.
- With `--airlock` it submits programs that end as failed exports or wait `in review` with a bundle. They stay in the records and
  their backups, with their code, which has the password of the session and that of a run in one of them each. Both logins are over by
  the end of that session and of that run. It opens a load and closes it with the names that the data
  had, so the generation goes up by one, also when a check in between fails. It closes only the load that it can prove to be its
  own, by the number and the transaction that the audit log has beside its marker. It ends a connection only by the process ID and the
  start time that this connection itself gave. When it cannot prove which load is its own, because its connection was
  lost and somebody else opened one, it closes and restarts nothing, and tells you what to look at. It uncordons the node that it drained,
  from which it evicts only the pod of its own run. Twice it holds the controller in the finish of a run, with a lock on
  `airlock.claim` that the server ends by itself after two minutes. It makes one event in `monitoring`, to see that events
  arrive in the log store, and deletes it. At its end, after a failure and after Ctrl-C or `SIGTERM` it undoes all of this and ends
  its runs, and reads whether that worked. **What it could not undo, or could not confirm, is in the last lines of all, as `TO DO BY HAND`,**
  with what you have to do. If it is killed, look for the same: an open load, a cordoned node, runs that wait, and with `--page` [the backup and the approvals](#after-a-run-that-was-killed).
- With `--page` it opens views as both reviewers, tries decisions and downloads that must be refused, and rejects every export that these tests left
  `in review`, with a word for each. It then approves one export of its own, downloads its file once and withdraws the approval. With
  `--turn-off` or `--restore` it approves a second one, which nobody downloads. **After any check that failed it approves nothing**, except when that check failed for want of
  something in the cluster: a log store, or a run on the node that it needed. If the page takes an approval that it must refuse, that is a `FAIL`, and the
  script withdraws it. An approval that it cannot withdraw when it ends early is `TO DO BY HAND`. The views, the decisions and the delivery stay in the records. It prints no cookie,
  no token of a form, no code and no output.
- With `--airlock` it reads the logs of the airlock's pods and of the Ingress controller, and searches them for what may not be there.
- It writes a file in the workspace and removes it. With `--slow` it also starts a
  process in the session, with a file in `/tmp`. It ends the statement, the process
  and the file, also after Ctrl-C or `SIGTERM`, and then looks in the database pod
  whether the server still runs the statement. A `FAIL` says what it could not end
  or could not verify, for example when it cannot read the server's process.
- If the connection is lost for good or the script is killed, that process ends
  its statement four minutes at the latest after the limit, and removes its file
  five minutes later. The file in the workspace then stays, as
  `.tre-live-check-<random>`.

#### After a run that was killed

With `--page`, a run that was killed can leave the backup suspended, and an export of its own approved. The last lines of a run that could still
write have the same steps, with the ids. If it was killed in live test 18, [Restore](tre-airlock.md#restore) comes first: go on there at the step that you
had reached. After `airlock.recover` no approval from before counts, and its step 7 resumes the backup. The function `airlock_psql` is in [Operating](tre-airlock.md#operating).

1. See whether the backup is suspended, and by whom:

   ```bash
   kubectl -n tre-airlock get cronjob airlock-backup -o jsonpath="{.spec.suspend} {.metadata.annotations['tre-live-check/suspended-by']}"
   ```

   `false`, or nothing, is right. With `true` and a name that begins with `tre-live-check-`, the script suspended it. **Without that name somebody else did**, so ask them first.
   To resume it:

   ```bash
   kubectl -n tre-airlock patch cronjob airlock-backup -p '{"metadata":{"annotations":{"tre-live-check/suspended-by":null}},"spec":{"suspend":false}}'
   ```

   Look again after a minute: a request of the script can still have been on its way.

2. List the exports that can be those of the script, and that are approved or can still be:

   ```bash
   airlock_psql -c "SELECT s.id, s.requester, e.submitted_at, s.state, s.may_withdraw FROM airlock.export_state s JOIN airlock.export e USING (id)
     WHERE (s.may_withdraw OR s.state = 'in review') AND e.purpose = 'A live test of the airlock'
     AND convert_from(e.code, 'UTF8') ~ '(?n)^(-- |MARKER, KEY = .)tre-live-check-[0-9a-f]{16}'"
   ```

   **A row is only a candidate**, because a researcher can write the same text. An export is one of the script only if all of these hold:

   - its requester is one of the two users whose sessions the run was given;
   - it was submitted (`submitted_at`) while that run went on, and this user says that they submitted nothing themselves in that time;
   - its purpose is `A live test of the airlock`, and nothing else;
   - its code has the marker, `tre-live-check-` and 16 hexadecimal digits, in its one place. With `psql`, the first line is `-- ` and the marker, and nothing else. With
     `python3`, the first line is `import errno`, and the fourth is `MARKER, KEY = `, the marker in double quotes, a comma and a number.

   The query shows the first two, and the page the purpose and the whole code. **Do not reject an export for which one of them does not hold.** It is somebody's own, and is reviewed as any other.

   **Each export of the script has to be rejected**: a reviewer who is not its requester opens it on the page, compares its id, purpose and code, and rejects it. Those in review as well: a
   rejection also keeps out an approval that is still on its way. Then list them again, until no export of the script is there.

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

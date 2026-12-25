# The airlock of the trusted research environment

Status: design for the first version, revised after two independent reviews, not
implemented. This page is the contract that the implementation and its tests
follow. [The TRE hub](tre-hub.md) is the contract of what exists. Both hold
together: this page changes the hub's contract only where
[Changes to the hub](#changes-to-the-hub) says so. Four points wait for the owner,
see [Owner to confirm before real data](#owner-to-confirm-before-real-data).

## Goal

The airlock is the only way a result leaves the TRE. A researcher never uploads
a file. They submit a small program and say what it is for. The airlock runs that
program again in a clean Job against the TRE database, and only what this run
writes can leave. A deterministic check refuses everything it does not recognise as
an aggregate table. Then one person, never the requester, reads the program, the
SQL it ran and the output, and approves or rejects. The requester downloads
approved files from outside the session.

So the origin of every released file is known by construction: this code, this
image, this data, this one execution, this reviewer.

**Synthetic data only.** The chart refuses to render the airlock with another data
classification until the [live tests](#live-tests) have passed. See
[Before real data](#before-real-data).

Out of scope for version 1: uploads of any kind, output other than CSV and JSON
tables, notebooks and images, a program that tries a check inside a session, an
automatic comparison with earlier releases, notifications by e-mail, a second
reviewer, R (the session image has none), and the model behind the
[review agent](#the-review-agent-later).

## Words

| Word | Meaning |
|---|---|
| submission | the row that a session writes: code, entrypoint, purpose |
| export | a submission that the airlock took in, with every record that follows |
| execution | the one run of an export's code, reserved in the records before anything is created for it, and named by 32 random hexadecimal digits |
| claim | the row that the launcher writes just before the submitted code starts. An execution has room for one |
| evidence | what the audit log of the TRE database says about an execution |
| output | a file that the run wrote |
| manifest | the text that names everything the reviewer decides on. Its SHA-256 is the hash of the bundle |
| view | one showing of a bundle to one reviewer. A decision names the view it was made on |
| delivery | the recorded permission to send one approved file to the requester once |
| generation | a number that a load of data, or a restore of the records, moves forward |

## Components

`charts/tre` renders the airlock into two more namespaces when `airlock.enabled` is
true. It is off by default. What stays after it was turned off is under
[Turn off](#turn-off).

| Component | Namespace | What it does | What it holds |
|---|---|---|---|
| Controller, one pod | `tre-airlock` | takes submissions in, creates run Jobs, reads the evidence, applies the check, asks the records to accept the result | database role `tre_airlock` in the TRE database, `airlock_controller` in the airlock's, a service account for Jobs in `tre-run` |
| Page, one pod | `tre-airlock` | login, the requester's list and downloads, the reviewer's views and decisions | role `airlock_web`, an API token of the TRE hub |
| Airlock Postgres, data volume | `tre-airlock` | the records and their rules | |
| Backup, hourly CronJob, own volume | `tre-airlock` | dumps the records | role `airlock_backup` |
| Run Jobs | `tre-run` | run submitted code, one pod for each execution | two database roles that end with the run |

The controller and the page are apart because each has a power that the other must
not have. The controller can start code and read the data, and cannot decide. The
page can record a decision, and can neither start code nor reach the data.

`tre-run` holds no Secret, no volume claim and no Service. Whoever creates a pod in
a namespace can mount what is in it.

Both namespaces enforce the Pod Security level `restricted`. Every pod runs as a
user that is not root, with a read-only root filesystem, no capabilities, no
privilege escalation and `RuntimeDefault` seccomp. Only the controller has a
service-account token.

### Images

No image is built for the airlock, and the session image does not change. Every
image is named by digest.

- The controller, the page and the `collect` container run the stock hub image that
  the gate uses (`jupyterhub.hub.image`). It has Python, tornado, psycopg2, a
  Kubernetes client and the hub's login code. The scripts of the controller and the
  page come from ConfigMaps, as for the gate.
- The airlock Postgres, its bootstrap and its backup use `postgres.image`.
- The `run` container uses `image`, the session image.

**A session mounts nothing new.** The submission is one `psql` command, see
[From a session](#from-a-session). The pod of a session, its network row and its
mounts stay as the hub's contract has them.

### Kubernetes permissions

Who creates Jobs is powerful. Three layers bind the controller, so that a fault in
one is not enough.

**1. RBAC.** `airlock-controller` has one Role, in `tre-run`, and nothing anywhere
else:

| Resource | Verbs |
|---|---|
| `jobs` (`batch`) | `create`, `get`, `list`, `delete` |
| `pods` | `get`, `list` |

No `pods/log`, `pods/exec`, `pods/ephemeralcontainers`, no `create` on pods, no
Secrets, no ConfigMaps, no `patch` or `update`. The controller can read the
credentials of a run in the Job that it wrote itself. It can delete every Job in
`tre-run`. Every deletion names `propagationPolicy: Background`, because the API's
default for a Job leaves its pod behind.

**2. Admission.** The chart writes the whole pod of a run as one object, the core
`PodTemplate` `tre-run` in `tre-run`. Two ValidatingAdmissionPolicies take it as
their parameter and compare with `==`. Both have a binding with
`validationActions: [Deny]` and `parameterNotFoundAction: Deny`, and
`failurePolicy: Fail`.

| Policy | Applies to | Admits only |
|---|---|---|
| `tre-run-jobs` | create and update of `jobs` in `tre-run` | a Job whose `spec.template.spec` equals the spec of the PodTemplate; `backoffLimit` 0, `completions` and `parallelism` 1, `activeDeadlineSeconds` as rendered; no `ttlSecondsAfterFinished`, `podFailurePolicy`, `successPolicy` or `managedBy` |
| `tre-run-pods` | create and update of `pods`, `pods/ephemeralcontainers` and `pods/resize` in `tre-run` | a pod whose `spec` equals the spec of the PodTemplate |
| both | the metadata of the pod | the annotations listed under [The pod](#the-pod) and no other; the labels `app`, `tre-airlock/execution` and those of the Job controller, and no other |

- On an update, the spec has to equal the old one instead. The Job controller has to
  remove its finalizer, and the scheduler has set `nodeName` by then.
- The comparison is an allowlist of the whole pod. A field that nobody thought of,
  also one of a later Kubernetes version, makes the objects differ. There is no list
  of forbidden fields to keep up.
- It works because the spec has no value that changes between runs. What changes is in
  annotations, and the containers get it through `fieldRef`.
- The PodTemplate writes out what admission would add: the service account `tre-run`,
  which has no right and no token, the two default tolerations, `priority: 0` and
  `preemptionPolicy`. A field that it leaves out makes every run fail, not pass.
- The rule on images is part of it, and closes a way out: a node fetches an image
  under the name that the pod gives, so a free choice of names can carry data to an
  outside registry.

**3. Quota.** `tre-run` has a ResourceQuota: 4 pods, 20 Jobs, no Secret, no
PersistentVolumeClaim, and `limits.cpu`, `limits.memory` and
`limits.ephemeral-storage` of four times one pod.

The network policy of `tre-run` applies to every pod in it, so no label that the
controller sets, or leaves out, gives a pod more.

## Request path

```text
session --INSERT--> TRE Postgres <--reads-- controller --creates--> Job in tre-run
                        ^    ^                  |                      |
                        |    +- claim, SELECT, then one COPY of outputs+
                        +-- audit log, one execution's records --> controller
                                                |
                                         airlock Postgres <--> page <-- browser
```

No component connects to a session, and a session connects to none of them.

## Network

The same rules as in the hub's contract: `CiliumNetworkPolicy` only, applied before
any workload, and default deny. These rows are new:

| Pod | Policy | Namespace | May receive from | May connect to |
|---|---|---|---|---|
| run, which is every pod of the namespace | `run` | `tre-run` | nothing | Postgres, TCP 5432 (nothing else, and no DNS) |
| airlock controller | `airlock-controller` | `tre-airlock` | nothing | Kubernetes API, TCP 443 and 6443; Postgres, TCP 5432; airlock Postgres, TCP 5432; DNS, UDP and TCP 53 (cluster names) |
| airlock page | `airlock-web` | `tre-airlock` | Traefik, TCP 8080 | hub, TCP 8081 (its API, for the login); airlock Postgres, TCP 5432; DNS, UDP and TCP 53 (cluster names) |
| airlock Postgres | `airlock-postgres` | `tre-airlock` | airlock controller, airlock page and airlock backup, TCP 5432 | nothing |
| airlock backup | `airlock-backup` | `tre-airlock` | nothing | airlock Postgres, TCP 5432 (no DNS) |
| certificate solver of cert-manager, while it runs | `acme-http01-solver` | `tre-airlock` | Traefik, TCP 8089 | nothing |
| every pod, also one without a row | `default-deny` | `tre-airlock` and `tre-run` | nothing | nothing |

Two rows of the hub's table get more peers:

| Pod | Added |
|---|---|
| hub | may receive from the airlock page, TCP 8081 |
| Postgres | may receive from every pod in `tre-run` and from the airlock controller, TCP 5432 |

- The row of a session does not change.
- Policies add up, so a unit test asserts that the two namespaces have no policy
  outside this table.
- Every port is the port of the pod. Each Service of the airlock uses the same number
  as its pod, because Cilium may check either.
- The controller and the page have `ndots: 1`, as the hub and the gate have, or the
  DNS rule refuses a name with a search domain before the full name is tried.
- The controller resolves the address of the TRE Postgres and gives it to the run as
  an IP, as the hub does for a session. The backup finds its server in
  `AIRLOCK_POSTGRES_SERVICE_HOST`, which `enableServiceLinks: true` sets.
- **The TRE database has to see the pod's own address**, because the
  [evidence](#evidence) compares it. Cilium must not masquerade traffic between pods,
  which is its default. If it does, no run passes: every export fails with `evidence`.

## Identity

**The page has a host of its own**, `airlock.domain`, with its own certificate and
Ingress. It shows text that the requester wrote to the person whose click releases
data. On its own origin, a fault in that page does not reach the hub.

- The default is `tre-airlock.<domain>`, a sibling of the hub's `tre.<domain>` and not
  a name below it. The chart refuses a host that is below the hub's or above it.
- `<domain>` itself is the platform's other hub, and notebooks there run any script.
  Browsers count all of these hosts as one site. A page there can plant cookies for
  the whole domain, and `SameSite` does not stop its requests. So the page relies on
  neither: it reads one cookie, whose `__Host-` prefix no other host can set, and it
  asks for the exact `Origin` and a form token on every `POST`.

**The login is the TRE hub's.** The page is a second OAuth service of the hub, as
the gate is, and uses the gate's own login classes (`tre_gate.py`) with these
settings:

- Service `tre-airlock`, redirect URI `https://<airlock.domain>/oauth_callback`,
  no consent page. `oauth_client_allowed_scopes` is empty. Such a token carries the
  user's name and groups and the access to this service, and can do nothing else.
  Researchers get one more scope, `access:services!service=tre-airlock`.
- `cookie_host_prefix_enabled` is true, which `GateAuth` leaves off. The cookie is
  `__Host-service-tre-airlock`, `Secure`, `HttpOnly`, `SameSite=Lax`, and gone when the
  browser closes. No token is taken from a header or a URL.
- After the login, the browser goes only to a path of the page's own table that also
  passes `clean_path()` of the gate, otherwise to `/exports`. An unknown path is 404
  without a login.

**Who may do what is asked anew.** Before each view, decision and download the page
asks the hub about the token, without a cache. The answer has to be of the kind
`user`, with the scope of this service and a name in `allowedUsers`, and for a
reviewer's action also in `airlock.reviewers`. If the hub does not answer, the page
refuses. Lists may use an answer of the last 10 seconds.

**The lists come from the configuration.** The page and the controller watch the
mounted file and restart when it changes, as the hub does. A person who was removed
loses their rights about two minutes after the sync. To end them at once, delete the
page's pod after the sync has changed the ConfigMap.

**Requesters** are `allowedUsers`. **Reviewers** are the list `airlock.reviewers`.
Every reviewer must also be in `allowedUsers`: a reviewer reads output that nobody
has released, so they need the same approval as a researcher. The consequence is that
every reviewer can also start a session. The chart refuses an empty list and a name
that is not in `allowedUsers`.

A reviewer may also be a researcher. Their own exports are not on their review
list, the page answers 404 for them, and the database refuses the view. With one
reviewer in the list, that person's own exports expire without a decision.

**A name belongs to one person for as long as the records exist.** The records know
people by the name that the login provider reports. The operator must not give a
removed researcher's name to somebody else, who would inherit the downloads.

**Who is removed from `allowedUsers`** loses the account at the hub, and with it
every page and download. Their submissions that are not taken in are dropped, and
their exports that have not started fail with `system`. Exports in review stay, and a
reviewer can reject them. Decisions of a reviewer who is no longer listed stay valid.

A session cannot download: it has no path to the page.

## Submission

### The table

The session writes one row into the TRE database, over the connection that it
already has. No session gets a new network path.

```sql
CREATE TABLE airlock.submission (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  budget       integer GENERATED ALWAYS AS IDENTITY (MINVALUE 1 MAXVALUE 100 NO CYCLE),
  session_role name NOT NULL DEFAULT session_user,
  submitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  entrypoint   text NOT NULL CHECK (entrypoint IN ('psql', 'python3')),
  purpose      text NOT NULL CHECK (octet_length(purpose) BETWEEN 20 AND 2000),
  code         text NOT NULL CHECK (octet_length(code) BETWEEN 1 AND 32768)
);
GRANT USAGE ON SCHEMA airlock TO tre_submitter;
GRANT INSERT (entrypoint, purpose, code) ON airlock.submission TO tre_submitter;
```

- `tre_submitter` is a new `NOLOGIN` group role. The hub's broker adds each new
  session role to it, beside `tre_reader`. Run roles are not in it, so a run cannot
  submit.
- The grant is on three columns. A session cannot set the role, the time or the
  id. It cannot read or change the table, also not its own rows, and every explicit
  `LOCK TABLE` is refused. An insert takes the ordinary lock of an insert.
- The superuser owns the schema `airlock`, not `tre_owner`, so a load job cannot
  change it.

**`budget` limits the rate**, and is used for nothing else. A sequence does not roll
back, so an insert that is undone or refused still counts. After 100 attempts by all
sessions together, every insert fails until the sequence is set back.

`airlock.reset_budget()` sets it back, and only `tre_airlock` may call it. The
function itself refuses when the last reset is less than 60 seconds old, which it
keeps in a table so that a restart of the controller changes nothing, and when the
table and its index take 64 MiB or more. Removed rows keep their space while an old
snapshot is open, so the rate alone would not bound the volume. With both rules the
table stays below 64 MiB and one budget of 3.5 MB. The controller calls the function
in a pass only after it has taken in every row that it saw.

### From a session

The submission needs no program of its own. This works in the session image, for a
file `counts.sql` or `counts.py`:

```bash
psql -v ON_ERROR_STOP=1 -v file=counts.sql -v entrypoint=psql \
     -v purpose='Counts by year for the 2026 report' <<'SQL'
\set code `cat :'file'`
INSERT INTO airlock.submission (entrypoint, purpose, code)
VALUES (:'entrypoint', :'purpose', :'code');
SQL
```

`psql` drops the last line feed of the file. The reviewer's page shows the hash of
what arrived.

**A session is where a researcher finds out why something fails.** The page outside
gives one word from a fixed list. The rules of [the check](#the-check) and
[the evidence](#evidence) are public, and the researcher can run the program by hand.

### Who submitted

The controller takes a row only if its `session_role` matches
`^tre_s_[0-9a-f]{24}_[0-9a-f]{8}$` and begins with `role_prefix()` of a name in
`allowedUsers`. The export keeps that name. Any other row is dropped, with a line in
the controller's log and the statement still in the audit log.

The requester is the user to whom the hub gave that role. A researcher who passes
their role's password to another one inside the TRE answers for what is submitted
with it, and only they can download it.

### Intake

The controller takes rows in the order of `submitted_at` and `id`, at most 100 in a
pass. For each row it calls `airlock.take_in` in the airlock's database, waits for the
commit, and only then deletes the row.

- **The export gets a new random id from the airlock's database.** This id is all that
  names the export outside the TRE. It does not depend on anything that a session
  wrote.
- A row that was taken in before is recognised by its own id. If its fields differ
  from the ones on record, the call fails and the row stays for an operator.
- **At most 10 exports a user in the last 24 hours**, by the time at which the airlock
  received them. Failed exports count. The next ones are dropped as above, and never
  appear on the page.
- **Code is ASCII**: `0x20` to `0x7e`, line feed and tab, and no line longer than
  200 characters, with a tab counted as 8. Otherwise the export fails with `code`. This
  leaves no invisible characters, no look-alikes and no text that runs from right to
  left. A program that needs another character can write its escape.
- **The purpose is a sentence or two**: ASCII letters, digits, punctuation, spaces and
  line feeds, and the Latin letters `U+00C0` to `U+017F` without `×` and `÷`.
  Otherwise the export fails with `code`.

One file and one entrypoint: the reviewer reads one text from top to bottom, and
one hash names it. Both programs are what the session image has (checked: no R, no
Python database driver). A Python program gets its data through `psql`.

### What the channel opens

| Channel | Who could use it | Answer |
|---|---|---|
| Fill the data volume with rows or undone inserts | a session | the budget and the limit of 64 MiB |
| Use up the budget, or hold a snapshot, so that nobody can submit | a session | accepted: it is in the audit log under the session's role, and a session can already stop the whole database by filling the audit volume |
| Signals between sessions through the size of the table, its statistics or the budget | two sessions | accepted, stays inside, as `NOTIFY` does already |
| Text to the controller, which holds a strong role | a session | the controller never executes or interprets it: it compares characters and stores and passes on bytes |
| Data in the code or the purpose | the requester, to the reviewer | the reviewer is approved to see TRE data. Neither is released, and no hash of it is shown outside |

## The run

### One execution

Kubernetes may start the program of a Job twice, and a request to create a Job can
succeed without an answer. So the airlock does not rely on either. The order is
fixed, and each step is on record before the next one:

1. **Read.** The controller reads the [generation of the data](#the-data), the time
   and the start time of the TRE database.
2. **Reserve.** `airlock.reserve` stores the execution: 32 random hexadecimal digits,
   those times, the data, the hash of the pod's template and the deadline. An export
   has room for one, for good. Nothing exists outside the records yet.
3. **Mark.** The controller sends the statement
   `SELECT 'airlock begin <execution>'` to the TRE database. It is in the audit log
   and begins the evidence.
4. **Create.** It creates the two roles, then the Job `run-<execution>`. The API
   refuses a second Job of that name.
5. **Note.** `airlock.note_job` stores the UID that the API returned.
6. **Claim.** In the pod, the launcher inserts the claim. The table takes one row for
   each reader role, so this works once. Only then does the submitted code start.
7. **Collect.** The collector writes the outputs and a row that names its pod, in one
   transaction that also works once.

**Whatever is uncertain fails, and nothing starts again on its own.** An unanswered
create, a reservation without a noted Job after a restart, a second pod, a pod UID that
differs between the claim, the collection and the Job's only pod: each ends the export
with `system`. The researcher submits again.

### Database roles

The controller logs in to the TRE database as `tre_airlock`, and follows the
broker pattern of the hub with the same code (`tre_db.py`): passwords go to
Postgres as SCRAM verifiers only, a role is enabled once, no name is used twice, and
closing a role means `NOLOGIN`, a commit, and then ending its connections until none
is left.

| Role | Kind | Rights |
|---|---|---|
| `tre_airlock` | `LOGIN CREATEROLE`, 4 connections | `CONNECT` on the database and `USAGE` on the schema `airlock`; `ADMIN` on `tre_reader`, `tre_runner` and `tre_run_writer`, without inheriting them; `SELECT` and `DELETE` on `airlock.submission`, `claim`, `collection` and `output`; `SELECT` on `airlock.current_data`; `EXECUTE` on `airlock.reset_budget` and `airlock.run_log`; `pg_signal_backend`, `pg_read_all_stats`, `pg_use_reserved_connections`; `SET` on `temp_file_limit` and the four `auto_explain` parameters below |
| `tre_runner` | `NOLOGIN` group | `USAGE` on the schema `airlock`, `INSERT (pod_uid)` on `airlock.claim` |
| `tre_run_writer` | `NOLOGIN` group | `CONNECT` on the database, `USAGE` on the schema `airlock`, `INSERT (pod_uid, files)` on `airlock.collection`, `INSERT (name, content)` on `airlock.output` |
| `tre_r_<execution>`, the reader role | one for each execution | member of `tre_reader` and `tre_runner`; connection limit, temp-file limit and default statement timeout of a session; `VALID UNTIL` the deadline |
| `tre_w_<execution>`, the writer role | one for each execution | member of `tre_run_writer`; one connection; the same expiry |
| `tre_log_reader` | `NOLOGIN`, owns `airlock.run_log` | `EXECUTE` on `pg_ls_logdir` and `pg_read_binary_file`, `SET` on `auto_explain.log_min_duration` |

`pg_hba.conf` gets one line for `tre_airlock` and one for `+tre_run_writer`. The
hub's broker and `tre_airlock` cannot change each other's roles. `PUBLIC` loses
`EXECUTE` on every function of the schema in the transaction that creates it.

`tre_airlock` can give itself the rights of a reader, as whoever holds the hub's
broker password can. The controller is inside the trust boundary for this reason.

Run roles use the 92 connections that the server takes from sessions, and have the limits of
a session's role. Their temporary files go to the volume that the hub's contract keeps for
them. A run can fill that volume as a session can: statements that need it then fail, and
neither the data nor the airlock's tables are affected.

### The pod

One Job for each execution, in `tre-run`. The pod has two containers, one after the
other. **`run`** is an init container and the only place that submitted code runs.
**`collect`** starts when `run` has ended with status 0 and all its processes are
gone.

| | `run` | `collect` |
|---|---|---|
| Image | the session image | the hub image |
| Command | `["/bin/sh", "-c", <launcher>]` | `["python3", "-I", "-c", <collector>]` |
| Mounts | `out` at `/out`; `tmp` at `/tmp`; `home` at `/home/jovyan` | `out` at `/out`, read-only |
| Database role | reader | writer |
| Resources | `airlock.run.resources` | fixed: 0.1 CPU, 128 MiB of memory, 64 MiB of local disk |

Both texts are in the template itself, so admission also holds them, and one hash on
record, `template_sha256`, covers images, launcher, collector and limits. No ConfigMap
is mounted that could change under a run. Kubernetes replaces `$(NAME)` in a command
when `NAME` is a variable of the container, so neither text may contain that form.

The rest of the pod, the same for every run:

- `restartPolicy: Never`, `activeDeadlineSeconds` of `airlock.run.maxSeconds`, grace
  period 5 seconds. The Job's own deadline is 900 seconds longer, for a pod that never
  starts. This longer time is also the deadline of the execution and of its roles.
- No service-account token, no service links, `dnsPolicy: None`, no host namespaces, no
  shared process namespace, `RuntimeDefault` seccomp. In both containers UID 1000,
  group 100, all capabilities dropped, no privilege escalation, read-only root
  filesystem.
- Volumes: `out`, an `emptyDir` in memory of 16 MiB, `tmp` and `home`, two `emptyDir`
  with a size limit. `tmp` and `home` are mounted in `run` only: a file that submitted
  code leaves in a home directory can run in the next Python that starts there. `-I`
  closes the same hole a second time.
- Node selector: `session.nodeSelector`, where the session image is already present.

**What differs between runs is in annotations** with the prefix `tre-airlock/`:
`database`, `reader`, `reader-password`, `writer`, `writer-password`, `entrypoint`,
`code` and `code-sha256`. `run` gets all but the writer's two, and `collect` only the
address and the writer's two, each through `fieldRef`. Kubernetes replaces `$(NAME)`
in a plain value, which could put a password into the code. It does not do so in a
value from `fieldRef`. The code arrives byte for byte.

**The launcher**, in full:

```sh
exec >/dev/null 2>&1 </dev/null
set -eu
printf %s "$TRE_CODE" > /tmp/code
printf '%s  /tmp/code\n' "$TRE_CODE_SHA256" | sha256sum -c --status
PGOPTIONS= psql -X -q -v ON_ERROR_STOP=1 -c "INSERT INTO airlock.claim (pod_uid) VALUES ('$TRE_POD_UID')"
entrypoint=$TRE_ENTRYPOINT
unset TRE_CODE TRE_CODE_SHA256 TRE_ENTRYPOINT TRE_POD_UID
cd /out
case $entrypoint in
  psql) exec psql -X -v ON_ERROR_STOP=1 -f /tmp/code ;;
  python3) exec python3 /tmp/code ;;
esac
exit 1
```

- **`run` has no output but `/out`.** `command` replaces the entrypoint of the image.
  Its `tini` would stay process 1 and keep the pod's log open, and any process could
  write to `/proc/1/fd/1`. Here the shell is process 1, and it gives its output up
  before anything else.
- `set -e` ends the container on any error before the code starts: a file that cannot
  be written, another hash, a claim that is taken.
- The code also has the variable `TRE_OUT=/out`.
- The file for the termination message remains writable. It ends in the pod's status,
  which only the controller and cluster operators can read. The controller does not
  read the message, and nothing copies a pod's status to a log.

**The collector** trusts nothing in `/out`. It looks in this order, and connects to the
database only after all of it holds:

1. It counts the entries, and stops counting after ten. There are from 1 to 10.
2. Every name matches `[a-z0-9][a-z0-9_-]{0,63}[.](csv|json)`.
3. It opens each one relative to the directory with `O_NOFOLLOW` and `O_NONBLOCK`, and
   the open file is a regular file. So a link, a pipe, a directory and a file without
   read permission are refused, and none can make it wait.
4. No file is empty, and all together have at most 262,144 bytes. It never reads more
   than one byte beyond that.

Then one transaction: `INSERT INTO airlock.collection (pod_uid, files)`, one
`COPY airlock.output (name, content) FROM STDIN` with all files, `COMMIT`. It closes the
connection and waits, without any exit, until its pod is deleted.

| Exit of `collect` | Meaning | The export ends with |
|---|---|---|
| none, the row in `airlock.collection` is there | all outputs are in the database | what the evidence and the check say |
| 3 | a rule above does not hold. Nothing was written | `files` |
| anything else | an error, or a commit without an answer. It never tries again | `system` |

**The pod is held on purpose.** Kubernetes takes the address of a pod away when its
last container ends, although the pod object stays. The controller deletes the Job
only after it has closed both roles and read the evidence. Until then the address can
belong to no other pod, and the comparison in [Evidence](#evidence) needs no
assumption about how soon an address is used again.

### Why the outputs go through the database

The pod may reach only the TRE database, and its containers share one network. So
the outputs go where the pod may go already:

```sql
CREATE TABLE airlock.claim (
  reader_role name PRIMARY KEY DEFAULT session_user,
  pod_uid     uuid NOT NULL,
  at          timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.collection (
  writer_role name PRIMARY KEY DEFAULT session_user,
  pod_uid     uuid NOT NULL,
  files       integer NOT NULL CHECK (files BETWEEN 1 AND 10),
  at          timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.output (
  writer_role name  NOT NULL DEFAULT session_user,
  name        text  NOT NULL,
  content     bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 262144),
  PRIMARY KEY (writer_role, name)
);
```

`output` has no foreign key to `collection`: its check would run a statement inside the
`COPY` and put a record into the evidence that nobody wrote.

The submitted code never holds the writer's credential. Its container has ended
before the one that has it does anything, and the API that shows a pod's annotations
is out of its reach. The content of a `COPY` that succeeds is not in the audit log.
The content of one that fails can be, in the context of the error. The audit log is as
sensitive as the data for this and other reasons, and stays on its volume.

### Limits

| Limit | Value |
|---|---|
| Code | 32 KiB, 200 characters in a line |
| Exports | 10 for a user in 24 hours |
| Runs at the same time | 1 for a user, 4 in all. The records refuse more, and the quota holds the 4 too |
| Time of a pod | `airlock.run.maxSeconds`, 3600, from 60 to 14400. It covers the start, the code, the collection and the reading of the evidence |
| CPU, memory, local disk | `airlock.run.resources`; all three limits are required |
| Outputs | 1 to 10 files, 256 KiB together |
| Evidence | 4 MiB of audit records |
| Statements | `session.database.statementTimeout`, held as for a session |

The oldest waiting export whose requester has no run goes first. The numbers
without a value are constants in the code: a limit that the reviewer relies on is
not an option of the deployment.

**How long a role lives.** A reaper, a thread of the controller with its own
connection, looks every 30 seconds, also while the main loop is busy. It

- closes each `tre_r_` and `tre_w_` role that is past its deadline or whose execution is
  not `running` in the records, also one that is disabled and still has a connection;
- cancels a statement of a run that is past the limit, and ends its connection two
  minutes later, with the hub's `cancel_overdue`;
- drops a closed role an hour after its deadline.

So a role is closed about a minute after its run ended, **while the controller and the
database work**. While the controller is down, three limits still hold: the kubelet
ends the pod at its deadline, the role accepts no new login after `VALID UNTIL`, and
the network policy lets only the pod and sessions reach the database. A connection that
a session opened under the role stays until the controller is back. It can read what the
session may read anyway, and the export of that role fails.

### The data

Every load has to move a number forward that a run can compare. The database enforces
it, because `tre_owner`, the only role that loads, can log in only while a load is open.

```sql
CREATE TABLE airlock.dataset (
  generation         integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  opened_at          timestamptz NOT NULL DEFAULT clock_timestamp(),
  dataset            text CHECK (dataset <> ''),
  dataset_version    text CHECK (dataset_version <> ''),
  vocabulary_version text CHECK (vocabulary_version <> ''),
  closed_at          timestamptz,
  CHECK (num_nonnulls(dataset, dataset_version, vocabulary_version, closed_at) IN (0, 4))
);
CREATE UNIQUE INDEX one_open_load ON airlock.dataset ((true)) WHERE closed_at IS NULL;
```

- `airlock.open_load()` inserts a generation and gives `tre_owner` its login.
- `airlock.close_load(dataset, dataset_version, vocabulary_version)` takes the login
  away, commits, ends the connections of `tre_owner` until none is left, and only then
  closes the generation with these three names.
- Only the superuser may call them, which is an operator through the socket. The
  commands are under [Load data](#load-data).
- The view `airlock.current_data` shows the newest generation together with
  `data_classification` from `cdm.tre_metadata`. `tre_airlock` reads this view and needs
  no right on the schema `cdm`.
- **No run starts while a load is open** or while the classification is not the one
  that the chart permits. Exports wait.
- After the run the view has to show exactly what it showed before, or the export
  fails with `data-changed`. Opening a load already changes it.

The names of a dataset are the operator's statement. The number is the database's. A
superuser can change data without either, and is trusted.

## Evidence

The exact SQL of a run is what the audit log of the TRE database has. The log is on a
volume that only the database pod mounts. That stays so: the database itself hands out
the records of one execution, over the connection that the controller has already.

The evidence has to answer two questions: is this everything that the run asked the
database, and is every statement one whose sources and rows the log shows? Any doubt
fails the export with `evidence`.

### Reading the log

`airlock.run_log(execution, since, mark, addresses)` returns, line by line and in
order, every record of

- each connection that was authorised as one of the two roles of the execution, from
  any address, and
- **each connection that was authorised from an address of the pod, under any role.**

A login that Postgres refused is not authorised, so it is neither returned nor counted.
A session that tries wrong passwords cannot disturb the run of somebody else.

- **Two marks bound it.** It begins at the statement `airlock begin <execution>` and
  ends at `airlock end <execution> <mark>`, both sent by `tre_airlock`. The controller
  sends an end mark with new random digits before each call. If the beginning is
  missing, the call fails. If the end is not there yet, the controller tries again. So
  no comparison of clocks decides what belongs to the run.
- `since`, the database's own time from the reservation, only chooses the files. The
  name of an audit file is the second in which it was begun. The function starts with
  the last file that was begun in an earlier second than `since`, because two files can
  share the boundary second, and reads all later ones. If there is no such file, or one
  disappears, it fails.
- It fails when a record says that the server started or recovered, and the controller
  also compares the start time of the server with the reservation.
- It reads at most 4 GiB and returns at most 4 MiB, and the controller calls it with a
  statement timeout of 120 seconds. Beyond any of them the export fails.
- `SECURITY DEFINER`, `STRICT`, owned by `tre_log_reader`, which is no superuser. Fixed
  `search_path`, no dynamic SQL. It takes only 32 hexadecimal digits for the execution
  and the mark, and at most 8 addresses.
- It cuts the files as single bytes and decodes whole lines, because a piece can end
  inside a character. Postgres starts every further line of a record with a tab, so no
  statement can pose as a record.
- **It does not reproduce the contents of the log in the log.** `auto_explain` also logs
  statements inside functions, with their parameters, so a first version doubled the log
  with each call. The function has `SET auto_explain.log_min_duration = -1`, and goes
  through the lines with `FOREACH`, not with a `SELECT`. The call itself is logged.

For the reader role, and set by `tre_airlock` when it creates the role, `auto_explain`
writes plans that a program can read: `log_format = json`, `log_verbose = on`,
`log_analyze = on`, `log_timing = off`. The run cannot change them.

### Whether it is complete

The controller closes both roles, then reads. The evidence is complete when all of
this holds. Because a backend disappears from `pg_stat_activity` before its last record
is written, the controller reads again for up to 30 seconds.

1. Every connection has one of the two roles, and came from an address in the pod's
   `status.podIPs`. **So the run used no other login, and nobody else used the run's.**
2. Every connection begins with `connection authorized` and ends with `disconnection`,
   and the line numbers between them (`line=` in the prefix) have no gap.
3. The first connection of the reader role has exactly one statement, the claim, and it
   succeeded.
4. The writer role connected once, and sent exactly `BEGIN`, its insert, its `COPY` and
   `COMMIT`.
5. `airlock.claim` and `airlock.collection` name the UID of the Job's only pod.
6. After the reading, the pod still runs, with the same UID, the same addresses and no
   restart of a container.

A login that waits before it does anything is in the log as authorised and has no end,
so rule 2 catches it, also when it is not in `pg_stat_activity` yet.

Rule 1 can fail a run by accident: when a session ended after the mark and the new pod
got its address. That is rare, and the researcher submits again.

### What a run may send

The log shows some statements without their sources. So version 1 supports a short list,
and **every other statement, protocol message or outcome fails the export**.

A message of the simple query protocol, with one statement:

| Statement | The log has to have |
|---|---|
| `SELECT`, `WITH`, `VALUES`, `TABLE`, or a query in parentheses | exactly one plan, whose `Query Text` is the statement |
| `COPY ( query ) TO STDOUT`, which psql also sends for `\copy ( query ) to` | the same |
| `BEGIN`, `START TRANSACTION`, `COMMIT`, `END`, `ROLLBACK`, without options | no plan |
| `SET` or `RESET` of `statement_timeout`, `search_path`, `work_mem`, `datestyle`, `intervalstyle`, `timezone`, `extra_float_digits` | no plan |

- **One statement.** The parser removes comments and the contents of literals and
  quoted names. If a semicolon is left before the end, the message fails. What a
  backslash does in a literal depends on a setting that the log does not show, so a
  message that has a backslash and a semicolon before its end fails as well.
- **Every record is of the kind `LOG`.** An error, a warning, a context line or a
  `DETAIL` fails the export, because each of them belongs to something whose sources or
  outcome the log does not fully show.

This refuses, among others:

| Refused | Because |
|---|---|
| `COPY` of a table by name | it has no plan |
| `DECLARE`, `FETCH`, `MOVE`, `CLOSE` | a cursor that is rolled back or left open has no plan |
| the extended protocol, also psql's `\bind` and `\parse`; `PREPARE` and `EXECUTE` | parameters stand apart from the text, and an execution that is not read to its end has no plan |
| a call through the fast path | it has neither arguments nor a plan |
| a statement that failed, or whose result was not read to its end | no plan. An error text can carry a value |
| functions that run SQL, such as `query_to_xml` | their statements stand in records of their own, with a context |
| `EXPLAIN` | it shows estimates from the statistics of the data |
| `LISTEN`, `NOTIFY`, `ALTER ROLE`, `SHOW`, `DO` and all others | not needed for a result |

### What the bundle says

For each statement, in the order in which it arrived, and never grouped:

- its text, whole;
- **rows**: how many rows the top node of the plan returned. This is what the program
  received. It says nothing about rows that were read;
- **returns**: the expressions that the top node put out, where the plan lists them. It
  does not for a few forms, such as `UNION ALL`, and the page then says so;
- **tables**: every table and every function in the `FROM` of the plan, with schema.

There is no list of the columns that a statement read. A plan shows neither all of them
nor only those, and the statement itself is on the page.

The records and their hash go into the airlock's database, also for a run that failed,
as far as they could be read. They hold values that the requester typed, so they follow
the rule of the audit log: never to the shared log store.

## The check

`airlock_check.py` is one pure function: names and bytes in, findings out. The
controller applies it to the bytes whose hash it records, and records the hash of the
checker. There is one copy of it, in the controller.

**One finding, and the export fails.** There is no bundle then, so there is nothing that
a person could approve.

**The check is a grammar.** It says what a releasable table looks like, and whatever it
does not recognise fails. The text output of earlier drafts (`.txt`) is gone: no rule can
tell a count from another number in a sentence.

| Step | What must hold | Reason if not |
|---|---|---|
| files | done by [the collector](#the-pod) | `files` |
| characters | UTF-8; only `0x20` to `0x7e`, line feed, carriage return, and the letters `U+00C0` to `U+017F` without `×` and `÷`. No byte order mark, no tab | `form` |
| CSV | comma, `"` as the quote, doubled inside a quoted cell; line ends `\n` or `\r\n`, the last one optional, and no single `\r`; a header and at least one row; every row as long as the header; no line break in a cell, no blank line | `form` |
| JSON | one list of at least one object. All objects have the same keys in the same order, and no key twice. A value is a text, a number or null. Nothing is nested. A number counts as the characters that stand in the file, null as an empty cell | `form` |
| columns | at most 50; each name matches `[a-z][a-z0-9_]{0,62}`; none twice | `form` |
| kind | each name fits one of the kinds below. The first one that fits decides | `columns` |
| cells | each cell fits the grammar of its column's kind. An empty cell always fits | `values` |
| small cells | no count from 1 to 9 | `small-count` |

A name fits a kind either alone or, where the table says "prefix", with any words and
`_` before it.

| Kind | Names | A cell |
|---|---|---|
| count | `n`, `count`, `n_` with any words behind it, `n` and `count` with a prefix | `0`, a whole number from 10 up to 12 digits, or exactly `<10`. No sign, no zero in front, no point |
| concept | `concept_id` also with a prefix; `cohort_definition_id`, `analysis_id`, `covariate_id` | a whole number of up to 10 digits |
| period | `year`, `quarter`, `month`, `week`, also with a prefix | `2020`, `2020-Q1`, `2020-03` or `2020-W09`, from 1800 to 2099 |
| rank | `decile`, `quintile`, `quartile`, `percentile`, also with a prefix | 1 to 100 |
| statistic | `mean`, `median`, `sd`, `se`, `variance`, `estimate`, `coefficient`, `ratio`, `rate`, `pct`, `proportion`, `probability`, `p_value`, `z_value`, `t_value`, `chi2`, `df`, `ci_lower`, `ci_upper`, `p25`, `p75`, `auc`, `sensitivity`, `specificity`, `rmse`, `r2`, `smd`, `aic`, `bic`, `log_likelihood`, also with a prefix | a decimal number: up to 12 digits before the point, up to 6 behind it, and an exponent of up to 2 digits |
| label | `group`, `band`, `category`, `sex`, `gender`, `race`, `ethnicity`, `concept_name`, `domain`, `unit`, `term`, `stratum`, `cohort`, `model`, `measure`, `label`, also with a prefix | up to 120 of the letters above, digits, spaces and `.,;:()[]/%&+*'<>=_-`. It starts with a letter, a digit, `(`, `<` or `>`, and ends with a letter, a digit, `)`, `]`, `%`, `+` or `.` |

A label also fails when it is only a number, when it has five digits in a row, when it has
three numbers joined by the same `-`, `/`, `.` or space, and when it has a day beside the
name of a month. So it holds neither an identifier nor a date.

- **Every date with a day fails.** Years, quarters, months and weeks pass.
- **There is no `min` and no `max`**: each is the value of one person.
- An identifier fails because no kind has its name. Under the name `n_x` or `x_mean` it
  is a lie in the open, and the reviewer sees it.
- Numbers are compared as text and as whole numbers, never as floating point.
- Work is bounded by the size of the files. An exception inside the check is a finding.

**The cases below are part of the contract.** The unit test reads them from this table.
Content is written as in a JSON text. Two more cases stand in the test itself: bytes that
are not UTF-8, and 200,000 opening brackets, both `form`.

| File | Content | Result |
|---|---|---|
| by-year.csv | `year,n\n2019,1200\n2020,<10\n2021,0\n` | passes |
| model.csv | `term,estimate,se,p_value,n\n(Intercept),-1.234,0.12,1.2e-10,5321\nage 65+,0.5,0.1,0.03,5321\n` | passes |
| concepts.csv | `condition_concept_id,concept_name,person_count,pct\n201826,\"Type 2 diabetes, unspecified\",532,3.1\n` | passes |
| drugs.csv | `concept_name,n\n24 HR metformin hydrochloride 500 MG Extended Release Oral Tablet,40\n` | passes |
| periods.csv | `index_year,index_quarter,index_month,index_week,n\n2020,2020-Q1,2020-03,2020-W09,40\n` | passes |
| bands.csv | `age_group,sex,n\n18-29,F,40\n>=80,M,12\nTh\u00fcringen,F,10\n` | passes |
| words.csv | `category,n\nseparated 10,40\ndecile 10,40\n<18,40\n` | passes |
| crlf.csv | `year,n\r\n2020,12\r\n` | passes |
| no-final-newline.csv | `year,n\n2020,12` | passes |
| by-year.json | `[{\"year\": 2020, \"n\": 12}, {\"year\": 2021, \"n\": null}]` | passes |
| text.json | `[{\"sex\": \"F\", \"n\": \"<10\"}]` | passes |
| person.csv | `person_id,n\n17,20\n` | `columns` |
| unnamed.csv | `x,n\n17,20\n` | `columns` |
| patients.csv | `patients\n3\n` | `columns` |
| total.csv | `total\n30\n` | `columns` |
| maximum.csv | `age_max\n97\n` | `columns` |
| source.csv | `person_source_value,n\na,20\n` | `columns` |
| birth.csv | `date_of_birth,n\n1970,50\n` | `columns` |
| camel.csv | `personCount\n20\n` | `form` |
| row-numbers.csv | `\"\",n\n1,20\n` | `form` |
| twice.csv | `n,n\n10,20\n` | `form` |
| header-only.csv | `year,n\n` | `form` |
| ragged.csv | `year,n\n2020\n` | `form` |
| blank-line.csv | `year,n\n\n2020,12\n` | `form` |
| open-quote.csv | `year,n\n\"2020,12\n` | `form` |
| bare-return.csv | `year,n\n2020,12\r2021,3\n` | `form` |
| break-in-cell.csv | `sex,n\n\"F\nM\",12\n` | `form` |
| bom.csv | `\ufeffyear,n\n2020,12\n` | `form` |
| tab.csv | `sex,n\nF\tM,12\n` | `form` |
| rlo.csv | `sex,n\nF\u202e,12\n` | `form` |
| cyrillic.csv | `sex,n\n\u0430,12\n` | `form` |
| small.csv | `year,n\n2020,3\n` | `small-count` |
| one.csv | `year,n\n2020,1\n` | `small-count` |
| nine.csv | `year,n_persons\n2020,9\n` | `small-count` |
| three-point-zero.csv | `n\n3.0\n` | `values` |
| zero-three.csv | `n\n03\n` | `values` |
| plus.csv | `n\n+12\n` | `values` |
| minus.csv | `n\n-12\n` | `values` |
| almost-ten.csv | `n\n9.99999999999999999\n` | `values` |
| exponent.csv | `n\n3e0\n` | `values` |
| percent.csv | `n\n3 (0.5%)\n` | `values` |
| less-than-five.csv | `n\n<5\n` | `values` |
| range.csv | `n\n1-3\n` | `values` |
| word.csv | `n\nthree\n` | `values` |
| missing.csv | `n\nNA\n` | `values` |
| space.csv | `n\n 12\n` | `values` |
| thousands.csv | `n\n\"1,200\"\n` | `values` |
| day.csv | `week,n\n2020-03-01,40\n` | `values` |
| year-is-id.csv | `year,n\n10017,40\n` | `values` |
| month-13.csv | `month,n\n2020-13,40\n` | `values` |
| label-number.csv | `category,n\n1001,40\n` | `values` |
| label-id.csv | `category,n\nperson 10017,40\n` | `values` |
| label-date.csv | `category,n\nseen 2020-03-01,40\n` | `values` |
| label-date-2.csv | `category,n\n1/3/2020,40\n` | `values` |
| label-date-3.csv | `category,n\n1 Mar 2020,40\n` | `values` |
| label-date-4.csv | `category,n\nMarch 1 2020,40\n` | `values` |
| label-date-5.csv | `category,n\n20200301,40\n` | `values` |
| label-mail.csv | `category,n\na@example.org,40\n` | `values` |
| formula.csv | `category,n\n=1+1,40\n` | `values` |
| long-label.csv | `category,n\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx,40\n` | `values` |
| many-digits.csv | `age_mean\n51.12345678901\n` | `values` |
| nan.csv | `age_mean\nNaN\n` | `values` |
| suppressed-mean.csv | `age_mean\n<10\n` | `values` |
| concept-text.csv | `concept_id,n\nabc,40\n` | `values` |
| small.json | `[{\"n\": 3}]` | `small-count` |
| three-point-zero.json | `[{\"n\": 3.0}]` | `values` |
| person.json | `[{\"person_id\": 17}]` | `columns` |
| twice.json | `[{\"n\": 12, \"n\": 3}]` | `form` |
| escaped.json | `[{\"sex\": \"F\\u200b\", \"n\": 12}]` | `values` |
| object.json | `{\"n\": 12}` | `form` |
| nested.json | `[{\"n\": {\"n\": 12}}]` | `form` |
| lists.json | `[[\"n\"], [3]]` | `form` |
| numbers.json | `[1001, 1002]` | `form` |
| empty.json | `[]` | `form` |
| empty-list.json | `[{\"n\": []}]` | `form` |
| true.json | `[{\"n\": true}]` | `form` |
| nan.json | `[{\"age_mean\": NaN}]` | `form` |
| other-keys.json | `[{\"n\": 12}, {\"count\": 12}]` | `form` |
| other-order.json | `[{\"year\": 2020, \"n\": 12}, {\"n\": 12, \"year\": 2020}]` | `form` |
| date-key.json | `[{\"2020-03-01\": 50}]` | `form` |
| broken.json | `[{\"n\": 12}` | `form` |
| trailing.json | `[{\"n\": 12}] x` | `form` |

### Flags

A flag stops nothing. The reviewer sees the flags first. They come from three pure
functions, because the last ones need more than the files.

| From | Flag | Raised when |
|---|---|---|
| the files | small numbers | a count is `0` or `<10`. The reviewer looks for totals and percentages that give a suppressed cell away, and for a group whose zero says something about everybody in it |
| | no count | a table has a statistic and no count: a mean could be of three people |
| | all different | a table of more than 20 rows has a column in which no value repeats, other than a period |
| the code | long constant | a quoted text above 100 characters, or a line with more than 60 digits |
| | value in the code | a cell of 4 characters or more, other than a period, also stands in the code |
| | shell | a `psql` program has `\!`, a backtick, the word `program`, or a `\|` after `\o`, `\g` or `\w` |
| the evidence | no query | no statement read a table of `cdm` or `vocab` |
| | other source | a statement used a table outside `cdm` and `vocab` or a function in `FROM`, or its text has `pg_`, `information_schema`, `airlock` or `current_setting` |
| | many rows | one statement returned more than 1000 rows, or all together did |
| | packed rows | the text has `string_agg`, `array_agg`, `json_agg`, `jsonb_agg`, `xmlagg` or an `_object_agg`, which put many rows into one |

**What the check does not do.** It does not find data that is hidden in low digits, in
the order of rows or in the choice of labels. It does not notice that a difference
between two releases reveals a person. Hiding data needs code that hides it, so what the
reviewer reads first is the code.

### Data in the code

A researcher can read rows in a session and write them into the code as constants.
No check can tell such a constant from a legitimate one. This narrows the route:

- at most 32 KiB of plain ASCII in short lines for an export, 10 exports a day;
- the reviewer sees the whole code, never folded or cut, before the decision form;
- the flags point at long constants, at output values that stand in the code, and at a
  program that asked the database nothing;
- constants reach a file only through code that writes them, and that file has to
  pass the check;
- code, person and decision stay on record.

What remains is a requester who encodes data well and a reviewer who does not ask
what the constants are. That is an accepted risk, see [Threat model](#threat-model).

## States

The state of an export is derived from its records and stored nowhere. The first line
that fits decides.

| State | Fits when | What can still happen |
|---|---|---|
| `failed` | there is a failure | nothing |
| `withdrawn` | it was approved and then rejected | nothing |
| `rejected` | it was rejected | nothing |
| `void` | the records were restored after it was taken in | nothing |
| `released` | there is a delivery | further downloads, or a rejection, until `download_until` |
| `approved` | it was approved, and `download_until` is ahead | a delivery, or a rejection |
| `expired` | 30 days in review without a decision, or 14 days after an approval without a download | nothing |
| `in review` | there is a bundle | an approval or a rejection |
| `running` | there is an execution | a bundle or a failure |
| `submitted` | nothing else | an execution or a failure |

- **What left the TRE** is answered by `first_delivery`, never by the state, which a
  rejection changes afterwards.
- A rejection of an approved export is a withdrawal. It stops every delivery that has
  not begun. It cannot call bytes back. After `download_until` it would change
  nothing, so it is refused.
- A download is possible as often as the requester wants until `download_until`. None
  extends it.

### What the requester sees

Outside the TRE, and before an approval, the requester gets only this, from
`airlock.own_exports`:

| Shown | How exactly |
|---|---|
| the id of the export | random, made by the airlock's database |
| the date of receipt | the day |
| the state | as above, with `in progress` for both `submitted` and `running` |
| one reason, for `failed` and `rejected` | a word from the two lists below |

**No hash, no text of a reviewer, no name or size of a file, no finding, no exit status,
and no time.** An export appears in the list from the next full hour, and so does its
failure or its step into review, so neither the moment of a submission nor the length of a
run is on the page. A decision shows at once. After an approval the page also shows the names and
sizes of the files, and `download_until`. After a withdrawal or the expiry they are gone
again.

| A run failed with | Meaning |
|---|---|
| `code` | the code or the purpose has a character or a line that is not allowed |
| `code-failed` | the program ended with a status other than 0 |
| `time-limit` | the pod reached its deadline |
| `files` | no output, more than 10, too large, or a name or a kind of file that is not allowed |
| `form`, `columns`, `values`, `small-count` | see [the check](#the-check). With several findings, the first in this order |
| `evidence` | the run sent something that version 1 does not support, or the log is not complete |
| `data-changed` | the data was loaded again during the run |
| `system` | anything on the airlock's side. Submit again |

| A reviewer rejects with | Shown as |
|---|---|
| `small-cells` | a small group can be recognised or calculated |
| `dates` | dates or periods are too fine |
| `identifiers` | something points at a person |
| `too-many-rows` | more detail than the purpose needs |
| `purpose-unclear` | the purpose does not explain the output |
| `ask-the-reviewer` | anything else: ask a reviewer, and name the id. Their page shows who decided and why |

**What remains is a small signal.** A session can choose the hour of a submission, and a
program which of these words it ends with. That is a few bits for an export and 10 exports
a day, each with its code on record. This page claims no exact
number, because nobody has measured one.

## Records

The airlock has a PostgreSQL of its own. It is started, encrypted and reached as the
TRE's: an init container for the bootstrap, SCRAM with channel binding over TLS, a
self-signed certificate from cert-manager. **Its superuser has no password** and logs in
through the socket of the pod only (`peer`). It owns the database `airlock` and
everything in it.

### Tables

```sql
CREATE TABLE airlock.generation (
  id      integer PRIMARY KEY,
  cluster bigint NOT NULL,
  reason  text NOT NULL,
  at      timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.export (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  submission_id uuid NOT NULL UNIQUE,
  generation    integer NOT NULL REFERENCES airlock.generation,
  requester     text NOT NULL,
  session_role  text NOT NULL CHECK (session_role ~ '^tre_s_[0-9a-f]{24}_[0-9a-f]{8}$'),
  submitted_at  timestamptz NOT NULL,
  entrypoint    text NOT NULL CHECK (entrypoint IN ('psql', 'python3')),
  purpose       text NOT NULL,
  code          bytea NOT NULL CHECK (octet_length(code) BETWEEN 1 AND 32768),
  code_sha256   bytea NOT NULL GENERATED ALWAYS AS (sha256(code)) STORED,
  at            timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.execution (
  export_id         uuid PRIMARY KEY REFERENCES airlock.export,
  execution         text NOT NULL UNIQUE CHECK (execution ~ '^[0-9a-f]{32}$'),
  begun_at          timestamptz NOT NULL,
  server_started_at timestamptz NOT NULL,
  data              jsonb NOT NULL,
  template_sha256   bytea NOT NULL CHECK (octet_length(template_sha256) = 32),
  deadline          timestamptz NOT NULL,
  at                timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.job (
  export_id uuid PRIMARY KEY REFERENCES airlock.execution,
  job_uid   uuid NOT NULL UNIQUE,
  at        timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.result (
  export_id     uuid PRIMARY KEY REFERENCES airlock.job,
  pod_uid       uuid,
  pod_addresses inet[],
  run_image     text,
  collect_image text,
  exit_code     integer,
  started_at    timestamptz,
  finished_at   timestamptz,
  data_after    jsonb,
  log           bytea,
  log_sha256    bytea GENERATED ALWAYS AS (sha256(log)) STORED,
  log_complete  boolean NOT NULL,
  at            timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.output (
  export_id uuid NOT NULL REFERENCES airlock.result,
  name      text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,63}[.](csv|json)$'),
  content   bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 262144),
  sha256    bytea NOT NULL GENERATED ALWAYS AS (sha256(content)) STORED,
  PRIMARY KEY (export_id, name),
  UNIQUE (export_id, name, sha256)
);
CREATE TABLE airlock.check_result (
  export_id      uuid PRIMARY KEY REFERENCES airlock.result,
  checker_sha256 bytea NOT NULL CHECK (octet_length(checker_sha256) = 32),
  findings       jsonb NOT NULL CHECK (jsonb_typeof(findings) = 'array'),
  passed         boolean NOT NULL GENERATED ALWAYS AS (findings = '[]') STORED,
  at             timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.failure (
  export_id uuid PRIMARY KEY REFERENCES airlock.export,
  reason    text NOT NULL CHECK (reason IN ('code', 'code-failed', 'time-limit', 'files', 'form', 'columns',
                                            'values', 'small-count', 'evidence', 'data-changed', 'system')),
  detail    text NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.bundle (
  export_id    uuid PRIMARY KEY REFERENCES airlock.check_result,
  manifest     bytea NOT NULL,
  sha256       bytea NOT NULL GENERATED ALWAYS AS (sha256(manifest)) STORED,
  review_until timestamptz NOT NULL DEFAULT clock_timestamp() + interval '30 days',
  at           timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (export_id, sha256)
);
CREATE TABLE airlock.agent_review (
  export_id     uuid PRIMARY KEY REFERENCES airlock.bundle,
  outcome       text NOT NULL CHECK (outcome IN ('written', 'failed')),
  model         text NOT NULL,
  prompt_sha256 bytea NOT NULL,
  input_sha256  bytea NOT NULL,
  omitted       jsonb NOT NULL,
  findings      jsonb NOT NULL CHECK (octet_length(findings::text) <= 32768),
  at            timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.bundle_view (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  export_id     uuid NOT NULL,
  bundle_sha256 bytea NOT NULL,
  reviewer      text NOT NULL,
  agent         text NOT NULL CHECK (agent IN ('not configured', 'pending', 'failed', 'written')),
  page_sha256   bytea NOT NULL CHECK (octet_length(page_sha256) = 32),
  at            timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (export_id, bundle_sha256) REFERENCES airlock.bundle (export_id, sha256),
  UNIQUE (id, export_id, reviewer)
);
CREATE TABLE airlock.decision (
  view_id        uuid PRIMARY KEY,
  export_id      uuid NOT NULL,
  reviewer       text NOT NULL,
  verdict        text NOT NULL CHECK (verdict IN ('approve', 'reject')),
  code           text CHECK (code IN ('small-cells', 'dates', 'identifiers', 'too-many-rows', 'purpose-unclear', 'ask-the-reviewer')),
  reason         text NOT NULL CHECK (length(reason) BETWEEN 10 AND 2000),
  download_until timestamptz,
  at             timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK ((verdict = 'approve') = (code IS NULL)),
  CHECK ((verdict = 'approve') = (download_until IS NOT NULL)),
  UNIQUE (export_id, verdict),
  FOREIGN KEY (view_id, export_id, reviewer) REFERENCES airlock.bundle_view (id, export_id, reviewer)
);
CREATE TABLE airlock.delivery (
  id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  export_id uuid NOT NULL,
  requester text NOT NULL,
  name      text NOT NULL,
  sha256    bytea NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (export_id, name, sha256) REFERENCES airlock.output (export_id, name, sha256)
);
CREATE TABLE airlock.backup (
  sha256 bytea PRIMARY KEY CHECK (octet_length(sha256) = 32),
  bytes  bigint NOT NULL,
  begun  timestamptz NOT NULL,
  at     timestamptz NOT NULL DEFAULT clock_timestamp()
);
```

- Every table has a trigger that refuses `UPDATE`, `DELETE` and `TRUNCATE`. It also
  stops an operator's mistake. A superuser can remove it, and is trusted.
- A result has empty fields when a run failed before they were known. A bundle needs
  all of them.
- `agent_review` is empty until the [agent](#the-review-agent-later) exists. It is here
  so that the schema need not change then.
- Two further views read these tables: `airlock.export_state`, which is the table of
  [states](#states) with `may_download` and `first_delivery`, and `airlock.own_exports`.

### Operations

**No login role may insert, change or delete a row in any table.** Each has `SELECT`, and
`EXECUTE` on its functions here. They are `SECURITY DEFINER` with a fixed `search_path`,
owned by the superuser, and `PUBLIC` has no right on them.

| Function | Role | Allowed from | What it writes, in one transaction | What it refuses |
|---|---|---|---|---|
| `take_in` | controller | | the export, with a failure `code` if the text is not allowed | an eleventh export of a user in 24 hours; a known submission with other fields. A known one with the same fields returns the same export |
| `reserve` | controller | `submitted` | the execution | a fifth run, a second one of this requester |
| `note_job` | controller | `running` | the UID of the Job | a second UID |
| `finalize` | controller | `running` | result, outputs, passed check and bundle | see below |
| `fail` | controller | `submitted`, `running` | the failure, with whatever is known of result, outputs and check | |
| `open_view` | page | every state with a bundle | a view: bundle, reviewer, the state of the agent's notes, hash of the page | the requester |
| `approve` | page | `in review` | an approval with `download_until` | a view of somebody else |
| `reject` | page | `in review`, or while a download is possible | a rejection with its code and the reviewer's own words | a view of somebody else |
| `deliver` | page | while a download is possible | a delivery, and returns the bytes | anybody but the requester; a file that is not in the manifest; no backup that began in the last 6 hours |
| `note_backup` | backup | | hash, size and time of a verified dump | |
| `recover` | superuser only | | a new generation | |

**Every transition goes the same way in.** One function does it for all of them:

1. The transaction has to be `READ COMMITTED`.
2. It locks the table `generation` against a recovery (`ROW SHARE`).
3. It compares the system identifier of the running cluster with the newest generation.
   If they differ, these are restored records, and it refuses until `recover` was called.
4. **It locks the row of the export (`FOR UPDATE`).**
5. In a new statement, which sees what others committed before the lock, it reads the
   state, and refuses if the operation is not allowed from it. Times are compared with
   `clock_timestamp()`, because `now()` is when the transaction began.

So two transitions of one export never run beside each other, and the second one sees
the first. The two limits on exports and runs are counted under advisory locks of
their own.

| At the same time | Whichever commits first, the other |
|---|---|
| two approvals | is refused |
| approval and rejection of one bundle | a rejection after an approval withdraws it. An approval after a rejection is refused |
| rejection and delivery | a delivery after a rejection is refused. A rejection after a delivery is a withdrawal, and the delivery is on record |
| `finalize` and `fail`, or two `finalize` | is refused |
| two `reserve` for one requester, or for the last place | is refused |
| `recover` and anything else | after a recovery everything on older exports is refused |

**`finalize` is the only way to a bundle.** Under the lock it writes the rows, reads
them back and refuses unless

- result and evidence are complete, the exit status is 0, and the data after the run is
  the data of the execution;
- there are 1 to 10 outputs of 262,144 bytes together;
- the check has no finding;
- the manifest names exactly these outputs with name, size and hash, and the export,
  requester, code hash, execution, template hash, evidence hash and checker hash of the
  rows.

After that no function adds an output, a check or a result: each is written only from
`running`. So what a person approves, what the manifest lists and what can be delivered
are the same files.

`fail` is as final. An export has a bundle or a failure, never both.

| The export ended with | On record besides the failure |
|---|---|
| `code` | nothing |
| `system`, `time-limit` | what was seen of the pod and its evidence, if there was one |
| `code-failed`, `files`, `evidence`, `data-changed` | the result, with the evidence as far as it could be read |
| `form`, `columns`, `values`, `small-count` | result, evidence, outputs and all findings |

### The manifest

`bundle.manifest` is canonical JSON: sorted keys, no spaces, ASCII escapes. It has
everything that the reviewer decides on:

- export, requester, session role, times, entrypoint, purpose, hash of the code;
- execution, Job UID, pod UID, both image digests, hash of the template, exit status;
- generation and names of the data, before and after;
- hash of the raw evidence, and the list of statements with rows, expressions and tables;
- name, size and hash of each output;
- hash of the checker, its limits, and the flags.

**Its SHA-256 is the hash of the bundle.** A decision names a view, the view names this
hash, and through it an approval binds the code, the run and every output.

### Who decides, on which page

Before it stores a view, the page renders the reviewed part of it, which is everything but
the form and the list of the requester's other exports. The view gets the hash of that,
and what was said about the agent: `not configured`, `pending`, `failed` or `written`.
Showing the view and deciding on it both render it again and compare. A new version of
the page, or anything else that changes a byte, means that the reviewer opens the bundle
again. Notes that arrive later are not on an older view.

### Keep and back up

Nothing deletes records, and the chart has no option for it. **They also keep what never
left**: the outputs of failed and rejected exports, and all evidence. An export takes
about 10 MB at most. When the volume is full, nothing can be recorded, so nothing
starts and nothing is released.

**The backup** runs every hour, one at a time (`concurrencyPolicy: Forbid`):

1. It dumps the database as `airlock_backup` into a temporary file on its own volume.
2. It reads the dump back with `pg_restore --list` and renames the file, which is
   atomic. An unfinished dump never has the name of a good one.
3. It calls `airlock.note_backup`.
4. It keeps the newest of each of the last 24 hours and of the last 7 days. Records are
   only ever added, so a newer dump has everything that an older one has. While the volume
   is more than 80 % full it removes the oldest, but never the last two.

**Without a backup that began in the last 6 hours, no file is delivered.** Everything else
goes on. The review list shows the age of the last one, so a failing backup is seen by
people.

**What a disaster costs.** When the data volume is lost, everything after the newest dump
is lost, deliveries and withdrawals included: an hour when the backup works, and
at most 6 hours of deliveries when it does not. This is accepted for synthetic data. A
guarantee for each delivery would need a second place that is written before each release.

Copying dumps to another place is the operator's task. They hold outputs that nobody
released, so that place needs the protection of the TRE.

### After a restore

A restored database does not know what happened after its dump: a withdrawal, the removal
of a reviewer, a run. So nothing is taken on trust.

- **`airlock.recover` makes every earlier approval void**, and every earlier export that has
  not ended. A new submission, a new run and a new review are needed.
- Until it was called, every operation is refused. The database finds that out itself:
  a restore happens in a new cluster, which has another system identifier.
- The old decisions, views and deliveries stay on record, and the recovery is one record
  more.
- No Job is adopted. The first sweep deletes all Jobs and closes all run roles, because
  none belongs to an execution that is `running`.
- Submissions in the TRE database that were already taken in, but are missing in the dump,
  are lost with their export. Those still in the table are taken in as new.

A rollback of the volume itself, for example to a storage snapshot, keeps the system
identifier. The database cannot see it, so the operator has to call `recover`.

A dump has no roles, because PostgreSQL keeps them outside the database. The bootstrap
creates the three roles before the restore. Tables, functions, owners, grants
and triggers are in the dump.

## The controller

One process, `replicas: 1` with `Recreate`. It holds an advisory lock in the airlock's
database, so a second one does nothing. It makes a pass every 10 seconds, and has the
[reaper](#limits) as a second thread:

1. **Sweep.** Every Job in `tre-run` and every row in `claim`, `collection` and `output`
   that belongs to no `running` execution is deleted, and its roles are closed.
2. **Take in** the submissions, then ask for the budget to be reset.
3. **Start** exports while the limits allow and no load is open.
4. **Finish** at most one run. So a long reading of the log delays the others by its
   timeout and no more.

**Finishing** has a fixed order, because each step makes the next one trustworthy:

1. The row in `collection` is there, or `collect` or `run` has ended, or the deadline
   has passed.
2. Close both roles.
3. Send the end mark and read the evidence, until it is complete or 30 seconds are over.
4. Read the claim, the collection, the outputs, the current data and the start time of
   the server.
5. Read the pod again: one pod in all, owned by the recorded Job UID; the noted UID and
   addresses; `run` ended with status 0; no restart; `collect` still running; both image
   IDs end with the digests of the template.
6. Judge the evidence, apply the check, collect the flags, build the manifest.
7. `finalize`, or `fail` with the reason.
8. Delete the Job and the rows.

`time-limit` is read from the pod, whose `status.reason` is `DeadlineExceeded`. The Job
itself only says `BackoffLimitExceeded`.

**After a crash of the controller:**

| It stopped | Afterwards |
|---|---|
| after `take_in`, before the row was deleted | the same submission returns the same export, and the row is deleted |
| after `reserve`, before `note_job` | the export fails with `system`. The sweep removes roles and Job, whether or not the Job was created |
| while the pod runs | the recorded UID is found, and the run goes on |
| while finishing | everything is read again, with a new end mark. The pod is still there, or the export fails |
| after `finalize` or `fail` | the sweep cleans up |

**When something else is down:**

| Down | Effect |
|---|---|
| the controller | nothing starts. A pod ends at its deadline and its roles expire. An export whose pod is past its deadline fails with `time-limit` or `system` |
| the TRE database | a restart ends the evidence: running exports fail with `evidence` or `system`. Others wait |
| the airlock's database | nothing starts, finishes or is released. The page shows an error |
| the Kubernetes API | nothing starts. A finished run is held, and fails if its deadline passes first |
| the hub | no page works, because no login can be checked |

The controller logs ids, states and roles. It never logs code, purpose, SQL, content or a
finding, and exceptions are logged by type only.

## The page

| Request | Who | What |
|---|---|---|
| `GET /exports` | everyone | own exports; for a reviewer also the exports of others |
| `GET /exports/<id>` | the requester | the state, and the files while a download is possible |
| `POST /exports/<id>/files/<number>` | the requester | a download. `deliver` comes first |
| `POST /reviews/<id>` | a reviewer, not the requester | opens a view, and leads to it with 303 |
| `GET /views/<view>` | the reviewer of that view | the bundle and the form |
| `POST /views/<view>/reject` | the reviewer of that view | a rejection: a code, and a reason in their own words |
| `POST /views/<view>/approve` | the reviewer of that view | an approval, with a reason |
| `GET /oauth_callback`, `/healthz`, `/style.css` | everyone | login, probe, layout |

Everything else is 404, also what belongs to somebody else. **No `GET` writes a record**, so
neither a prefetch nor a picture on another page can. A URL has no file name in it,
because the Ingress logs URLs.

**Every `POST`** has an `Origin` that is exactly the page's own, and the form token: an HMAC of
the login token under a random key of the process. A restart of the page makes open forms
invalid. The page sets no `_xsrf` cookie, which another host could plant.

**No script.** Every answer has

- `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self';
  frame-ancestors 'none'; base-uri 'none'`;
- `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`;
- `Referrer-Policy: same-origin`. With `no-referrer`, a browser sends `Origin: null` with
  the page's own forms.

**What the reviewer sees is what is there.** This holds for every text from outside: purpose,
code, SQL, outputs, names, reasons and notes.

- It is text and never markup: no HTML, no Markdown, no link.
- Every character outside printable ASCII is shown as a marked code point, a tab and a
  carriage return as well. The Latin letters that the check allows are shown with their
  code point behind them.
- Every line is an element of its own with its number, so a line break is always
  visible. Long lines wrap. Nothing is folded, shortened or left out.

**A bundle** has a fixed order:

1. requester, dates, purpose, image, data, and the requester's earlier exports;
2. the flags;
3. the whole code, and its hash;
4. every statement in its order, with rows, returned expressions and tables;
5. every output, and its hash;
6. the notes of the agent, or that there is none;
7. the form.

Before it shows a view, takes a decision or sends a file, the page computes the hashes of
manifest, code, evidence and files again and compares.

There is one decision at a time, and no link that decides. The reason has 10 to 2000
characters. It stays in the records and on the reviewers' pages. The form says that the
requester sees only the code.

**A delivery is a permission to send.** The database commits it and then the bytes go out, as
an attachment of the type `application/octet-stream`. So a record can exist for a
download that broke off, and no download exists without a record. Each has its own id, so
repeated downloads can be told apart.

A reviewer reads output that nobody has released, in a browser outside the TRE. That is
what a review is. Each view is on record. A reviewer has no download.

## The review agent, later

Version 1 has no model. The page says "Nobody but you has looked at this export." No
value, Secret, role or network row for an agent exists before its own
[unit](#order-of-delivery), which adds them together with the model's contract. The unit
has to keep these rules:

- **Everything it reads was written by the requester**, who may address the model. So
  its answer is untrusted text. It changes no state, flag, order or other export, and has no
  field for a recommendation. The requester never sees it.
- It reads one view of the database, with bundles that are `in review` and have no notes
  yet. It sees no failed export, no decision and no other table.
- It writes through one function that takes one result for an export and is final. Attempts
  are counted on record before each request, so a crash does not make them endless.
- The input has a fixed order and a fixed limit: purpose, flags, code, outputs, then the
  SQL, which is cut first. If the rest is too long, the outcome is `failed`. The record has
  model, version, hash of the prompt, hash of the input and what was left out.
- One request with an absolute timeout, no redirect, an answer of 1 MiB at most, no tool
  and no second provider. The answer has to fit an exact schema. Each quote is searched
  for in the source and marked when it is not there.
- The person never waits. The view says what was there.
- The model runs in this cluster. Its Service has the same port as its pod. Its
  own contract says who reaches it, that it reaches nothing, and that prompts are in no
  shared log. The chart accepts no credential without a model.

## Threat model

This adds to the threat model of the hub. The adversary is still a researcher with a valid
account who runs any code in a session. New is that text of theirs now reaches a person
and a program outside.

| The requester tries to | What stops it | What remains |
|---|---|---|
| send data as the output of a harmless looking program | the check; a person reads code, SQL and output | a reviewer who is deceived |
| write data into the code | [Data in the code](#data-in-the-code) | 32 KiB for each approved export |
| hide data in low digits, order or labels | it needs code that does it, which the reviewer reads | the same |
| add an output that the code did not produce | the writer role's credential reaches only the collector, after the code has ended | nothing known |
| read under another login from inside the run | the evidence has every login from the pod's address, and any but the two of the run fails it | nothing known |
| help the run from a session, under the run's role | its login has another address, and the export fails | nothing known |
| let the run hand its password to a session | the same. The role expires, and a login of the session under it fails the export | the session reads what it may read anyway |
| feed a run through `NOTIFY`, `application_name` or role settings | `LISTEN` fails the export, and the flag "other source" shows the rest | what a requester chose by hand. They could have typed it into the code |
| let the code run twice and keep the better result | the claim, one Job, one pod UID | nothing known |
| hide a query from the reviewer | [What a run may send](#what-a-run-may-send): what has no plan fails | a fault in the parser |
| signal through state, reason and time | fixed words, full hours, 10 exports a day | a few bits for each export |
| signal through names, sizes, hashes or URLs | shown to nobody but the reviewer before an approval | the time a pod runs is in the metrics of the platform, which operators read |
| attack the reviewer's browser | no script, escaped text, an origin of its own | a fault in the browser |
| attack the controller through code, output or log | it parses within limits and executes nothing | a fault in Python's `csv` or `json` |
| make another person's export fail | refused logins do not count | flooding the audit log beyond the limits of a reading. It is on record under the session's role |
| learn about a person from two releases that differ by one | the page lists the requester's earlier exports | accepted for this version |
| exhaust the database, the nodes or the reviewers | budget, quota, 10 exports a day | a session can already stop the database, on record |

**A malicious reviewer** sees unreleased output and can approve what they should not. They
cannot approve their own export, change what was submitted, or act without a record. Two
people who work together, one as requester and one as reviewer, can release what passes the
check. That is accepted for this version.

**A careless reviewer** is helped by flags that come first, by code that is never folded
away, by one decision at a time and by a reason in their own words. The page cannot make a
person read. Their free text reaches no requester, so a slip in it is no release.

**What a component can do when an attacker controls it:**

| Component | Can | Cannot |
|---|---|---|
| Page | show and send every record, unreleased outputs included; record views and decisions under any reviewer's name | reach the TRE data; change or remove a record; start code; deliver a file without an approval on record |
| Controller | read the TRE data; read the credentials of current runs in their Jobs; create and delete Jobs in `tre-run`, of the one admitted form; record a false run with false evidence and outputs | decide or deliver; run another image or command; send anything outside. What it forges still goes to a person |
| Backup | read all records | write any of them, but for a false note of a backup |
| Airlock Postgres | everything about the records | reach anything: it connects to nothing |
| Run pod | what the submitted code can do | see the first table |

The controller, the page and the airlock Postgres are therefore inside the trust boundary,
beside the hub, the session image, the nodes and the administrators.

**Accepted risks.** The data custodian has to accept them in writing before real data is
loaded: a deceived or malicious reviewer; data as constants in approved code; a few bits
with each export; differencing between releases; the loss of the newest records in a disaster;
unreleased outputs kept in the records; and the screen, as before.

## Changes to the hub

The unit that needs a change makes it, in the chart and in `docs/tre-hub.md`:

- **Session roles** are also members of `tre_submitter`. The broker's `drop()` revokes that
  membership beside `tre_reader`. "Read-only by grants" gets this one exception, and live
  test 6 expects one table that a session can insert into and not read.
- **The hub** has a second OAuth service, and researchers get one more scope.
- **The Network table** gets the peers [above](#network).
- **The database bootstrap** creates the schema `airlock` with the tables, functions and
  roles of this page. It gives `tre_airlock` a login only while the airlock is on. When
  the airlock is off, it also takes the membership of `tre_submitter` from every session
  role, and closes and drops every run role.
- **`tre_owner`** can log in only while a load is open, once the airlock is on. While the
  airlock is off, `tre_owner` has its login as today, and the bootstrap opens a generation
  if none is open. So a load during that time needs a new `close_load` later.
- **The test fixture**: with `postgres.testFixture` on, the bootstrap closes an open load
  as `generated-fixture` at each start, outside the condition that the CDM is empty. A
  database that already has the fixture is stamped too.
- **Load data** in `docs/tre-hub.md` gets the two commands under
  [Load data](#load-data).
- **"Durable, access-controlled evidence storage arrives with the airlock"** becomes: the
  evidence of every run is in the airlock's records. The log of sessions stays on the
  audit volume.
- **CLAUDE.md** names this page as part of the contract of `charts/tre`. Its rules on
  sealing stay. The rule on the log pipeline names all pods of both new namespaces.

## Values and secrets

```yaml
airlock:
  enabled: false
  drain: false            # true: no new work, and running work is ended
  domain: ""              # charts/apps: tre-airlock.<global.domain>
  reviewers: []           # at least one, each also in allowedUsers
  dataSize: 20Gi
  backupSize: 60Gi
  run:
    maxSeconds: 3600
    resources:
      requests: { cpu: "1", memory: 4Gi }
      limits: { cpu: "4", memory: 16Gi, ephemeral-storage: 10Gi }
```

`charts/apps` passes exactly these on, and never a secret. A value appears in the chart
with the unit that uses it.

| Key in the SOPS file | Secret and key |
|---|---|
| `airlockApiToken` | `airlock-api-token` in `tre/tre-secrets` and `tre-airlock/tre-airlock-secrets` |
| `postgresAirlockPassword` | `postgres-airlock-password` in `tre-data/tre-data-secrets` and `tre-airlock/tre-airlock-secrets` |
| `airlockControllerPassword`, `airlockWebPassword`, `airlockBackupPassword` | `controller-password`, `web-password`, `backup-password` in `tre-airlock/tre-airlock-secrets` |

- The rules of the other secrets apply: at least 32 characters, no space or line break,
  either `useSecretsFile` or `useExistingSecrets`, and the existing `sops-guard.yml`.
- Each pod gets only the keys that it uses. Nobody may create a pod in `tre-airlock`, so
  no one can mount the others. `tre-run` has no Secret.
- The airlock Postgres has no superuser password, so there is no key for one.

## Guards

With `airlock.enabled`, `charts/tre` refuses to render when:

- `reviewers` is empty, or has a name twice or one that is not in `allowedUsers`;
- `dataClassification` is not `synthetic-and-open-only`;
- `domain` is missing or no lower-case host name, equals the hub's `domain` or
  `existingHubHost`, or one of it and the hub's `domain` is below the other;
- `drain` or `enabled` is not a boolean;
- `run.maxSeconds` is not a whole number from 60 to 14400; one of the three limits of
  `run.resources` is missing, is no quantity, or is zero;
- `dataSize` is below 20Gi, or `backupSize` below three times `dataSize`;
- a secret is missing or weak;
- Kubernetes is older than 1.30, the first version with ValidatingAdmissionPolicy in its
  stable API. An offline render compares `.Capabilities.KubeVersion`, because it does not
  know the kinds of a cluster.

**A key under `airlock` that this page does not list is refused**, with the airlock on or
off. Each rule also holds when Helm skips the schema of the values. All guards of the hub
stay, and the locked digest of `jupyterhub.*` does not change.

Outside `charts/tre`, and in place before the airlock is turned on:

- `charts/argo` lists `tre-airlock` and `tre-run` as destinations of `workloads`, and allows
  that project the kinds `ValidatingAdmissionPolicy` and
  `ValidatingAdmissionPolicyBinding`.
- `charts/monitoring` drops the logs of every pod and all events of both namespaces, in its
  two Alloy rules for the TRE. These rules do not depend on `airlock.enabled`.

## Tests

**Unit tests** render the chart and run the pure parts:

- Every guard. Every row of the Network table against the rendered policies, both ways, and
  no policy besides. Security context, image, mounts and variables of every pod. The Role,
  word for word. No Secret and no claim in `tre-run`. Nothing rendered while the airlock is
  off. The rendered `apps` without a secret.
- The PodTemplate and both policies; neither text of a command has the form `$(NAME)`.
- The check, against every case in the table of [the check](#the-check).
- The evidence parser: one case for each line of [What a run may send](#what-a-run-may-send),
  a gap in the line numbers, a missing end, a foreign address, an unknown role, and a
  statement with a line that looks like a record.
- The page: hostile text in every field comes out as text, with controls, bidirectional
  marks and combining characters as code points; each path for each kind of user; `Origin`;
  form token; an expired login.

**Docker integration tests**, beside `verify_postgres.py` and `verify_hub.py`:

- `verify_airlock_tre_db.py`: the grants of every role in this page and nothing beyond
  them. The budget, its minimum interval and the 64 MiB. Loads open and closed. A run with
  every supported and refused statement, against the real log. Rotation in the first
  second, a missing file, a cut line, a server restart, 100 MB of foreign traffic, and 1000
  refused logins by another session. After ten readings the log has no copy of a statement.
- `verify_airlock_records.py`: every state; every refusal in [Operations](#operations); **each
  pair in the table of simultaneous transitions with two connections, in both orders of
  commit**; no role can write a table; a dump restored into a new cluster gives the same
  states at one moment and the same hashes, then refuses all until `recover`, then no old
  approval is of use.
- `verify_airlock_job.py`, with k3s in one container, on the oldest and the newest supported
  version: the Job as written is admitted, made with the controller's service account; each
  field that is changed, added or left out is refused in a Job's pod and in a pod created
  directly; the Role; the hash of code with `$(PGPASSWORD)`, `$$(`, quotes and no last line
  feed; an empty log after a write to `/proc/1/fd/1`; every case of the collector; a second
  start of `run` and of `collect`.
- `verify_airlock_controller.py`: one export from submission to bundle; the process killed at
  each line of the crash table; each line of the outage table; a create without an answer.
- `verify_airlock_page.py`: hub, page and database. Login on another host, view, decision,
  download and each refusal, in Chromium and Firefox.

### Live tests

Against a deployed airlock with synthetic data, as two logged-in people: a researcher and a
reviewer. Before unit 6, results are read from the database. The parts that need no browser
extend `live_check.py`.

1. A counts-by-year program goes from `psql` in a session to a file on the researcher's
   computer. The hash of the file is the one that the reviewer saw.
2. From `desktop`: the page, the controller, the airlock Postgres and a running run pod are
   unreachable, by address and by name.
3. From `desktop`: the session's role inserts into `airlock.submission` and cannot read,
   change, lock or empty it, or insert into any other table of the schema. After 100 undone
   inserts the next one fails, and works again within two minutes.
4. From a run: no connection to the internet, cloud metadata, the Kubernetes API, the hub,
   the page, the airlock Postgres, a session or another run, and no name resolves. The same
   probe reaches the TRE database.
5. **The addresses.** The audit log shows the run with exactly the address in the pod's
   `status.podIPs`, and a session with its own, also when both pods are on one node and when
   the database is on another. If this fails, the evidence has no foundation and unit 4 does
   not go on.
6. A program logs in with the credential of a live session, which the tester put into its
   code. A second one uses the credential of another run. Both exports fail with
   `evidence`, and so does that of the other run.
7. A program sets a password for its role. A login from `desktop` with it, during the run,
   cannot write an output, and the export fails with `evidence`.
8. Fifty wrong passwords for a run's role from `desktop` during the run change nothing.
9. A run prints rows, writes to `/proc/1/fd/1` and to the termination message, and fails a
   statement whose error has a value. The log store has nothing from `tre-run` or
   `tre-airlock`, neither logs nor events. The Ingress log has no name of a file.
10. Outputs with a count of 3, a column `person_id`, a full date, a zero-width character, a
    link, a pipe and a file `x.txt` each fail with the listed reason, and none of them
    reaches the reviewer.
11. A direct `COPY` of a table, a cursor that is rolled back and a call of `query_to_xml` fail
    with `evidence`.
12. A program with rows as constants passes the check, the page shows the code whole, and the
    flags "long constant" and "value in the code" are raised.
13. The researcher sees no hash, output, name, size, exit status or time before the approval,
    on any path, and a failure only after the next full hour.
14. A person who is no reviewer gets 404 for a review. The reviewer gets 404 for their own
    export. A decision without the page's `Origin`, without the form token, with the view of
    another reviewer or after the login was revoked is refused. A page on another host of the
    domain can neither open a view nor cause a delivery.
15. Another researcher gets 404 for an approved export. After a rejection of an approved
    export, the next download fails.
16. The SQL on the page is that of the audit volume for this execution, statement for
    statement, compared by an operator.
17. With the controller's service account: a Job in `tre-run` whose template has another
    image, command, mount or label is refused, and so are a Job in any other namespace,
    reading a Secret or a log, and `exec`.
18. The controller is deleted during a run, and once more during the finish. The export
    reaches review once, with one claim and one Job.
19. The run pod is deleted by an operator, and its node is drained in another run. Both
    exports fail, and neither program starts a second time.
20. A program that runs too long ends with `time-limit`, its role cannot log in, and its last
    statement has ended within two minutes.
21. A load is opened during a run: the export fails with `data-changed`. While it is open,
    nothing starts. Outside a load, `tre_owner` cannot log in.
22. The newest backup, restored as under [Restore](#restore): same states and hashes, no
    delivery before `recover`, and none of an old approval after it.
23. [Turn off](#turn-off) during a run: no pod is left before the policies of the run go, and
    a pod started by hand in `tre-run` is refused afterwards.
24. The certificate of the page is issued while its namespace enforces `restricted`.

### Before real data

The guard on `dataClassification` is removed by a pull request of its own, which nobody
merges before all of this holds:

- all live tests passed on the versions and the configuration that are deployed, and their
  record is linked;
- the custodian has accepted the [accepted risks](#threat-model) in writing;
- the four points below are confirmed;
- backups are copied off the cluster, and one was restored;
- traffic between nodes is encrypted, because the page and the hub speak HTTP inside the
  cluster;
- the login has the dedicated identity provider that the hub's contract asks for.

A model is not needed for it.

### Owner to confirm before real data

These are set for the synthetic stage. **The owner has to confirm each one, with the data
custodian, before real data.**

| Point | Now | What to know |
|---|---|---|
| **1. Small cells** | the threshold is 10: counts from 1 to 9 fail | common for clinical data. It is one constant |
| **2. Zero counts** | allowed, with the flag "small numbers" | a zero can say about everybody in a group that they do not have something. To forbid it would refuse most tables by concept |
| **3. Dates** | tables by day are refused. Weeks, months, quarters and years pass | a week with a rare event can still point at a person |
| **4. Keeping records** | nothing is deleted | the outputs of failed and rejected exports, which nobody released, stay in the records and in every backup. Real data needs a period, and a way to delete that this version does not have |

## Order of delivery

One pull request each. The rule: **nothing becomes reachable before its guard exists, and no
value exists before something uses it.** `airlock.enabled` can stay off in any unit.

| Unit | Brings | Verified by | After it |
|---|---|---|---|
| 1. Frame | `enabled`; both namespaces with default deny and quota; both admission policies in a form that refuses **every** Job and pod; `charts/apps`, `charts/argo`, `charts/monitoring`, CLAUDE.md; what stays when it is turned off | unit tests; `verify_airlock_job.py`, policy part | two sealed, empty namespaces |
| 2. Records | `dataSize`, `backupSize`; airlock Postgres, tables, all functions, backup. No login role has `EXECUTE` on anything but `note_backup` | `verify_airlock_records.py`, with grants that the test makes | a database that nobody uses |
| 3. Submission | `drain`; `submission`, `reset_budget`, the change of the broker; the controller with sweep and intake, and its grants on `take_in` and `fail` | `verify_airlock_tre_db.py`, `verify_postgres.py`; live test 3 | exports wait as `submitted` |
| 4a. Run: database | roles, `claim`, `collection`, `output`, generations of the data, `run_log`, parser, reaper | `verify_airlock_tre_db.py` | no Job exists yet |
| 4b. Run: Job | `run.*`; PodTemplate, and the policies compare with it instead of refusing all; the controller's Role; policy `run`; launcher, collector; grants on `reserve` and `note_job` | `verify_airlock_job.py`; live tests 4 to 9, 17, 20, 21 | programs run. Every export then ends with `system`, and any reservation that a restart finds fails |
| 4c. Run: recovery | a run goes on after a restart of the controller | `verify_airlock_controller.py`; live tests 18, 19, 23 | the same |
| 5. Check and bundle | check, flags, manifest, grant on `finalize` | unit tests, `verify_airlock_controller.py`; live tests 10, 11 | exports wait `in review` |
| 6. Review | `domain`, `reviewers`; the hub's service, the page, lists and views, grants on `own_exports`, `open_view` and `reject` | `verify_airlock_page.py`, `verify_hub.py`; live tests 2, 12, 13, 14, 16, 24 | exports can be rejected, and nothing can be approved |
| 7. Release | approval and download, with the grants on `approve` and `deliver` | `verify_airlock_page.py`; live tests 1, 15, 22 | the airlock works |
| 8. Agent, optional | the agent, its values, secret, policy and role | tests with a stub that lies, never ends or never answers | notes of a model |
| 9. Real data | the guard on the classification, the status of this page | [Before real data](#before-real-data) | the custodian decides |

- **No file can leave before unit 7.** Two things cross the border earlier, both from unit 6
  and on purpose: a reviewer sees unreleased output, and the requester sees state and reason.
  The rules for both are complete in that unit.
- Approval and delivery come together, so no approval from a test waits for the day on which
  downloads begin.
- An export that ended with `system` before unit 5 stays failed.

## Operating

### Turn on

1. Sync `argo` and `monitoring`, and check that both exclusions are live, as for the hub.
2. Add the DNS record of the page. Add the secrets, in the SOPS file or, with
   `tre.useExistingSecrets`, in the three Secrets. In that case sync the two new namespaces
   first, as step 6 of the hub's guide does for its own.
3. Set `tre.airlock.enabled: true` with its values and sync `tre`. **The hub and the TRE
   database restart**, so choose a time without sessions. The roll-outs of units 3 and 6
   restart them again.
4. Close the load that is open, see [Load data](#load-data). Until then no export starts.
5. Researchers start a new session, which has the right to submit.
6. Run the live tests.

### Turn off

A pod that still runs must never lose its policies. So there are two steps:

1. Set `airlock.drain: true` and sync. The controller takes nothing in, ends every run with
   `system`, deletes the Jobs and closes the roles. The page takes no decision and sends no
   file. Check that both are empty:

   ```bash
   kubectl -n tre-run get jobs,pods
   kubectl -n tre-data exec tre-postgres-0 -c postgres -- psql -U postgres -d tre -Atc \
     "SELECT rolname FROM pg_roles WHERE rolname ~ '^tre_[rw]_' AND rolcanlogin"
   ```

2. Set `airlock.enabled: false` and `airlock.drain: false`, and sync.

| Goes | Stays, with `Prune=false,Delete=false` |
|---|---|
| controller, page, backup, airlock Postgres, Ingress, Secrets of the chart | both namespaces |
| the policies that open a path | `default-deny` in both |
| the controller's Role and service account | both admission policies, their bindings, the PodTemplate and the quota |
| logins and grants of the airlock in the TRE database | the volumes for records and backups |

The exclusions in `charts/monitoring` always stay. Whoever skips the first step loses no
seal: the bootstrap closes the roles, `default-deny` still holds, and a pod ends at its
deadline. Its Job is deleted when the airlock is turned on again.

What stays may be deleted by hand once `tre-run` is empty, and the records only when
nobody needs them.

### Load data

With the airlock on, a load as in the hub's guide has one command before it and one after it:

```bash
tre_psql() { kubectl -n tre-data exec tre-postgres-0 -c postgres -- psql -U postgres -d tre "$@"; }
tre_psql -c "SELECT airlock.open_load()"
# the load job, as in the hub's guide
tre_psql -c "CALL airlock.close_load('<dataset>', '<version>', '<vocabulary version>')"
```

Between them no export starts, and a run that was going on fails. If the names were wrong, open
and close a load again.

### An export that failed

The page tells the requester the reason. `airlock.failure.detail` has the operator's side of
it, `airlock.check_result.findings` each finding, and `airlock.result.log` the evidence. All
three are as sensitive as the data.

### Restore

1. Scale the controller and the page to 0 and suspend the backup, with ArgoCD's automatic
   sync of `tre` off.
2. On the data volume, rename the old directory instead of deleting it. Start the airlock
   Postgres. The bootstrap creates a new cluster with roles and an empty schema.
3. In the database `airlock`, as `postgres`: `DROP SCHEMA airlock CASCADE`. Then start a pod
   that mounts the backup volume read-only, and stream the dump. Nothing is stored on the way:

   ```bash
   kubectl -n tre-airlock exec <pod> -- cat <dump> |
     kubectl -n tre-airlock exec -i airlock-postgres-0 -c postgres -- \
       pg_restore -U postgres -d airlock --exit-on-error
   ```

4. Compare the number of exports and the newest records with what is known, and write down the
   gap: deliveries after the dump have no record.
5. `SELECT airlock.recover('<what happened>')`. Without it nothing works.
6. Start the backup, the controller and the page.

### Change a secret

With `tre.useSecretsFile`, a sync restarts what uses it. With `tre.useExistingSecrets`:

```bash
kubectl -n tre-airlock rollout restart statefulset/airlock-postgres \
  deployment/airlock-controller deployment/airlock-web
kubectl -n tre-data rollout restart statefulset/tre-postgres  # postgres-airlock-password
```

The hub restarts itself for `airlock-api-token`. The next backup reads its new password.

### Size the volumes

An export takes a few hundred kilobytes, and at most about 10 MB. Ten people with 10 of the
largest exports a day would fill 20 GiB in about three weeks, and usual ones in years. Up to 31
dumps are on the backup volume, each as large as all records so far and compressed. The page
shows how full both volumes are to a reviewer. Enlarge them before 80 %.

## Decisions made here

The owner decided the frame: run-only exports, one reviewer who is not the requester, an agent
that only advises, a plain Job with the database as its only path, append-only records, one hard
check, the whole code in view, and synthetic data until the live tests pass. After the two
reviews came the rulings on what a requester sees, on the host of the page, on recovery and on
what version 1 leaves out. The rest was decided here:

| Decision | Rejected | Why |
|---|---|---|
| Submission through an insert-only table with column grants | a `SECURITY DEFINER` function | the same write, and code with the owner's rights on top |
| | reading the workspace volume | the airlock would mount a researcher's file system with all their data |
| | a form in the browser | nothing can be copied out of a session, so the code would be typed again |
| Submission by a `psql` command | a client from a ConfigMap | a new mount in every session, for one `INSERT` |
| One file, two entrypoints | an archive or several files | one text and one hash for the reviewer |
| ASCII code, 200 characters a line | UTF-8 with a list of forbidden characters | a short rule that needs no upkeep |
| A claim in the TRE database | trust in `restartPolicy: Never` | Kubernetes documents that a program can start twice |
| A pod that waits until it is deleted | the assumption that an address is not used again soon | an address is free as soon as the last container ended |
| The run and the session are kept apart by evidence: every login from the pod's address counts | pools of addresses and rules in `pg_hba.conf` | Cilium gives addresses by node, not by namespace, and `pg_hba.conf` would need the address of each pod |
| | client certificates for each run | the code holds whatever its container holds, and can still use a session's password |
| An allowlist of statements | rules for each gap of the log | the gaps are many, and the next one is unknown |
| Evidence through a function of the database | a sidecar, or the audit volume mounted elsewhere | a new listener beside the data, or the logs of all sessions for the airlock |
| The whole pod compared with one template | a list of rules for each field | a list has to know every field, and Kubernetes adds some |
| Variable data in annotations | variables or a Secret for each run | values would differ in the spec, and a Secret would need the right to create Secrets |
| Generations of the data, enforced by the login of `tre_owner` | a hash over the sizes of tables | it misses a change in place |
| A grammar for tables, with fixed names of columns | rules that look for bad values | the prototype of such rules let `3.0`, `03` and unnamed columns pass. The price: an honest table may need other names |
| CSV and JSON only | `.txt` with rules | no rule tells a count from another number in a sentence |
| Transitions as functions under one lock | triggers that read the state | two transactions both saw the old state |
| No delivery without a recent backup | an alert only | nobody can rebuild a delivery that was lost |
| Old approvals are void after a restore | keeping those that look safe | the dump does not know which were withdrawn |
| The page has a host of its own | a path behind the gate | text of the adversary would be shown in the hub's origin |
| Reviewers are also in `allowedUsers` | accounts that can only review | the hub would need a second kind of user. A reviewer reads unreleased output and needs the approval anyway |
| Two namespaces, one chart | a chart `tre-airlock` | the airlock changes the database, the policies and the services of `charts/tre` |
| Failed checks end an export | a reviewer may override | the owner's rule, made impossible instead of forbidden |
| No retry | attempts within one export | one run for an export keeps every record simple |
| No verdict from the agent | a recommendation | the first thing to be forged, and to be believed |
| Released outputs are the run's bytes | a cleaned copy | it breaks the plain claim that this file is what the code wrote |
| No second run against an empty copy of the data | a run that shows what comes from constants | one condition in the code defeats it |
| No hash chain over the records | each record with the hash of the one before | it helps only against a superuser, who is trusted, and would not have found the lost withdrawal after a restore |
| Fixed limits in the code | values | nobody can loosen them by accident |

**Left out of version 1:** a command in the session that tries the check; a copy of the checker
anywhere but in the controller; the hash over the layout of the data; the grouping of
statements; the Job's specification in the records; `.txt`; values, secrets and network rows of
an agent; a rejection after the time for downloads; a list of the columns that were read; and
any promise about a second reviewer.

## Verified and assumed

**Tried for this contract**, in Docker with the pinned images of the chart and with k3s 1.30 and
1.33, on prototypes that are not part of the repository:

- **Records**, PostgreSQL 16.16: the tables and functions of this page. 14 pairs of
  simultaneous transitions with two connections, in both orders of commit, and one with a
  rollback. 32 refusals. A dump restored into a new cluster: same states and hashes, no
  delivery before `recover`, and `void` after it.
- **Submission:** the command of this page, with a file that arrives whole but for its last line
  feed. The grants on columns. The budget through savepoints and 100 undone inserts, and the
  refusal of a second reset. Loads opened and closed, with a connection of `tre_owner` ended.
- **Evidence:** an honest program is accepted. Refused were a direct `COPY`,
  `\copy` of a table, cursors rolled back and closed, `\bind`, two statements in one message,
  the trick with a backslash, an error, `EXPLAIN`, `SHOW`, `LISTEN`, `NOTIFY`, `ALTER ROLE`,
  `PREPARE`, the fast path, a result that was not read to its end, `query_to_xml`, a second
  claim, a login from the pod as a session, a login from elsewhere as the run, one run that
  used the role of another, a login that was delayed on purpose, and a killed server. 40
  refused logins by another session changed nothing. A log of 100 MB took 6 seconds. 12 runs
  with rotations of the log were read whole.
- **Three false starts that shaped the rules:** a file that was rotated in the same second as
  the start was skipped at first; a foreign key on `airlock.output` put a statement of its own
  into the evidence; a backend is gone from `pg_stat_activity` before its last record is
  written.
- **Admission**, on both versions: the Job as written passes. 59 pods and 4 Jobs with one field
  changed, added, moved or left out are refused, made as Jobs with the controller's identity and
  as pods directly. Fields that the version does not know are dropped by the API, and the stored
  pod equals the template. The frame of unit 1 refuses everything.
- **The run** in k3s: code with `$(PGPASSWORD)`, `$$(`, backquotes and no last line feed keeps
  its hash. The container's log stays empty after a write to `/proc/1/fd/1`. A link, a pipe, a
  directory, an unreadable, empty or large file, 5000 files and none end with status 3. A
  sandbox that was stopped under the run led to no second execution, and a second pod was refused
  by the claim. The address of an ended pod is given up, and that of a held one is not. The
  reason of a deadline is on the pod and not on the Job. The session image works with a
  read-only root.
- **The check:** all cases of the table, and both that stand beside it.
- **The page:** a browser (Chromium) sends `Origin: null` with `no-referrer` and the real
  origin with `same-origin`. The cookie gets its `__Host-` prefix from the setting named here.
  Both reviewers tried the login of the hub for a service on another host.

**Assumed, and tested only on the cluster:**

| Assumption | If it is wrong | Found by |
|---|---|---|
| Cilium lets the database see a pod's own address. k3s with its own network does | every export fails with `evidence`, none passes | live test 5 |
| Cilium selects every pod of a namespace by the namespace alone | a run reaches something it should not | live test 4 |
| cert-manager's solver runs under `restricted` | the page gets no certificate | live test 24 |
| no mutating webhook of the cluster changes pods in `tre-run` | every run is refused | live test 1 |
| Firefox handles `Origin` as Chromium does | decisions are refused there | `verify_airlock_page.py` |
| 10 exports a day, 4 runs and the names of columns are enough for the first users | they complain | the first users |

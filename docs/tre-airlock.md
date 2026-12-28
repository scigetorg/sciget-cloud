# The airlock of the trusted research environment

Status: design for the first version, revised after three rounds of independent reviews, not implemented. This
page, its [notes for implementers](#notes-for-implementers) included, is the contract that the implementation
and its tests follow, together with [the cases of the check](tre-airlock-check-cases.md).
[The TRE hub](tre-hub.md) is the contract of what exists. This page changes the hub's contract only where
[Changes to the hub](#changes-to-the-hub) says so. Four points wait for the owner, see
[Owner to confirm before real data](#owner-to-confirm-before-real-data).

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
reviewer, R (the session image has none), and any
[automated review](#the-review-agent-later).

## Words

| Word | Meaning |
|---|---|
| submission | the row that a session writes: code, entrypoint, purpose |
| export | a submission that the airlock took in, with every record that follows |
| execution | the one run of an export's code, reserved in the records before anything is created for it, and named by 32 random hexadecimal digits |
| claim | the row that the launcher writes just before the submitted code starts. **The run starts when it is committed.** An execution has room for one |
| evidence | what the audit log of the TRE database says about an execution |
| bundle | an execution that passed the check, ready for a reviewer |
| manifest | the text that names everything in a bundle by value or by hash. Its SHA-256 is the hash of the bundle |
| view | the permission to show one bundle to one reviewer. A decision names the view it was made on |
| delivery | the recorded permission to send one approved file to the requester once |
| generation | a number that a load of data, or a recovery of the records, moves forward |

## Components

`charts/tre` renders the airlock into two more namespaces when `airlock.enabled` is
true. It is off by default. What stays after it was turned off is under
[Turn off](#turn-off).

| Component | Namespace | What it does | What it holds |
|---|---|---|---|
| Controller, one pod | `tre-airlock` | takes submissions in, creates run Jobs, reads the evidence, applies the check, gives the result to the records | database role `tre_airlock` in the TRE database, `airlock_controller` in the airlock's, a service account for Jobs in `tre-run` |
| Page, one pod | `tre-airlock` | login, the requester's list and downloads, the reviewer's views and decisions | role `airlock_web`, an API token of the TRE hub |
| Airlock Postgres, data volume | `tre-airlock` | the records and their rules | |
| Backup, hourly CronJob, own volume | `tre-airlock` | dumps the records | role `airlock_backup` |
| Run Jobs | `tre-run` | run submitted code, one pod for each execution | two database roles that end with the run |

`tre-run` holds no Secret, no volume claim and no Service, because whoever creates a pod in a namespace can
mount what is in it.

Both namespaces enforce the Pod Security level `restricted`. Every pod runs as a user that is not root, with a
read-only root filesystem, no capabilities, no privilege escalation and `RuntimeDefault` seccomp. Only the
controller has a service-account token. The pods in `tre-airlock` use the chart's `nodeSelector`. Each asks for
0.1 CPU and 256 MiB and may use 1 CPU and 1 GiB, as constants of the templates.

### Images

No image is built for the airlock, and the session image does not change. Every
image is named by digest.

- The controller, the page and the `collect` container run the stock hub image that the gate uses
  (`jupyterhub.hub.image`). The scripts of the controller and the page come from ConfigMaps, as for the gate. That
  of `collect` is in the PodTemplate, see [The pod](#the-pod).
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
| `podtemplates`, only the one named `tre-run` | `get` |

No `pods/log`, `pods/exec`, `pods/ephemeralcontainers`, no `create` on pods, no
Secrets, no ConfigMaps, no `patch` or `update`. The controller can read the
credentials of a run in the Job that it wrote itself. Every deletion names
`propagationPolicy: Background`, because the API's default for a Job leaves its pod
behind.

**2. Admission.** The chart writes the whole pod of a run as one object, the core
`PodTemplate` `tre-run` in `tre-run`. Two ValidatingAdmissionPolicies take it as
their parameter and compare with `==`. Both have a binding with
`validationActions: [Deny]` and `parameterNotFoundAction: Deny`, and
`failurePolicy: Fail`.

| Policy | Applies to | Admits only |
|---|---|---|
| `tre-run-jobs` | create and update of `jobs` in `tre-run` | a Job named `run-<execution>` after the label of its pod, whose `spec.template.spec` equals the spec of the PodTemplate; `backoffLimit` 0, `completions` and `parallelism` 1, `activeDeadlineSeconds` as rendered; no `ttlSecondsAfterFinished`, `podFailurePolicy`, `successPolicy` or `managedBy`, and `manualSelector` not true; no finalizer on the Job or in its pod template |
| `tre-run-pods` | create and update of `pods`, `pods/ephemeralcontainers` and `pods/resize` in `tre-run` | a pod whose `spec` equals the spec of the PodTemplate, with no finalizer but `batch.kubernetes.io/job-tracking`, which the Job controller adds |
| both | the metadata of the pod | the annotations listed under [The pod](#the-pod) and no other; the labels `app`, `tre-airlock/execution` and those of the Job controller, and no other |

- On an update, the spec has to equal the old one instead: the Job controller has to remove its
  finalizer, and the scheduler has set `nodeName` by then. A finalizer can only be removed. One that nobody removes
  would keep the object, with the code and two passwords, and the controller has no right to change it.
- **Fixed by value:** the spec of the pod, the fields of the Job above, the label `app`, the form of the label
  `tre-airlock/execution`, which is 32 lower-case hexadecimal digits, the name of the Job, and the finalizers.
  **Fixed by name only:** the annotations of the pod, each of which has to be there, and the labels of the Job
  controller, which may be missing. Their values are not checked. Nor are the labels, annotations and owners of the
  Job itself, and the name and the owner of a pod.
- **So a pod that equals the template, with all labels and annotations, passes the policies without a Job.** Then
  RBAC and the quota decide, as for each request. It gets no more than a run gets.
- **`CronJob`, `Deployment` and other objects that make Jobs or pods are not matched by the policies.** The Jobs and
  pods that they make have to meet the same rules as any other, whoever owns them. One that matches passes, and is
  then subject to RBAC and the quota.
- **An assumption that the operator has to keep:** in `tre-run` nobody is granted `create` on Jobs, on pods or on an
  object that makes them, beyond what this page lists. The chart grants nothing more, and cluster administrators and
  the controllers of Kubernetes itself have it anyway.
- **Outside the two policies** are the subresources `status` and `binding`, and every DELETE. They belong to the
  parts of Kubernetes itself, and the controller has only the DELETE of a Job. The API server and the garbage
  collector set and remove the finalizers `foregroundDeletion` and `orphan` of a Job that is deleted, and the
  policies do not get in their way (tested with 1.30 and 1.37).
- The comparison is an allowlist of the whole pod, so a field that nobody thought of makes the objects differ.
  What changes between runs is the code and the credentials, in annotations, and the execution, in a label.
- The PodTemplate writes out what admission would add: the service account `tre-run`, which has no
  right and no token, the two default tolerations, `priority: 0` and `preemptionPolicy`. A field that it
  leaves out makes every run fail, not pass.
- The image is part of it, and closes a way out: a node fetches an image under the name that the pod
  gives, so a free choice of names can carry data to an outside registry.

**3. Quota.** `tre-run` has a ResourceQuota: the pods that [Limits](#limits) allows at the same time, 20 Jobs,
no Secret, no PersistentVolumeClaim, and CPU, memory and local disk for exactly these pods. The totals are the
number of pods times the larger one of the two containers, which run one after the other. **While nothing may
run, it allows 0 pods and 0 Jobs**: while the airlock drains, and after it was
turned off. The totals stay then. The API admits no new pod there, whoever asks. A pod that it admitted before can
still start, see [Turn off](#turn-off).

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

- Every port is the port of the pod. Each Service of the airlock uses the same number
  as its pod, because Cilium may check either.
- The controller and the page have `ndots: 1`, and the controller gives the run the address of the TRE
  Postgres as an IP, both as the hub does. The backup finds its server in
  `AIRLOCK_POSTGRES_SERVICE_HOST`, which `enableServiceLinks: true` sets.
- **The TRE database has to see the pod's own address**, because the [evidence](#evidence) compares it. Cilium
  does not masquerade traffic between pods by default. If it does, every export fails with `evidence`.

## Identity

**The page has a host of its own**, `airlock.domain`, with its own certificate and Ingress. It shows
the requester's text to the person whose click releases data. A fault in it does not reach the hub.

- **It is a sibling of the hub's host**: without their first labels the two names are equal, and the first
  labels differ. The default is the hub's `domain` with `tre-airlock` as its first label.
- Browsers count all hosts of `<domain>` as one site, and notebooks on the platform's other hub run
  any script there. Such a page can plant cookies for the whole domain, and `SameSite` does not
  stop its requests. So the page reads one cookie, whose `__Host-` prefix no other host can set,
  and asks for the exact `Origin` and a form token on every `POST`.

**The login is the TRE hub's.** The page is a second OAuth service of the hub, as
the gate is, and uses the gate's own login classes (`tre_gate.py`). Unlike the gate, it is
not on the hub's host, so these settings differ:

| Setting | Value |
|---|---|
| Service, client | `tre-airlock`, `service-tre-airlock`, no consent page, `oauth_client_allowed_scopes` empty. Such a token carries the user's name and groups and the access to this service, and can do nothing else |
| `JUPYTERHUB_HOST` | `https://<domain of the hub>`. The browser goes there to log in |
| `JUPYTERHUB_API_URL` | the hub's address in the cluster. The page redeems the code and asks for identities there |
| `JUPYTERHUB_OAUTH_CALLBACK_URL`, `JUPYTERHUB_PUBLIC_URL` | `https://<airlock.domain>/oauth_callback` and `https://<airlock.domain>/`. The second makes the cookie of a login in progress `Secure` |
| `cookie_host_prefix_enabled` | true, which `GateAuth` leaves off. The cookie is `__Host-service-tre-airlock`, `Secure`, `HttpOnly`, `SameSite=Lax`, and gone when the browser closes |

Researchers get one more scope, `access:services!service=tre-airlock`.

- The callback takes a `state` only if it is that of the cookie of this browser, and only
  once. Then the browser goes to the path that it asked for. A path gets as far as the login
  only if it is a `GET` of the page's own [table](#the-page).
- **A `POST` never leads to a login.** Without a valid one it is refused with 403, and
  nothing of it is kept or sent again.
- No token is taken from a header or a URL.

**Each request asks the hub anew.** On every route but the login, the probe and the style
sheet, the page asks the hub about the token, without a cache. The answer has to be of the
kind `user`, with the scope of this service and a name in `allowedUsers`, and on a reviewer's
route also in `airlock.reviewers`. That holds for a view that was opened before, too. If the hub
does not answer, the page refuses.

**The lists come from the configuration.** The page and the controller watch the mounted file and restart when
it changes, as the hub does. A person who was removed loses their rights about two minutes after the sync, or at
once when the page's pod is deleted after it.

**Requesters** are `allowedUsers`. **Reviewers** are the list `airlock.reviewers`, and must also be in
`allowedUsers`: a reviewer reads output that nobody has released, so they need the same approval as a
researcher. Every reviewer can therefore also start a session. Their own exports are not on their
review list, the page answers 404 for them, and the database refuses the view. With one reviewer in the
list, that person's own exports expire without a decision.

**A name belongs to one person for as long as the records exist.** The records know
people by the name that the login provider reports. The operator must not give a
removed researcher's name to somebody else, who would inherit the downloads.

**Who is removed from `allowedUsers`** loses the account at the hub, and with it every page and download.
Their submissions that are not taken in are dropped, and their exports that have not started fail with
`system`. Exports in review stay, and a reviewer can reject them. Decisions of a reviewer who is no
longer listed stay valid.

## Limits

Every number that this contract sets is here, in the SQL below, or in the
[values](#values-and-secrets). The rest of the text refers to them.

| Limit | Value |
|---|---|
| Code | 32 KiB, 200 characters in a line, with a tab counted as 8 |
| Attempts to submit, all sessions together | 100 between two resets of the budget. A reset at most every 60 seconds, and only while the table of submissions with its index is below 64 MiB |
| Exports | 10 for a user in 24 hours, failed ones included |
| Runs at the same time | 1 for a user, 4 in all |
| Time of a pod | `airlock.run.maxSeconds` from its `startTime`. It covers the start, the code, the collection and the reading of the evidence |
| Deadline of an execution, its Job and its roles | 900 seconds more, from the reservation, for a pod that never starts |
| CPU, memory, local disk of `run` | `airlock.run.resources`; all three limits are required. CPU as whole cores or whole millicores (`2`, `500m`), memory and `ephemeral-storage` as a whole number of `Mi` or `Gi` (`512Mi`, `4Gi`), each with at most 6 digits, and no other form |
| Outputs | 1 to 10 files, 256 KiB together |
| Evidence | 4 GiB of log to read, 4 MiB of records for one run, 120 seconds for one reading, 30 seconds of trying until it is complete |
| Statements | `session.database.statementTimeout`, held as for a session |
| Review | 30 days from the bundle |
| Download | 14 days from the approval |
| Age of the backup that a delivery needs | 6 hours, from the start of its dump |

The numbers without a value are constants in the code: a limit that the reviewer relies on is
not an option of the deployment.

## Submission

### The table

The session writes one row into the TRE database, over the connection that it already has:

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

- `tre_submitter` is a new `NOLOGIN` group role. The hub's broker adds each new session role to it,
  beside `tre_reader`. Run roles are not in it, so a run cannot submit.
- The grant is on three columns. A session cannot set the role, the time or the id, read or change the
  table, also not its own rows, or lock it with `LOCK TABLE`.
- The superuser owns the schema `airlock`, not `tre_owner`, so a load job cannot change it.

**`budget` limits the rate**, and is used for nothing else. A sequence does not roll back, so an insert
that is undone or refused still counts. When it is used up, every insert fails until
`airlock.reset_budget()` sets it back. Only `tre_airlock` may call that, and does so in a pass after it
has taken in every row that it saw. The function itself holds the two conditions under
[Limits](#limits), and keeps the time of the last reset in a second sequence, `airlock.budget_reset_at`,
which it sets first: a reset that is undone or cancelled counts as well. After the clock was set back, there is
no reset until 60 seconds after that time. The second condition is there because removed rows keep their space
while an old snapshot is open.

### From a session

The submission needs no program of its own. This works in the session image, for a
file `counts.sql` or `counts.py`:

```bash
psql -X -v ON_ERROR_STOP=1 -v file=counts.sql -v entrypoint=psql \
     -v purpose='Counts by year for the 2026 report' <<'SQL'
\set code `cat :'file'`
INSERT INTO airlock.submission (entrypoint, purpose, code)
VALUES (:'entrypoint', :'purpose', :'code');
SQL
```

`psql` drops the last line feed of the file. Why a program fails, a researcher finds out by running it in the
session: the page outside gives one word.

### Who submitted

The controller takes a row only if its `session_role` matches
`^tre_s_[0-9a-f]{24}_[0-9a-f]{8}$` and begins with `role_prefix()` of a name in
`allowedUsers`. The export keeps that name. Any other row is dropped, with a line in
the controller's log and the statement still in the audit log.

The requester is the user to whom the hub gave that role. Who passes its password to somebody else inside
the TRE answers for what is submitted with it, and only they can download it.

### Intake

The controller takes rows in the order of `submitted_at` and `id`, at most 100 in a
pass. For each row it calls `airlock.take_in` in the airlock's database, waits for the
commit, and only then deletes the row.

- **The export gets a new random id from the airlock's database.** This id is all that
  names the export outside the TRE. It does not depend on anything that a session
  wrote.
- A row that was taken in before is recognised by its own id, before anything is counted,
  and gives the same export. If its fields differ from the ones on record, the call fails
  and the row stays for an operator.
- A row beyond the user's limit is dropped as above, and never appears on the page.
- **Code is ASCII**: `0x20` to `0x7e`, line feed and tab. Otherwise, or with a line that is
  too long, the export fails with `code`. This leaves no invisible characters, no look-alikes
  and no text that runs from right to left. A program that needs another character can write
  its escape.
- **The purpose is a sentence or two**: ASCII letters, digits, punctuation, spaces and
  line feeds, and the Latin letters `U+00C0` to `U+017F` without `×` and `÷`.
  Otherwise the export fails with `code`.

One file and one entrypoint, so the reviewer reads one text from top to bottom. The session image has no Python
database driver: a Python program gets its data through `psql`.

**Accepted:** a session can use up the budget, or hold an old snapshot, so that nobody can submit. It is on
record, and a session can already stop the whole database by filling the audit volume. Two sessions can signal
through the budget, as they can through `NOTIFY`. That stays inside.

## The run

### One execution

Kubernetes may start the program of a Job twice, and a request to create a Job can
succeed without an answer. So the airlock does not rely on either:

1. **Read.** The controller reads the newest [generation of the data](#the-data), the name of
   the audit file that is in use (`pg_current_logfile()`), and the PodTemplate from the
   Kubernetes API.
   Then it sees whether the TRE database lets runs log in. It does not during a
   [cleanup of the shared catalogs](#database-roles), with which each start of it begins. Until then the export waits:
   its run would fail, and an export has room for one. A login of `tre_reader` shows it, which has no password and
   gets as far as being asked for it.
2. **Reserve.** `airlock.reserve` stores the execution: 32 random hexadecimal digits, the three things just
   read, the template as its hash and the image of `run` in it, and the deadline. An export has room for one,
   for good. Nothing exists outside the records yet.
3. **Mark.** The controller sends the statement
   `SELECT 'airlock begin <execution>'` to the TRE database. It is in the audit log
   and begins the evidence.
4. **Create.** It creates the two roles, then the Job `run-<execution>` from the template that
   it hashed. It sends this request once, in the pass that made the reservation, and never again.
5. **Claim.** In the pod, the launcher calls `airlock.start_run`, which works once for each
   reader role and only while the reserved generation is the newest. **When this has
   committed, the run has started**, and the submitted code begins.
6. **Collect.** The collector writes the outputs and a row that names its pod, in one
   transaction that also works once.

**The records say what should exist, and the name of the Job says where to look.** From then on each pass, also the
first one of a new controller, looks for `run-<execution>`. If it is there, the run goes on, however the answer to the
request was lost: only the controller creates Jobs. If it is not there, the export ends, with `system` while the data
is unchanged. Nothing starts a second time, and the researcher submits again.

**That there is no Job is believed only behind closed roles.** The first answer that it is not there makes the
controller close both roles, and then it looks again. So a request that arrives late has one of three ends once a role
is closed, and in none of them does the export go on:

- **after the roles were closed:** the claim of its launcher fails, so no submitted code runs. If the Job is there
  at the second look, the controller deletes it when it ends the export. If it comes later, the next
  [sweep](#the-controller) does;
- **between the first look and the close, and its launcher has claimed:** the program loses its database when the roles
  close. The second look finds the Job. The export ends with `system`, because the controller ended the run and not the
  code, and the Job is deleted with it. Only if the collection had committed as well is it a run like any other;
- **the same, and the controller stops between the close and the end of the export:** the next one finds a Job like any
  other and waits for its end or its deadline. Nothing needs to remember that there was no Job before: **a reader role that is
  closed or gone before the deadline of the reservation was closed by a controller or by the database**, which
  [closes the roles of every run](#database-roles) at each start and when its shared catalogs have grown. So without a collection
  the export ends with `system`, whatever the program did when it lost its database, and whatever else happened after that.

**If the controller stops right after the first answer, before a role is closed,** the next one looks by itself: if the Job is
there now, with open roles, the run goes on like any other. If not, it closes the roles as above.

**If it stops in the middle of the close of the reader,** the connections of the program may have been ended while the role
still lets in: they are ended first, because an open transaction can hold the lock that `NOLOGIN` needs. Nothing shows
the next controller that this happened. It goes on with the run as with any other, so a program that fails because it
lost its connection ends as `code-failed`. Nothing is released by it, and the requester can submit the program again.

There is one claim at most in each case, because a reader role claims once.

**A controller that lost the [lock](#the-controller) creates nothing from its reservation.** After `reserve` has
committed, it proves the lock before it creates the two roles, and once more before it asks for the Job. **If a
proof fails**, the pass ends, and nobody creates roles or a Job for that reservation later, neither this
controller nor another. The next holder finds no Job, closes what roles there are and ends the export: with
`system`, or with `data-changed` if a load was opened after the reservation. By then it has ended the connection
over which the former one could still make the roles.

**The lock can also go after the last proof, before the request for the Job arrives.** No proof prevents that, and
the end of a connection to the TRE database does not stop a request to Kubernetes. So the Job may still be created
after the next holder found none. Then it has one of the three ends above.

**A claim stays as long as its role
exists**: a second launcher may have been let in just before the role was closed, and is refused by it.

### Database roles

The controller logs in to the TRE database as `tre_airlock`, and follows the
broker pattern of the hub with the same code (`tre_db.py`): passwords go to
Postgres as SCRAM verifiers only, a role is enabled once, no name is used twice, and
closing a role means `NOLOGIN`, a commit, and then ending its connections until none
is left.

| Role | Kind | Rights |
|---|---|---|
| `tre_airlock` | `LOGIN CREATEROLE`, 4 connections | `CONNECT` on the database and `USAGE` on the schema `airlock`; `ADMIN` on `tre_reader`, `tre_runner` and `tre_run_writer`, without inheriting them; `SELECT` and `DELETE` on `airlock.submission`, `claim`, `collection` and `output`; `SELECT` on `airlock.dataset`; `EXECUTE` on `airlock.reset_budget`, `airlock.run_log`, `pg_current_logfile` and `pg_ls_tmpdir`; `pg_signal_backend`, `pg_read_all_stats`, `pg_use_reserved_connections`; `SET` on `temp_file_limit` and the four `auto_explain` parameters below |
| `tre_runner` | `NOLOGIN` group | `USAGE` on the schema `airlock`, `EXECUTE` on `airlock.start_run`. No right to write to any table |
| `tre_run_writer` | `NOLOGIN` group | `CONNECT` on the database, `USAGE` on the schema `airlock`, `INSERT (pod_uid, files)` on `airlock.collection`, `INSERT (name, content)` on `airlock.output` |
| `tre_r_<execution>`, the reader role | one for each execution | member of `tre_reader` and `tre_runner`; connection limit, temp-file limit and default statement timeout of a session; `VALID UNTIL` the deadline |
| `tre_w_<execution>`, the writer role | one for each execution | member of `tre_run_writer`; one connection; the same expiry |
| `tre_log_reader` | `NOLOGIN`, owns `airlock.run_log` | `EXECUTE` on `pg_ls_logdir` and `pg_read_binary_file`, `SET` on `auto_explain.log_min_duration` |

**Who can log in during a cleanup of the shared catalogs.** `pg_hba.conf` gets one line for `tre_airlock`. It
holds all the time, because the controller has to end runs then too. The line for `+tre_run_writer` is in
`pg_hba_sessions.conf`, beside that of `+tre_reader`, which holds for the readers. The database takes this file away
while [it cleans up](tre-hub.md#what-a-session-can-write-to-the-data-volume), so neither role of a run can log in then.
The writer runs no submitted code, but it is no trusted login either: what it collects came from that code, and with
its login gone nothing is collected of a run that lost its database.

**A cleanup ends every run that still needs the database,** as it ends every session: it ends the connections of both roles,
and then disables the roles one by one, whichever of them made the catalogs grow. It comes with each start of the database, and when the
catalogs have grown by 64 MiB. The controller does nothing about it at that moment, and looks when the pod has ended:

- **A run that had not collected fails, usually with `system` or `code-failed`.** Before the reservation deadline it is `system` when the
  controller finds the reader closed, also when the program took no notice and ended well: its collector cannot log in. It can be
  `code-failed` when the program failed because it lost its connection, and the controller looked before the cleanup had disabled the
  reader. `time-limit` and `data-changed` come before `code-failed`, and after that deadline they also come first when the reader is
  closed: the [table of reasons](#the-controller) has the order. Whatever the reason, no output leaves, and the requester submits again.
  A program that goes on without the database ends at the time limit of its pod at the latest.
- **A run that had collected goes on to its end like any other.** But a restart before the controller has read its evidence is a
  restart between its marks, and the evidence then fails. Once the controller has read the evidence and the outputs, a restart
  does not by itself stop the export from finishing. It goes to review only if the remaining checks pass.
- **An export that waits goes on waiting** until runs can log in.

**Each of the two
trusted logins, the hub's broker and `tre_airlock`, administers its own groups and the roles that it
made.** It cannot alter or drop a role of the other, or take a group from it. PostgreSQL asks only for
`ADMIN` on the group when a group is granted, so each could grant one of its groups to a role of the
other. The code of neither does. `PUBLIC` loses
`EXECUTE` on every function of the schema in the transaction that creates it.

`tre_airlock` can give itself the rights of a reader, as the hub's broker can, so the controller is trusted.

Run roles share the connections and the volume for temporary files with the sessions, under the same limits.

**How long a role lives.** A reaper, a thread of the controller with its own
connection to the TRE database, looks every 30 seconds, also while the main loop is busy. It

- closes each `tre_r_` and `tre_w_` role that is past its deadline, and ends the connections of one that is
  closed already;
- ends what a run keeps going or open past the statement limit, with the hub's `cancel_overdue`;
- drops a closed role an hour after its deadline, and in the same transaction its rows in `claim` and
  `collection`. Nothing else deletes these while the airlock is on.

**The reaper asks nothing but the TRE database.** So every controller does these three things, with or without
the [lock](#the-controller), and whether the records are up, slow or down, with the limit of its own
configuration. They only end what is over already, so two controllers that do them at the same time have one
outcome. The 30 seconds count from the start of a look, and after a longer one the next begins at once. If its
connection turns out to be dead, the reaper looks again on a new one, once and at once.

**The reaper waits at most 3 seconds in all for the locks on one role.** Then it goes on to the next one, and tries
again at the next look. Two things come on top: after a role was closed, the check for half a second that no late
login appears, and the ordinary reads of `pg_roles` and `pg_stat_activity`, which end after 5 seconds each. If
connections are left after the close, the reaper waits for their end for what is left of the 3 seconds, or for that
half second if it is longer. A role that is open and more than an hour past its deadline can be closed and dropped
in one look, with up to 3 seconds of waiting for each. Postgres timeouts round up to at least one millisecond, and
the last check for a remaining connection can follow the allowance by one polling interval of 0.2 seconds. If the
database cannot list the roles or recheck one after an error, the rest of that batch waits for the next look.

A run that ended before its deadline is closed by the [sweep](#the-controller), because only the
records can tell.

While the controller is down, three limits still hold: the kubelet ends the pod at its deadline, the role
accepts no new login after `VALID UNTIL`, and the network policy lets only the pod and sessions reach the
database. A connection that a session opened under the role stays until the controller is back. It can read what
the session may read anyway, and the export of that role fails.

### The pod

One Job for each execution, in `tre-run`. The pod has two containers, one after the other. **`run`** is an init
container and the only place that submitted code runs. **`collect`** starts when `run` has ended with status 0
and all its processes are gone.

| | `run` | `collect` |
|---|---|---|
| Image | the session image | the hub image |
| Command | `["/bin/sh", "-c", <launcher>]` | `["python3", "-I", "-c", <collector>]` |
| Mounts | `out` at `/out`; `tmp` at `/tmp`; `home` at `/home/jovyan` | `out` at `/out`, read-only |
| Database role | reader | writer |
| Resources | `airlock.run.resources` | fixed: 0.1 CPU, 128 MiB of memory, 64 MiB of local disk |

Both texts are in the template itself, so admission also holds them, and one hash on record, `template_sha256`,
covers images, launcher, collector and limits. It is the SHA-256 of the template's pod spec, as the API returns
it, in JSON with sorted keys and no spaces. The spec of a pod that runs is the same object with the one field
`nodeName` added, so the controller can [check](#the-controller) what really ran. Kubernetes replaces `$(NAME)`
in a command when `NAME` is a variable of the container, so neither text may contain that form.

The rest of the pod, the same for every run:

- `restartPolicy: Never`, the deadlines under [Limits](#limits), grace period 5 seconds.
- No service-account token, no service links, `dnsPolicy: None`, no host namespaces, no shared process
  namespace, `RuntimeDefault` seccomp. In both containers UID 1000, group 100, all capabilities dropped, no
  privilege escalation, read-only root filesystem.
- Volumes: `out`, an `emptyDir` in memory of 16 MiB, and `tmp` and `home`, two `emptyDir` that count towards the
  container's limit of local disk. They are mounted in `run` only, because a file in a home directory can run in
  the next Python that starts there. `-I` closes the same hole a second time.
- Node selector: `session.nodeSelector`, where the session image is already present.

**What differs between runs is in annotations** with the prefix `tre-airlock/`: `database`, `generation`,
`reader`, `reader-password`, `writer`, `writer-password`, `entrypoint` and `code`. `run` gets all but the
writer's two, and `collect` only the address and the writer's two, each through `fieldRef`. Kubernetes replaces
`$(NAME)` in a plain value, but not in one from `fieldRef`, so the code arrives byte for byte.

**The launcher**, in full:

```sh
exec >/dev/null 2>&1 </dev/null
set -eu
printf %s "$TRE_CODE" > /tmp/code
hash=`sha256sum < /tmp/code`
PGOPTIONS= psql -X -q -v ON_ERROR_STOP=1 -c "SELECT airlock.start_run('$TRE_POD_UID', $TRE_GENERATION, '$TRE_ENTRYPOINT', '${hash%% *}')"
entrypoint=$TRE_ENTRYPOINT
unset TRE_CODE TRE_GENERATION TRE_ENTRYPOINT TRE_POD_UID
cd /out
case $entrypoint in
  psql) exec psql -X -v ON_ERROR_STOP=1 -f /tmp/code ;;
  python3) exec python3 /tmp/code ;;
esac
exit 1
```

- **`run` has no output but `/out`.** `command` replaces the entrypoint of the image. Its `tini` would stay
  process 1 and keep the pod's log open for any process. Here the shell is process 1, and it gives its output up
  before anything else.
- **The claim says what the pod really has**, and not what it was told: the launcher computes the hash from the
  file that it is about to run.
- The code also has the variable `TRE_OUT=/out`.
- The file for the termination message remains writable. It ends in the pod's status, which only the controller
  and cluster operators can read. The controller does not read it.

**The collector** trusts nothing in `/out`. It looks in this order, and connects to the database only after all
of it holds:

1. It counts the entries, and stops counting beyond the limit. There is at least one.
2. Every name matches `[a-z0-9][a-z0-9_-]{0,63}[.](csv|json)`.
3. It opens each one relative to the directory with `O_NOFOLLOW` and `O_NONBLOCK`, and the open file is a
   regular file with one name. So a link of either kind, a pipe, a directory and a file without read permission are
   refused, and none can make it wait.
4. No file is empty, and all together are within the limit. It never reads more than one byte beyond that, also not
   into a buffer.

If a rule does not hold, it ends with status 3 and has written nothing. Otherwise it sends one transaction:
`INSERT INTO airlock.collection (pod_uid, files)`, one `COPY airlock.output (name, content) FROM STDIN` with all
files, `COMMIT`. It closes the connection and waits, without any exit, until its pod is deleted. On any error it
ends with another status and never tries again.

**The controller goes by the committed row.** A collector that lost the reply to its `COMMIT` ends. If the pod's
status shows that in time, the export fails with `system`. If not, it goes on: the outputs are the ones that
were committed.

**The pod is held on purpose**, because Kubernetes takes its address away when its last container ends. So the
address was the pod's until the collection, which is all the time in which submitted code could use the network.
The controller deletes the Job only after it has read the evidence. If the pod lost its address before that, a
login by the next pod that has it fails the export, by the first rule under
[Whether it is complete](#whether-it-is-complete), and never makes one pass.

### Why the outputs go through the database

The pod may reach nothing else, and its containers share one network:

```sql
CREATE TABLE airlock.claim (
  reader_role name PRIMARY KEY,
  pod_uid     uuid NOT NULL,
  generation  integer NOT NULL,
  entrypoint  text NOT NULL,
  code_sha256 text NOT NULL,
  at          timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.collection (
  writer_role name PRIMARY KEY DEFAULT session_user,
  pod_uid     uuid NOT NULL,
  files       integer NOT NULL CHECK (files BETWEEN 1 AND 10),
  at          timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.output (
  writer_role name NOT NULL DEFAULT session_user,
  name        text NOT NULL,
  content     bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 262144),
  PRIMARY KEY (writer_role, name)
);
```

`output` has no foreign key to `collection`: its check would run a statement inside the
`COPY` and put a record into the evidence that nobody wrote.

The submitted code never holds the writer's credential. Its container has ended before the one that has it does
anything, and the API that shows a pod's annotations is out of its reach. The content of a `COPY` that fails can
be in the audit log, which is as sensitive as the data and stays on its volume.

### The data

Every load has to move a number forward that a run can compare. The database enforces it, because `tre_owner`,
the only role that loads, can log in only while a load is open. A generation is **open** without its three
names, **closed** with all three, and **sealed** with `sealed_at`.

```sql
CREATE TABLE airlock.dataset (
  generation          integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  opened_at           timestamptz NOT NULL DEFAULT clock_timestamp(),
  dataset             text CHECK (dataset <> ''),
  dataset_version     text CHECK (dataset_version <> ''),
  vocabulary_version  text CHECK (vocabulary_version <> ''),
  data_classification text CHECK (data_classification <> ''),
  sealed_at           timestamptz,
  CHECK (num_nonnulls(dataset, dataset_version, vocabulary_version) IN (0, 3)),
  CHECK (sealed_at IS NULL OR num_nulls(dataset, data_classification) = 0)
);
CREATE UNIQUE INDEX one_open_load ON airlock.dataset ((true)) WHERE sealed_at IS NULL;
```

**A load ends with a restart of the database.** Taking the login away stops new logins only: a
connection that is open, or one that was let in and has not appeared yet, could still write. After a
restart none of them exists. Loads are rare and announced, so this is the whole barrier:

| Step | Who | What it does |
|---|---|---|
| `airlock.open_load()` | operator | inserts a generation, gives `tre_owner` its login, returns the number |
| the load | operator | as in the hub's guide |
| `airlock.close_load(<number>, …)` | operator | writes the three names into that generation and takes the login away. It refuses a number that is not open, also one that was closed before, and a name that is null or empty |
| restart | operator | the bootstrap, which runs before the server accepts a connection from the network, **seals** the generation: it sets `sealed_at` and the class that the chart gives |

- Both functions are for the superuser only, which is an operator through the socket. The
  commands are under [Load data](#load-data). The index allows one generation that is not
  sealed, so nobody can open a second load before the first one is sealed.
- **At each start the bootstrap sets the login of `tre_owner`**: off, unless a load is open that
  was not closed. A restart in the middle of a load changes nothing.
- An empty table gets an open generation, so the first load has to be closed too. Only the transaction in which
  the bootstrap itself creates the test fixture, while no load is open and the schemas `cdm` and `vocab` have no
  table or view but its own `cdm.tre_metadata`, writes a generation that is sealed at once, as
  `generated-fixture`. That table is its own only when the bootstrap's role owns it, with the columns that the
  bootstrap makes, no keys but those that it writes, and no child, rule or trigger. Data that was there before,
  also an older fixture or one table beside the new one, has to be closed by an operator.
- **A seal is not checked again later.** A volume that got its seal from a version before this rule, or that went
  back to the version of unit 3, in which `tre_owner` can always log in, and forward again, keeps that seal. If the
  data may have changed in between, an operator opens and closes a new load before exports go on.
- **What is missing stops everything.** Without a sealed newest generation there is nothing to
  reserve and nothing to claim. The class stands in the generation itself, so it can be neither
  missing nor there twice. If it is not the one that the chart permits, exports wait. That also
  holds after the value has changed without a load, until the next load is sealed.

**A run starts on the generation that was reserved, or not at all.** The claim compares under the
lock that an open load needs too, so one waits for the other. It refuses every isolation level but
`read committed`, which is the default and what the launcher uses. Under another one it could wait for a load
to be opened, and then still compare with what was there before:

```sql
CREATE FUNCTION airlock.start_run(pod_uid uuid, generation integer, entrypoint text, code_sha256 text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET auto_explain.log_min_duration = -1 AS $f$
BEGIN
  -- With a snapshot from before the lock, a claim could miss a load that was opened meanwhile.
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'a claim needs the isolation level read committed';
  END IF;
  LOCK TABLE airlock.dataset IN SHARE MODE;
  IF $2 IS DISTINCT FROM (SELECT CASE WHEN d.sealed_at IS NOT NULL THEN d.generation END
                          FROM airlock.dataset d ORDER BY d.generation DESC LIMIT 1) THEN
    RAISE EXCEPTION 'the data has changed';
  END IF;
  INSERT INTO airlock.claim VALUES (session_user, $1, $2, $3, $4);
END $f$;
```

The names are the operator's statement. A superuser can change data without a load, and is trusted.

## Evidence

The exact SQL of a run is what the audit log of the TRE database has. The database itself hands out the
records of one execution, over the connection that the controller has already, so only the database pod
mounts the volume of the log.

Is this everything that the run asked the database, and does the log show the sources and rows of every
statement? Any doubt fails the export with `evidence`. **It is read only for a run whose outputs were
collected.** For every other run an operator finds the statements in the audit log under `tre_r_<execution>`.

### Reading the log

`airlock.run_log(execution, first_file, mark, addresses)` returns, line by line and in
order, every record of

- each connection that was authorised as one of the two roles of the execution, from
  any address, and
- **each connection that was authorised from an address of the pod, under any role.**

A login that Postgres refused is not authorised, so it is neither returned nor counted.
A session that tries wrong passwords cannot disturb the run of somebody else.

- **Two marks bound it.** It begins at the statement `airlock begin <execution>` and ends at
  `airlock end <execution> <mark>`, both sent by `tre_airlock`. The controller sends an end mark with new random
  digits before each call. If the beginning is missing, the call fails. If the end is not there yet, the
  controller tries again. So no comparison between two clocks decides what belongs to the run.
- `first_file` is the name from the reservation, taken before the first mark was sent. The function reads this
  file and all with a later name, which is the second in which a file was begun, by the clock of the database's
  node. If the first one is gone, or one of the list cannot be read, it fails.
- It fails when a record between the marks says that the server started or recovered.
- It has the limits on reading and on the result, and the controller sets the statement
  timeout. Beyond any of them the export fails.
- `SECURITY DEFINER`, `STRICT`, owned by `tre_log_reader`, which is no superuser. Fixed
  `search_path`, no dynamic SQL. It takes only 32 hexadecimal digits for the execution
  and the mark, the name of an audit file, and at most 8 addresses.
- It cuts the files as single bytes and decodes whole lines, because a piece can end
  inside a character. Postgres starts every further line of a record with a tab, so no
  statement can pose as a record.
- **It does not reproduce the contents of the log in the log.** `auto_explain` also logs
  statements inside functions, with their parameters. The function has
  `SET auto_explain.log_min_duration = -1`, and goes through the lines with `FOREACH`, not
  with a `SELECT`. The call itself is logged.

For the reader role, and set by `tre_airlock` when it creates the role, `auto_explain`
writes plans that a program can read: `log_format = json`, `log_verbose = on`,
`log_analyze = on`, `log_timing = off`. The run cannot change them.

### Whether it is complete

The controller closes both roles, then reads. The evidence is complete when all of
this holds. Because a backend disappears from `pg_stat_activity` before its last record
is written, the controller reads again until the limit.

1. Every connection has one of the two roles, and came from an address in the pod's
   `status.podIPs`. **So the run used no other login, and nobody else used the run's.**
2. Every connection begins with `connection authorized` and ends with `disconnection`,
   and the line numbers between them (`line=` in the prefix) have no gap.
3. The first connection of the reader role has exactly one statement, the call of
   `airlock.start_run`, and it succeeded.
4. The writer role connected once, and sent exactly `BEGIN`, its insert, its `COPY` and
   `COMMIT`.

A login that is still starting is in the log as authorised and has no end, so rule 2 catches it.

Rule 1 can fail a run by accident, when its pod got the address of a session or of another run whose login was
authorised after this run's begin mark. The researcher submits again.

**What this does not show.** The marks and the line numbers show a gap in the file with a mark and inside a
connection. A whole connection that is missing, or a whole file between two others, leaves no gap. Nor does a
file that got an older name than the one before it, because the clock of the node went back past a rotation: it
is not read. So this contract trusts the audit volume and the log collector of Postgres to keep what was
written, as the hub's contract does, and that clock not to go back past a rotation. The server stops when the
collector reports a failed write, nothing in the chart deletes an audit file, and only the database pod mounts
the volume.

### What a run may send

The log shows some statements without their sources. So version 1 supports a short list, and **every other
statement, message or outcome that the log shows fails the export**. The list is for what the submitted code
sends. The claim and the four statements of the writer have the rules 3 and 4 above.

A message of the simple query protocol, with one statement:

| Statement | The log has to have |
|---|---|
| `SELECT`, `WITH`, `VALUES`, `TABLE`, or a query in parentheses | exactly one plan, whose `Query Text` is the statement, and no `ModifyTable` in it |
| `COPY ( query ) TO STDOUT`, which psql also sends for `\copy ( query ) to` | the same |
| `BEGIN`, `START TRANSACTION`, `COMMIT`, `END`, `ROLLBACK`, without options | no plan |
| `SET`, `SET LOCAL`, `SET SESSION` or `RESET` of `statement_timeout`, `search_path`, `work_mem`, `datestyle`, `intervalstyle`, `timezone`, `extra_float_digits` | no plan |

- **One statement.** The parser removes comments and the contents of literals and
  quoted names. If a semicolon is left before the end, the message fails. What a
  backslash does in a literal depends on a setting that the log does not show, so a
  message that has a backslash and a semicolon before its end fails as well.
- **`SET` in its plain form only.** `SET`, `SET LOCAL` or `SET SESSION`, the name without quotes, `=` or `TO`,
  and a value. `RESET` and the name without quotes. `SET "work_mem" = '8MB'` and `SET search_path FROM CURRENT`
  fail, although Postgres takes them for the same settings.
- **No Unicode escapes.** `U&`, in either case, with a quote directly behind it fails anywhere in the text of
  the statement, also inside a literal or a comment. Such a name does not show what it names, neither to a
  reader nor to the [flags](#flags).
- **A plan that is plain.** No key twice in one object, a type for each node, and whole
  numbers as the counts of rows and loops, in every node and not only in the top one.
- **Nothing changes data.** The claim is the only write of the reader role, and a function does it.
  The role has no right to insert, update or delete anywhere, so an attempt is an error. A
  `ModifyTable` in a plan fails too, also inside a `WITH`.
- **Every record is of the kind `LOG`.** An error, a warning, a context line or a
  `DETAIL` fails the export, because each of them belongs to something whose sources or
  outcome the log does not fully show.

So a `COPY` of a table by name, every cursor, the extended protocol (also psql's `\bind`), `PREPARE`, the fast
path, a statement that failed or that the server did not finish, and a function that runs SQL, such as
`query_to_xml`, all fail: the log has no plan for them, or shows their parts apart. `EXPLAIN` fails because it
shows estimates from the statistics of the data.

### What the reviewer gets from it

For each statement, in the order in which it arrived, and never grouped:

- its text, whole;
- **rows**: how many rows the top node of the plan produced. The log does not show whether the program read them
  all, nor how many rows were read to make them;
- **returns**: the expressions that the top node put out, where the plan lists them. It
  does not for a few forms, such as `UNION ALL`, and the page then says so;
- **tables**: every table and every function in the `FROM` of the plan, with schema.

There is no list of the columns that a statement read, because a plan does not show them.

**The records keep the raw evidence and nothing made from it.** The page computes this list from the
stored bytes each time, with the parser that the controller judged them with. So no summary of
another run can stand beside this one. The evidence holds values that the requester typed, so it
follows the rule of the audit log: never to the shared log store.

## The check

`airlock_check.py` is one pure function: names and bytes in, findings out. The
controller applies it to the bytes that it stores, and records the hash of the checker.

**One finding, and the export fails.** There is no bundle then, so there is nothing that
a person could approve.

**The check is a grammar.** It says what a releasable table looks like, and whatever it
does not recognise fails.

| Step | What must hold | Reason if not |
|---|---|---|
| files | done by [the collector](#the-pod) | `files` |
| characters | UTF-8; only `0x20` to `0x7e`, line feed, carriage return, and the letters `U+00C0` to `U+017F` without `×` and `÷`. No byte order mark, no tab | `form` |
| CSV | comma, `"` as the quote, doubled inside a quoted cell; line ends `\n` or `\r\n`, the last one optional, and no single `\r`; a header and at least one row; every row as long as the header; no line break in a cell, no blank line | `form` |
| JSON | one list of at least one object with at least one key. All objects have the same keys in the same order, and no key twice. A value is a text, a number or null. Nothing is nested. A number counts as the characters that stand in the file, null as an empty cell | `form` |
| names | 1 to 50 columns; each name matches `[a-z][a-z0-9_]{0,62}`; none twice | `form` |
| kinds | each name fits one of the kinds below. The first one that fits decides | `columns` |
| cells | each cell fits the pattern of its column's kind. An empty cell always fits | `values` |
| small cells | no count from 1 to 9. Such a cell fits its pattern, so this is its only finding | `small-count` |

**It collects every finding, then names one reason.** A file with a `form` finding has no table to
look at further. In every other file it looks at all names first, then at all cells of the
columns that have a kind, and notes each reason once for a column. The requester gets the first
of `form`, `columns`, `values`, `small-count` that any file has, whatever the order of files and
columns.

A name fits a kind either alone or, where the table says "prefix", with any words and
`_` before it. More underscores are words too, so `n__` is a count.

| Kind | Names |
|---|---|
| count | `n`, `count`, `n_` with any words behind it, `n` and `count` with a prefix |
| concept | `concept_id` also with a prefix; `cohort_definition_id`, `analysis_id`, `covariate_id` |
| period | `year`, `quarter`, `month`, `week`, also with a prefix. Each of them takes every form of a period |
| rank | `decile`, `quintile`, `quartile`, `percentile`, also with a prefix |
| statistic | `mean`, `median`, `sd`, `se`, `variance`, `estimate`, `coefficient`, `ratio`, `rate`, `pct`, `proportion`, `probability`, `p_value`, `z_value`, `t_value`, `chi2`, `df`, `ci_lower`, `ci_upper`, `p25`, `p75`, `auc`, `sensitivity`, `specificity`, `rmse`, `r2`, `smd`, `aic`, `bic`, `log_likelihood`, also with a prefix |
| label | `group`, `band`, `category`, `sex`, `gender`, `race`, `ethnicity`, `concept_name`, `domain`, `unit`, `term`, `stratum`, `cohort`, `model`, `measure`, `label`, also with a prefix |

**The whole cell has to fit the pattern of its kind.** They are for Python's `re`. `L` is one of the letters
above, `B` is `[ .,/_-]`, and `M` is the pattern `month-name`:

```text
count         <10|0|[1-9][0-9]{0,11}
concept       0|[1-9][0-9]{0,9}
period        (18|19|20)[0-9]{2}(-(0[1-9]|1[0-2])|-Q[1-4]|-W(0[1-9]|[1-4][0-9]|5[0-3]))?
rank          [1-9][0-9]?|100
statistic     -?(0|[1-9][0-9]{0,11})([.][0-9]{1,6})?([eE][+-]?[0-9]{1,2})?
label         [L0-9(<>][L0-9 .,;:()\[\]/%&+*'<>=_-]{0,118}[L0-9)\]%+.]|[L0-9]

only-number   [+-]?[0-9.,]+%?
decimal-band  (?<![0-9.,/_-])[0-9]{1,3}[.][0-9]{1,2} ?- ?[0-9]{1,3}[.][0-9]{1,2}(?![0-9.,/_-])
long-number   [0-9]{5}
three-numbers [0-9]+B+[0-9]+B+[0-9]
month-name    jan(uary)?|feb(ruary)?|mar(ch)?|apr(il)?|may|june?|july?|aug(ust)?|sept?(ember)?|oct(ober)?|nov(ember)?|dec(ember)?
day-month     (?<![0-9])[0-9]{1,2}(st|nd|rd|th)?B*(ofB+)?(M)(?![a-z])
month-day     (?<![a-z])(M)B*[0-9]{1,2}(st|nd|rd|th)?(?![0-9a-z])
```

**A label also fails** when the whole cell fits `only-number`, or when one of the last five but `month-name` is
found anywhere in it, in either case. For these four, each `decimal-band`, such as `18.5-24.9`, first becomes an
`x`: it is two numbers and no date. `1.234-5.678` and `1000.5-2000.5` are no such band, and fail.
"In either case" is as Python's `re` compares all letters of `L`, so `ſ` counts as an `s`, and `İ` and `ı` as an `i`:
`ſept 3` fails, and `1 Mayſ` passes, as `1 Mays` does.

The check refuses the forms of a date that are listed here. Other dates can occur in a label, such as
`3 avril 2020` or `March the 1st 2020`, and the reviewer looks for them. `1/3` passes: nobody can tell it from a
ratio.

- **There is no `min` and no `max`**: each is the value of one person.
- An identifier fails because no kind has its name. Under the name `n_x` or `x_mean` it
  is a lie in the open, and the reviewer sees it.
- Numbers are compared as text and as whole numbers, never as floating point.
- Work is bounded by the size of the files. An exception inside the check is a `form` finding.

**[The cases of the check](tre-airlock-check-cases.md) are part of this contract.** The unit test
reads them from that file. Where they and this section disagree, the implementation stops and the
contract is corrected first.

### Flags

A flag stops nothing. The reviewer sees the flags first. The page computes them, as it does the
list of statements, from the stored files, code and evidence.

| From | Flag | Raised when |
|---|---|---|
| the files | small numbers | a count is `0` or `<10`. The reviewer looks for totals and percentages that give a suppressed cell away, and for a group whose zero says something about everybody in it |
| | no count | a table has a statistic and no count: a mean could be of three people |
| | all different | a table of more than 20 rows has a column in which no value repeats, other than a period |
| the code | long constant | a quoted text above 100 characters, or what may be one, or a line with more than 60 digits |
| | value in the code | a cell of 4 characters or more, other than a period, also stands in the code |
| | shell | a `psql` program has `\!`, a backtick, the word `program`, or a `\|` after `\o`, `\g` or `\w` |
| the evidence | no query | no statement read a table of `cdm` or `vocab` |
| | other source | a statement used a table outside `cdm` and `vocab` or a function in `FROM`, or its text has `pg_`, `information_schema`, `airlock` or `current_setting` |
| | many rows | one statement returned more than 1000 rows, or all together did |
| | packed rows | the text has `string_agg`, `array_agg`, `json_agg`, `jsonb_agg`, `xmlagg` or an `_object_agg`, which put many rows into one |

Some of these need more words. Where a rule can go either way, it raises the flag:

- **Case.** Words, names of functions and settings are found in either case. "All different" compares the cells as
  they are: `Alpha` and `ALPHA` are two values. "Value in the code" counts the 4 characters in the
  cell as it is, and then compares without regard to case: `ſ` is an `s`, `ß` is `ss`, and `İ` and `ı` are an `i`.
  "No query" and "other source" take the names of the plan: `"CDM".person`, in quotes and upper case, is no table
  of `cdm`, and raises both.
- **Empty cells.** "All different" leaves them out, so 30 different names and two blanks raise it, and so does one name in
  21 rows. Their rows count towards the 20. A column with nothing but empty cells does not raise it.
- **"Long constant"**, for Python, looks at each string as Python reads it. For `psql` it does not depend on what `psql` or
  the server makes of a line, because each command reads its line in its own way. A quoted text is all of these:
  what stands between two equal quotes (`'`, `"` or a backtick) on one line, wherever they are, also in a command or
  a comment; what stands between two equal dollar tags, on any lines; and what a quote begins and another line ends,
  read with the commands of `psql` and also as SQL alone. On one line, every quote can open a text, whatever stands
  before it. From it, each later equal quote on the line gives a text, up to and with the first one that is plain: not
  preceded by a backslash, and not doubled, that is, not directly beside another equal one. So an escaped or doubled
  quote both ends a possible text and lets the search go on. The flag is raised if any of these texts has more than
  100 characters. So the SQL between two literals on one line counts too if it is that long. The length is that of the text as it is written, so a quote that is doubled or escaped counts as 2.
  If the page cannot read the code to its end, what it found until there counts, and the flag is raised in any case.
- **"Shell"** takes a `|` anywhere later on the line of the `\o`, `\g` or `\w`.

**What no check can do** is find data that is hidden in low digits, in the order of rows, in the choice of
labels, or in constants that a researcher read in a session and wrote into the code, or notice that the
difference between two releases reveals a person. Hiding needs code that does it, and the reviewer reads all of
it. A requester who encodes data well and a reviewer who does not ask are an [accepted risk](#threat-model).

## States

The state of an export is derived from its records and stored nowhere. The first line
that fits decides.

| State | Fits when | What can still happen |
|---|---|---|
| `failed` | there is a failure | nothing |
| `withdrawn` | it was approved and then rejected | nothing |
| `rejected` | it was rejected | nothing |
| `released` | there is a delivery | further downloads while the window is open, or a rejection until it ends |
| `expired` | the time for the review passed without a decision, or the time for downloads without a download | nothing |
| `void` | the records were recovered after it was taken in | nothing |
| `approved` | it was approved | a delivery, or a rejection |
| `in review` | there is a bundle | an approval or a rejection |
| `running` | there is an execution | a bundle or a failure |
| `submitted` | nothing else | an execution or a failure |

- **The window** of an approval is open from the time of the approval on, while there is no rejection, no recovery came after the
  export, and the time for downloads is not over. A download needs the window and
  [more](#operations). A rejection is possible until the window ends, also before the time of the approval, when the window is
  not open yet. So **a withdrawal never waits for a backup or anything else.**
- **Each window has two ends, and both are checked.** When the clock of the database went back behind the bundle, no approval is
  taken, and behind the approval, no file is delivered or listed. A rejection is taken all the same.
- For an export from before a recovery, time stands still at the recovery. So an approval that was
  open then is `void` for good, and does not turn into `expired` later.
- The two times are computed from the time of the approval and of the bundle. No download extends
  one.
- **Whether a delivery was authorised** is answered by `first_delivery`, never by the state, which a rejection
  changes afterwards.
- A rejection of an approved export is a withdrawal. It stops every delivery that has
  not begun. It cannot call bytes back, and after the window it would change nothing, so it is
  refused.

### What the requester sees

Outside the TRE, and before an approval, the requester gets only this:

| Shown | How exactly |
|---|---|
| the id of the export | random, made by the airlock's database |
| the date of receipt | the day of `export.at`, UTC |
| the state | as above, with `in progress` for both `submitted` and `running` |
| one word, for `failed`, `rejected` and `withdrawn` | from the two lists below |

**No hash, no text of a reviewer, no name or size of a file, no finding, no exit status,
and no time.**

**One rule decides when, and every route follows it**: the list, the page of one export, and the
download. All of them read `airlock.own_exports`. Each request has one cutoff, the start of the
current hour in UTC.

- **An export that was received at or after the cutoff does not exist**: it is not in the list, and
  every path with its id is 404, also after a quick approval.
- For one that was received earlier, a failure or a step into review that was recorded at or after the cutoff
  shows as `in progress`, without a word. **A review that ended without a decision at or after the cutoff still
  shows as `in review`**, because its end has the minute and second of the bundle.
- **What a person decided shows at once.** So do `released`, `void` and the end of the time for downloads, which
  no program can time. Reviewers see every state and time as it is.
- The list goes by the day of receipt, the newest first, and within a day by the id. So it
  does not show in which order a session submitted.

While the window is open, the page also shows the names and sizes of the files and the time at which
downloads end. A withdrawal shows `withdrawn` and the word of the rejection, and names, sizes and
time are gone. After the window they are gone too. A missing backup hides nothing: the download
then answers that it has to wait.

| A run failed with | Meaning |
|---|---|
| `code` | the code or the purpose has a character or a line that is not allowed |
| `code-failed` | the program ended with a status other than 0. A restart or a cleanup of the database at that time is one cause: then submit it again |
| `time-limit` | the pod reached its deadline |
| `files` | no output, too many, too large, or a name or a kind of file that is not allowed |
| `form`, `columns`, `values`, `small-count` | see [the check](#the-check) |
| `evidence` | the run sent something that version 1 does not support, or the log is not complete |
| `data-changed` | data was loaded after the run was reserved |
| `system` | anything on the airlock's side. Submit again |

| A reviewer rejects with | Shown as |
|---|---|
| `small-cells` | a small group can be recognised or calculated |
| `dates` | dates or periods are too fine |
| `identifiers` | something points at a person |
| `too-many-rows` | more detail than the purpose needs |
| `purpose-unclear` | the purpose does not explain the output |
| `ask-the-reviewer` | anything else: ask a reviewer, and name the id. Their page shows who decided and why |

**What remains is a small signal**: the hour of a submission and the word that a program ends with, each with
its code on record. Nobody has measured how many bits that is.

## Records

The airlock has a PostgreSQL of its own, started, encrypted and reached as the TRE's: an init container for
the bootstrap, SCRAM with channel binding over TLS, a self-signed certificate from cert-manager. **Its
superuser has no password**, logs in through the socket of the pod only (`peer`), and owns the database
`airlock` and everything in it. The bootstrap brings schema, functions and grants to the state of the chart
at each start of the pod, which a sync of a new chart causes. It does not run when only the container of the
server restarts. It leaves the schema as it is and refuses to start, and names what it found, when

- the schema has another relation than the tables below and the view of the chart, or one of the tables is
  unlogged or has a parent or a child,
- a table has other columns or constraints than below, names of constraints included, or
- the schema, a relation or a column still has, after the bootstrap took back what the owner gave, a privilege
  that the chart does not give, that can be passed on, or that another role than the owner gave.

An operator then repairs the database, with a server that was started by hand, or restores a dump into a new one.

**The superuser of this database is trusted**, and so is the operator, who can act as it. These checks are
there so that a database that was restored or changed by hand is not silently weaker than the chart's. They
cover the relations of the schema, their columns and constraints, owners, grants and memberships. They do not
find every change that a superuser can make: not additional indexes, rules, row security or disabled triggers
of foreign keys, not other objects in the schema, such as types, not a table that is gone, which is made again
without its rows, and nothing outside the schema.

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
  at            timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.execution (
  export_id       uuid PRIMARY KEY REFERENCES airlock.export,
  execution       text NOT NULL UNIQUE CHECK (execution ~ '^[0-9a-f]{32}$'),
  audit_file      text NOT NULL,
  image           text NOT NULL CHECK (image ~ '@sha256:[0-9a-f]{64}$'),
  data            jsonb NOT NULL,
  template_sha256 bytea NOT NULL CHECK (octet_length(template_sha256) = 32),
  deadline        timestamptz NOT NULL,
  at              timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.result (
  export_id     uuid PRIMARY KEY REFERENCES airlock.execution,
  job_uid       uuid,
  pod_uid       uuid,
  pod_addresses inet[],
  exit_code     integer,
  started_at    timestamptz,
  finished_at   timestamptz,
  data_after    jsonb,
  log           bytea,
  at            timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.check_result (
  export_id      uuid PRIMARY KEY REFERENCES airlock.result,
  checker_sha256 bytea NOT NULL CHECK (octet_length(checker_sha256) = 32),
  findings       jsonb NOT NULL CHECK (jsonb_typeof(findings) = 'array'),
  at             timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.output (
  export_id uuid NOT NULL REFERENCES airlock.check_result,
  number    integer NOT NULL CHECK (number BETWEEN 1 AND 10),
  name      text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,63}[.](csv|json)$'),
  content   bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 262144),
  PRIMARY KEY (export_id, number),
  UNIQUE (export_id, name)
);
CREATE TABLE airlock.failure (
  export_id uuid PRIMARY KEY REFERENCES airlock.export,
  reason    text NOT NULL CHECK (reason IN ('code', 'code-failed', 'time-limit', 'files', 'form', 'columns',
                                            'values', 'small-count', 'evidence', 'data-changed', 'system')),
  detail    text NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.bundle (
  export_id uuid PRIMARY KEY REFERENCES airlock.check_result,
  manifest  text NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE airlock.bundle_view (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  export_id       uuid NOT NULL REFERENCES airlock.bundle,
  manifest_sha256 bytea NOT NULL,
  page_sha256     bytea NOT NULL CHECK (octet_length(page_sha256) = 32),
  reviewer        text NOT NULL,
  at              timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (id, export_id, reviewer)
);
CREATE TABLE airlock.decision (
  view_id   uuid PRIMARY KEY,
  export_id uuid NOT NULL,
  reviewer  text NOT NULL,
  verdict   text NOT NULL CHECK (verdict IN ('approve', 'reject')),
  code      text CHECK (code IN ('small-cells', 'dates', 'identifiers', 'too-many-rows', 'purpose-unclear', 'ask-the-reviewer')),
  reason    text NOT NULL CHECK (length(reason) BETWEEN 10 AND 2000),
  at        timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK ((verdict = 'approve') = (code IS NULL)),
  UNIQUE (export_id, verdict),
  FOREIGN KEY (view_id, export_id, reviewer) REFERENCES airlock.bundle_view (id, export_id, reviewer)
);
CREATE TABLE airlock.delivery (
  id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  export_id uuid NOT NULL,
  number    integer NOT NULL,
  at        timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (export_id, number) REFERENCES airlock.output
);
CREATE TABLE airlock.backup (
  sha256     bytea PRIMARY KEY CHECK (octet_length(sha256) = 32),
  generation integer NOT NULL REFERENCES airlock.generation,
  begun      timestamptz NOT NULL,
  at         timestamptz NOT NULL DEFAULT clock_timestamp()
);
```

- Every table has a trigger that refuses `UPDATE`, `DELETE` and `TRUNCATE`. It also
  stops an operator's mistake. A superuser can remove it, and is trusted.
- A result has empty fields when a run failed before they were known. A bundle needs
  all of them.
- The bootstrap writes generation 1 into an empty table, with the system identifier of the
  cluster.
- The view `airlock.export_state` is the table of [states](#states), with the end of the window
  and `first_delivery`. It takes the time once for an export.

### Operations

**No login role may insert, change or delete a row in any table.** Each has `SELECT`, and
`EXECUTE` on its functions here. They are `SECURITY DEFINER` with a fixed `search_path`,
owned by the superuser, and `PUBLIC` has no right on them.

| Function | Role | Allowed from | What it writes, in one transaction | What it refuses |
|---|---|---|---|---|
| `take_in` | controller | | the export, with a failure `code` if the text is not allowed | an export beyond the user's limit; a known submission with other fields |
| `reserve` | controller | `submitted` | the execution | a run beyond the two limits |
| `finish` | controller | `running` | result, findings of the check, outputs; then the bundle if there is no finding, or else the failure | see below |
| `fail` | controller | `submitted`, `running` | the failure, and what is known of the result | see below |
| `open_view` | page | every state with a bundle | a view: bundle, reviewer, hash of the page | the requester |
| `approve` | page | `in review`, from the time of the bundle on | an approval | a view of somebody else, or another hash of the page |
| `reject` | page | `in review`, or until the window ends | a rejection with its word and the reviewer's own text | the same |
| `deliver` | page | while the window is open | a delivery, and returns the bytes | anybody but the requester; an export that does not [exist](#what-the-requester-sees) for them yet; a file that is not in the bundle; no backup of the newest generation that began in the 6 hours before now |
| `note_backup` | backup | | hash, generation and start of a verified dump | a generation that is not the newest; a start in the future |
| `recover` | superuser only | | the next generation | see [After a restore](#after-a-restore) |

**Every function but `recover` goes the same way in:**

1. The transaction has to be `READ COMMITTED`.
2. It takes `ROW SHARE` on the table `generation`. `recover` takes `EXCLUSIVE`, so the two never
   overlap.
3. It compares the system identifier of the running cluster with the newest generation.
   If they differ, these are restored records, and it refuses until `recover` was called.
4. **If it is about an export on record, it locks its row (`FOR UPDATE`).**
5. In a new statement, which sees what others committed before the lock, it reads state and window
   once, and refuses if the operation is not allowed. Times are compared with
   `clock_timestamp()`, because `now()` is when the transaction began.

The limits on exports and runs are counted under one advisory lock.

When two transitions of one export compete for the same state, the one that commits second is refused. There are
two exceptions: a rejection after an approval or a delivery is a withdrawal, and two deliveries are two records.
A call that was made for the state which the first one brings about does not compete, and goes on. After a
`recover`, everything on an older export is refused but a view.

**`finish` is the only way to a bundle**, and takes the findings whatever they are. The records decide
what they mean, so a caller cannot turn a failed check into a bundle:

- it refuses unless the result is complete, the exit status is 0, and the data after the run is
  the data of the execution;
- it numbers the outputs by name, in the order of the bytes, and holds their limits;
- without a finding, it writes the bundle. With one, it writes the failure, and takes its reason
  from the findings in the order of [the check](#the-check).

**`fail` is for everything else.** From `submitted` it takes `system` only. From `running` it takes
`code-failed`, `time-limit`, `files`, `evidence`, `data-changed` and `system`, together with a result in which
any field may be empty. **The call says for which state it was made:** the result is SQL `NULL` before a run,
and for a run a JSON object, `{}` when nothing is known. If this does not fit the state that is found behind
the lock, the call is refused. So a failure that was meant for a waiting export cannot end a run that was
reserved meanwhile. It never takes a reason of the check, and never outputs. An export has a bundle or a
failure, never both. Whether what the controller saw is true, the records cannot know.

The records keep what was seen of Job and pod for every run that failed, the evidence if it was read,
and for a failed check also the outputs and all findings.

**A reply that is lost.** Apart from `take_in`, nobody calls a function again because its reply did not
come. The controller and the page read the records and go on from what they say. The next pass finds
that an export has ended. After an uncertain decision the page shows the bundle with its state. A
backup without a note does not count, and the next one is an hour away. After an uncertain delivery no byte
is sent, and a new request makes a new delivery.

### The manifest

**The database writes the manifest itself, from the rows.** So there is no second copy of a field
that could differ. It is the text that PostgreSQL gives for one `jsonb` object: keys in its fixed
order and none twice, times in UTC, lists in a fixed order.

| Key | Holds |
|---|---|
| `version` | 1 |
| `export` | the row of `export`, with the SHA-256 of the code instead of the code |
| `execution` | the row of `execution`: audit file, image, data, hash of the template, deadline |
| `result` | the row of `result`: Job, pod, addresses, exit status, times, data after the run, with the SHA-256 of the evidence instead of the evidence |
| `checker_sha256` | the hash of the checker |
| `outputs` | number, name, size and SHA-256 of each file, by number |

**Its SHA-256 is the hash of the bundle.** Before each view, decision and delivery the database
computes the manifest again from the stored bytes, and refuses if it is not the text of the bundle.
A decision names a view, the view names this hash, and through it an approval binds the code, the
run and every output.

### Who decides, on which page

A view records what was rendered for it: `page_sha256` is the SHA-256 of the hash of the page's
program files, the hash of the style sheet, and the reviewed part of the page. The reviewed part is
everything that comes from the bundle, see [A bundle](#the-page). Showing the view and deciding on it
both render it again, and the hash has to be the same. A new version of the page or of its style
sheet therefore means that the reviewer opens the bundle again.

One view carries one decision. A withdrawal by the reviewer who approved needs a new view.

### Keep and back up

Nothing deletes records, and the chart has no option for it. **They also keep what never
left**: the outputs of exports that failed the check or were rejected, and their evidence. When
the volume is full, nothing can be recorded, so nothing starts and nothing is released.

**The backup** runs every hour, and when an operator starts it. Before anything else it takes a lock (`flock`)
on a file of its volume, and holds it to the end. So each run waits for the one before it, also when an operator
started one of them, which `concurrencyPolicy: Forbid` does not count.

1. As `airlock_backup`, it reads the newest generation, the time and the size of the database.
2. It makes room: while the volume has less free space than one and a half times that size, it
   removes the dump that ended first. It never removes the last two, and stops with an error instead.
3. It writes `pg_dump -Fc` into a temporary file on its own volume.
4. **It reads the whole file back**: `pg_restore --exit-on-error --file=/dev/null`. The list of contents
   (`--list`) proves nothing: it also succeeds for a dump that was cut in half.
5. It syncs the file and renames it to `airlock-<start, UTC>-<SHA-256>.dump`. So only a verified dump
   has such a name, and the name says what the bytes have to be.
6. It calls `airlock.note_backup` with the hash, the generation and the start from step 1.
7. It keeps the last two dumps, and the last one of each of the last 7 days that have one. Records
   are only ever added, so a newer dump has everything that an older one has.

"Last" is the order in which the dumps ended, which the file `order` on the volume has, one name in each line.
It is not the time in the names, because the clock of the database can go back. So the 7 days are the 7
different dates that come last in that order, also when an earlier run has a later date.

**A dump that is not in `order` is never removed by a run**, and each run that gets as far as reading `order`
names it in its log. An operator removes it, or writes its name into `order` at its place while no backup runs.
Without the file, each dump on the volume counts as such. When `order` is there but is not a regular file, or
cannot be read, the backup fails and removes no dump.

A failure at any step leaves the last two dumps. The daily ones stay while there is room.

**Without a backup of the newest generation that began within the [limit](#limits), no file is
delivered.** Everything else goes on, a withdrawal above all. The review list shows the age of the last
one, or that there is none, so a failing backup is seen by people.

- **After each turning on, the page stays away until a new backup was made.** The steps under
  [Turn on](#turn-on) hold this. The database alone would still take a note from before, within the limit.
- A note that came back with a restored dump is of an older generation, and so is a backup that was
  running during the recovery. Neither counts.

**What a disaster costs.** When the data volume is lost, everything since the snapshot of the newest
verified dump that survives may be lost, deliveries and withdrawals included: about an hour and the time of a
dump while the backup works. **While it fails
there is no bound**, because runs and withdrawals go on. The limit is on the age of the backup at a delivery,
not on this loss. This is accepted for synthetic data. Copying dumps to another place is the operator's task.
They hold outputs that nobody released, so that place needs the protection of the TRE.

### After a restore

A restored database does not know what happened after its dump: a withdrawal, the removal
of a reviewer, a run. So nothing is taken on trust.

- Until `airlock.recover` was called, every function that writes is refused, `note_backup` included.
  The database finds that out itself: a restore happens in a new cluster, which has another system
  identifier.
- **`airlock.recover(<newest generation>, <reason>)` adds the next generation.** The operator names the
  one that they see, so a call that is repeated after a lost reply is refused and voids nothing more.
- **What was unfinished, in review, or approved and never delivered becomes `void`.** A new submission, a
  new run and a new review are needed. What was `failed`, `rejected`, `withdrawn`, `released` or
  `expired` stays that.
- No Job is adopted. The first sweep closes all run roles and deletes all Jobs, because none belongs to an
  execution that is `running`.
- Submissions in the TRE database that were already taken in, but are missing in the dump,
  are lost with their export. Those still in the table are taken in as new.

**An export from before a recovery stays readable, and nothing can be done with it.** A reviewer can open its
bundle, which makes a new view, and the requester sees its id, day, state and word. Nobody can run it, decide on
it, or download it, also not a `released` one whose time was not over.

A rollback of the volume itself, for example to a storage snapshot, keeps the system identifier. The
database cannot see it, so the operator has to call `recover`. A dump has no roles, because PostgreSQL
keeps them outside the database: the bootstrap creates them before the restore.

## The controller

One process, `replicas: 1` with `Recreate`. It holds an advisory lock in the airlock's
database. **A controller without the lock takes nothing in, starts nothing and sweeps nothing.** What every
controller does, with the lock or without it, is to enforce deadlines and the statement limit: that is the
[reaper](#database-roles), a second thread. The one with the lock makes a pass every 10 seconds:

1. **Sweep.** For every Job in `tre-run`, every row in `output` and every open run role that belongs to no
   `running` execution, it closes the roles first and then deletes Job and row. It lists what there is, then
   reads the records in this pass, on the connection that holds the lock. It also closes every run role past its
   deadline. A Job that cannot be deleted keeps no other one: each failure is logged with the name of its Job, the pass
   says at its end how many are left, and the next one tries them again.
2. **Take in** the submissions, then ask for the budget to be reset.
3. **Start** exports while the limits allow and the newest generation is sealed. The oldest waiting
   export whose requester has no run goes first.
4. **Finish** at most one run. So a long reading of the log delays the others by its
   timeout and no more.

**The lock lives exactly as long as the connection that got it.** So a round trip on that connection proves the
lock, and a pass ends where one fails. The sweep reads the records over it. In the intake, the controller proves
the lock before it drops a submission, deletes one that was taken in, or resets the budget. For one that is taken
in, the call of `take_in` is the proof.

**The next holder begins by ending what the former one has in the TRE database.** Before its first step there, it
lists the connections of other main loops, which have another `application_name` than that of a reaper. Then it
proves the lock, so nobody in the list is the holder. Only then it ends those in the list, by process ID and start
time, and waits until they are gone. If another main loop is there after that, its pass ends. So a former holder
that comes late ends nothing of the next one. The warning in the log reports what the call that ends a connection
confirmed, and the new count alone decides whether the pass continues. A main loop connects only in a pass, and reads the records before it
writes. So a former holder writes nothing there once the next one has begun, and what it still does between its
last proof and that moment is harmless: it is as if the lock had changed hands that moment later.

**Until then, the sweep of the former holder may finish the batch that it read.** Two rules make that harmless: an
execution that has ended never runs again, and the name of a role is never used twice. The batch has only what was
there before the records were read, so nothing of a run that starts later is in it. The same closes and deletes by
two controllers have one outcome, which holds for the reapers too: nobody ends the one of a former holder.

**A run is over** when its row in `collection` is there and the writer role has no connection any
more, when its Job has ended or is gone, or when its deadline has passed. That `run` ended with status
0 means nothing yet: the collector still has to write.

Then it does this, in this order, because each step makes the next one trustworthy:

1. Close both roles, however the run ended, also when there is no Job.
2. Read Job and pod, the claim, the collection and the newest generation, and the export and its reservation
   again from the records.
3. **Only with a row in `collection`:** send the end mark and read the evidence with the pod's addresses, until
   it is complete or the time for it is over. Then read the outputs, and Job and pod a second time.
4. Go through the table below. The first line that fits gives the reason, and it calls `fail`. If none fits, it
   applies the check and calls `finish`.
5. Delete the Job and the rows in `output`. The claim and the collection stay with their
   [roles](#database-roles).

| What was seen | Reason |
|---|---|
| the deadline of the reservation has not passed; no row in `collection`; there was no Job at the first look, and one behind the closed roles | `system` |
| the deadline of the reservation has not passed; no row in `collection`; the reader role was closed or gone before this pass closed it. Gone counts only with a Job, a pod or a claim | `system` |
| the pod's `status.reason` is `DeadlineExceeded`, or its `startTime` is `airlock.run.maxSeconds` or more ago | `time-limit` |
| the newest generation is not the reserved one | `data-changed` |
| the deadline of the reservation has passed | `system` |
| no row in `collection`; a claim; `run` ended with another status than 0 | `code-failed` |
| no row in `collection`; `collect` ended with status 3 | `files` |
| no row in `collection`, whatever else | `system` |
| what ran is not what was reserved, see below | `system`, and the detail names the field, never a value |
| the evidence cannot be read, is not complete, or has something that is not supported | `evidence` |

**The first two lines come first because the controller or the [database](#database-roles) ended that run**, so no other reason is known to be true. A program
that lost its database may wait until its pod reaches the time limit, and a load may be opened meanwhile, but neither is why
the run has no result. **From the deadline of the reservation on they say nothing:** the reaper closes every role then, so a
closed one is the normal case, and the other lines decide. A row in `collection` is there only when the run was over
before its roles were closed. A reservation that has no roles and nothing else of a run never got any, so nobody closed them.

The time limit is read from the pod, because the Job only says `BackoffLimitExceeded`. The clock is that of the
records, and it is read after the evidence, so that the time for it counts. When a server does not
answer, nothing is concluded: the run is held, and the next pass tries again. After the deadline of the
reservation it is held no longer, and the table above decides on what is known: a pod that shows its time limit
gives `time-limit` and a newer generation gives `data-changed`, also when the rest is not known. With neither of
them it is `system`. It is always `system` when the TRE database does not answer, so that only the records are left.

**That something is not there is an answer, but only when the API server says so.** For an object that was asked for by its
name, which are the Job and the PodTemplate, that is a response with status 404 whose body is this, and no other is one:

| Field | Value | May be left out |
|---|---|---|
| `kind` | `Status` | no |
| `reason` | `NotFound` | no |
| `details.kind`, `details.name` | the resource and the name that were asked for | no: a 404 of something on the way, or of a path that the server does not know, has none |
| `apiVersion` | `v1` | yes |
| `status` | `Failure` | yes |
| `code` | the number 404 | yes |
| `details.group` | the group of the resource, which is `""` for the PodTemplate | yes |

A field that is there has this value and this type, and `null` is not left out. **Everything else is no answer.** Fields that
are not in the table are not read.

**That there are no pods, or no Jobs, is said by a list**: a response with status 200 that is the whole list, in the form below,
and has no item. A 404 for a list is no answer, whatever its body is.

**Any other answer counts only when it is what was asked for**: an object of the right version and kind, with the right name, in
`tre-run`, and with each field that the controller reads in its form. What goes on into a database, a path or a log is checked before:
a UID is a UUID, a name is one that Kubernetes gives, times and addresses can be read as such. An object with one field of
another form is no answer, so its run is held and the others go on. A time limit in seconds is above 0, and a number of
restarts is not negative. A key that is there twice in one object, at any depth, makes the whole body no answer, because nobody can say
which one counts.

- **The PodTemplate** has one init container, which is `run`, with an image that ends in a digest. Otherwise nothing new
  starts in that pass, and what runs still ends.
- **A list** is followed to its last part, and one part that does not come is no answer for the whole list. So is a list, or any
  answer, with more than 4 MiB in all its parts, with more than 1000 items, or whose 100th part says that there is another one. `tre-run` has room for
  20 Jobs. The pods that have ended count for no quota, so there can be more of these than of Jobs, but not 1000 of one
  execution.
- **`"items": null`** is an empty list only where a list of names is asked for, and only in an answer that is the whole list. Two
  versions of Kubernetes write that. In a list of pods, in one part of a list or with a continuation it is no answer. Neither is
  `null` in place of the answer itself.

- **Each request to Kubernetes goes out once**, on a connection of its own, with 10 seconds for the connection and
  for each wait on it. The next pass asks again, but never for a Job that was asked for.
- **A run whose roles cannot be closed is held**, also after its deadline: nothing is read from it before. Only when
  the TRE database does not answer at all does it end without this. Its roles have expired by then.
- **The evidence is tried again for 30 seconds.** No reading begins after them, and the clock is read before and after each
  pause.
- **The runs take turns.** One that is held does not keep the others from ending. Neither does what keeps new ones from
  starting, such as an audit log without a file: that is logged, and the pass goes on to its last step.
- Past the deadline, what one answer said stays on record when the next one is missing: a Job that was seen has its UID
  there. The detail then says about what there was no answer, so that it does not look as if nothing had been there.
- Exit status, start and end on record are those of the container `run`. The detail names what was wrong, and never a
  value. It is for the operator, and the controller logs the reason only.
- Of an answer of Kubernetes, a log has the status, and the reason if it is one of those that the API names itself.
  Never another text of a server.

**What ran is what was reserved** when all of this holds:

- one pod in all, owned by the Job `run-<execution>`; its UID in the claim and in the collection;
- in both readings of the pod: the same UID and the same addresses, `run` ended with status 0, `collect` runs,
  no container was restarted, and the pod is not being deleted. Otherwise the evidence is thrown away;
- the hash of its spec, without `nodeName`, is `template_sha256`, and so is that of the template in the Job;
- the annotations that are no secret, in the Job and in the pod, are what the controller meant to write. The records
  do not keep the address of the database, so that one is compared with what its name gives now;
- generation, entrypoint and code hash of the claim are those of the reservation and the export;
- as many outputs as the collection says.

**After a crash of the controller:**

| It stopped | Afterwards | What the sweep does |
|---|---|---|
| after `take_in`, before the row was deleted | the same submission returns the same export, and the row is deleted | nothing |
| after `reserve`, or while the Job was being created | the Job is found by its name and the run goes on, or the export fails, with `system` while the data is unchanged | nothing while the export is `running`. Roles without a Job are closed with the export, and dropped later. A Job that comes after that is deleted, and cannot claim |
| after the Job was created, before it claimed | the same: the claim does not need the controller | nothing while the export is `running` |
| while the pod runs | the same | the same |
| after the first answer that there is no Job, before it began to close the roles | the next one looks again, and a Job that is there by then goes on | nothing while the export is `running` |
| in the middle of the close of the reader | the role may still let in, although the program lost its connection. The run goes on, and a program that fails of this ends as `code-failed` | nothing while the export is `running` |
| while finishing, with closed roles | everything is read again, with a new end mark. The pod is still there, or the export fails. Without a collection it fails with `system`, while its deadline has not passed | the same |
| after `finish` or `fail` | the export has its end, and nothing changes it | closes the roles, deletes the Job and the rows in `output` |

A test stops the controller at each request that it sends to a database or to Kubernetes, from the row in
`submission` to the end of the sweep, in four ways: it is killed before the request; an error comes in place of the
request; an error comes in place of the answer; and it loses the lock while it goes on, with another controller that
makes a whole pass in between. In each case there is one reservation, at most one Job and one claim, the export ends
once, and no open role, no Job and no output is left. Which end that is depends on the step, and is written down in the
test: a run that got its Job goes on to its bundle, and one that never got it, or got it too late, ends
with `system`. The same is done with a sweep that has something to do: the export has just ended, and its controller stopped
before it deleted the Job and the outputs. All of this was seen with a stand-in for Kubernetes. In k3s the controller is stopped during the finish only.

**When something else is down,** nothing starts and nothing is released that needs it. Without the
controller, a pod ends at its deadline and its roles expire. A restart of the TRE database [ends the
runs that still need it](#database-roles). Their exports fail, usually with `system` or `code-failed`, or with `evidence` if the outputs had
been collected before. The [table of reasons](#the-controller) has their order. A restart after the evidence and the outputs have been read does
not by itself stop an export from finishing, and it goes to review only if the remaining checks pass. Those that wait start when the
database lets runs in again. Without the Kubernetes API a finished run is held, and fails if its
deadline passes first. Without the airlock's database the page shows an error, and without the hub no
page works, because no login can be checked.

The controller logs ids, states and roles. It never logs code, purpose, SQL, content or a
finding, and exceptions are logged by type only.

## The page

| Request | Who | What |
|---|---|---|
| `GET /` | everyone | leads to `/exports` |
| `GET /exports` | everyone | own exports; for a reviewer also the review list |
| `GET /exports/<id>` | the requester | the state, and the files while the window is open |
| `POST /exports/<id>/files/<number>` | the requester | a download. `deliver` comes first. The number is that of the manifest, from 1 |
| `POST /reviews/<id>` | a reviewer, not the requester | opens a view, and leads to it with 303 |
| `GET /views/<view>` | the reviewer of that view | the bundle and the form |
| `POST /views/<view>/reject` | the reviewer of that view | a rejection: a word, and a reason in their own text |
| `POST /views/<view>/approve` | the reviewer of that view | an approval, with a reason |
| `GET /oauth_callback`, `/healthz`, `/style.css` | everyone | login, probe, layout |

Everything else is 404, also what belongs to somebody else. **No `GET` writes a record**, so neither a prefetch
nor a picture on another page can. A URL has no file name in it, because the Ingress may log URLs. Its log may
also get the query of `/oauth_callback`. That is accepted: the Ingress is the platform's, so this chart cannot
set what it logs, and a code works once, for a short time, and only with the page's own token. The page logs
method, path and status, and never a query, a form or a header.

**Every `POST`** has an `Origin` that is exactly the page's own, and one form in its body, of at most
16 KiB, with each expected field once and no other. A body above 64 KiB, or one that comes in chunks and so does
not say how long it is, is 404 before any of it is read. A `POST` with neither header has an empty body. One field is the form token: an HMAC of
the login token under a random key of the process. A restart of the page makes open forms
invalid. The person comes from the login and the export or view from the path, never from the form.
The login classes also set a cookie `_xsrf`. The page gives nothing for it, because another host
could plant it.

**No script.** Every answer has

- `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self';
  frame-ancestors 'none'; base-uri 'none'`;
- `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`;
- `Referrer-Policy: same-origin`. With `no-referrer`, a browser sends `Origin: null` with
  the page's own forms.

**What the reviewer sees can be turned back into the bytes.** This holds for every text from
outside: purpose, code, SQL, outputs, names and reasons.

- It is text and never markup: no HTML, no Markdown, no link.
- Every character of printable ASCII, the space included, is shown as itself.
- A line feed is shown as `⏎` at the end of its line. So a last line without one, and spaces before
  one, can be seen.
- **Every other character is shown as a marker**: `⟦U+0009⟧` for a tab, `⟦U+000D⟧` for a carriage return,
  and with the letter in front for the Latin letters that the check allows, `⟦ü U+00FC⟧`.
- `⏎`, `⟦` and `⟧` are no ASCII, so when they stand in the text they are shown as markers themselves.
  No text can pose as a marker, and the visible text has exactly one original.
- Each line is an item of a numbered list. The style is `white-space: break-spaces` and
  `overflow-wrap: anywhere` in one fixed-width font without ligatures, with the markers on a
  background of their own. So runs of spaces keep their width, long lines wrap, and nothing is
  folded, shortened or left out.

**The review list** has only exports with a bundle, and only facts about them: id, requester, day,
state, who decided and when, the end of the review or of the window, and the age of the last backup.
Purpose, code, outputs, their names and the texts of reviewers are only inside a view.

**A bundle** has a fixed order:

1. where it stands: state, each decision with reviewer, word, reason and time, the end of the review or
   of the window; the requester's earlier exports, as in the review list;
2. requester, times, purpose, data, and `execution.image`, which is the image that ran and not the chart's;
3. the flags;
4. the whole code, and its hash;
5. every statement in its order, with rows, returned expressions and tables;
6. every output, and its hash;
7. the line "No automated review";
8. the form, with what the state allows: approve and reject while `in review`; after an approval, reject until the
   [window](#states) ends, also before the time of the approval, when it is not open yet; and nothing otherwise. A view that carries a decision has no form. Where a rejection is still possible, it
   has a button that opens a new view.

Parts 2 to 7 are the reviewed part, which the view's hash covers. Parts 1 and 8 change with time and
are not in it.

The form says that the requester sees only the word, and not the reason.

**Views and deliveries are permissions, on record before anything is sent.** They do not prove that
somebody read, or that a file arrived. The other direction holds: nothing was shown or sent without a
record. A file goes out as an attachment of the type `application/octet-stream`, and each delivery has its
own id. A reviewer reads unreleased output in a browser outside the TRE, which is what a review is, and has
no download.

## The review agent, later

Version 1 has no model, and no value, Secret, role, table or network row for one. An agent comes in its
own [unit](#order-of-delivery), together with its contract. That has to keep these rules:

- **Everything it reads was written by the requester**, who may address the model. So its answer is
  untrusted text. It changes no state, flag or order, has no field for a recommendation, and the
  requester never sees it.
- It reads only bundles that are `in review`, writes one result for each, and names the model and the input by
  hash. The person never waits for it, and the view records whether its notes were shown.
- The model runs in this cluster and reaches nothing, and prompts are in no shared log.

## Threat model

This adds to the threat model of the hub. The adversary is still a researcher with a valid
account who runs any code in a session. New is that text of theirs now reaches a person
and a program outside.

| The requester tries to | What stops it | What remains |
|---|---|---|
| send data as the output of a harmless looking program | the check; a person reads code, SQL and output | a reviewer who is deceived |
| write data into the code, or hide it in low digits, order or labels | it needs code that does it, which the reviewer reads | what fits into the code of an approved export |
| add an output that the code did not produce | the writer role's credential reaches only the collector, after the code has ended | nothing known |
| read under another login from inside the run | the evidence has every login from the pod's address, and any but the two of the run fails it | a log that lost a whole connection, see [Whether it is complete](#whether-it-is-complete) |
| help the run from a session, under the run's role | its login has another address, and the export fails | the same |
| feed a run through `NOTIFY`, `application_name` or role settings | `LISTEN` fails the export, and the flag "other source" shows the rest | what a requester chose by hand. They could have typed it into the code |
| let the code run twice and keep the better result | the claim, one Job, one pod UID | nothing known |
| hide a query from the reviewer | [What a run may send](#what-a-run-may-send): what has no plan fails | a fault in the parser |
| signal through state, word and time | fixed words, full hours, the limit on exports | a few bits for each export, and the time a pod runs in the metrics of the platform, which operators read |
| attack the reviewer's browser | no script, escaped text, an origin of its own | a fault in the browser |
| attack the controller or the page through code, output or log | they parse within limits and execute nothing | a fault in Python's `re` or `json` |
| make another person's export fail | refused logins do not count | flooding the audit log beyond the limits of a reading. It is on record under the session's role |
| learn about a person from two releases that differ by one | the page lists the requester's earlier exports | accepted for this version |
| exhaust the database, the nodes or the reviewers | budget, quota, the limit on exports | a session can already stop the database, on record |

**A malicious reviewer** sees unreleased output and can approve what they should not. They cannot approve their
own export, change what was submitted, or act without a record. Together with a requester they can release
whatever passes the check. **A careless reviewer** is helped by the flags and by code that is never folded away.

**What a component can do when an attacker controls it:**

| Component | Can | Cannot |
|---|---|---|
| Page | show and send every record, unreleased outputs included; record views and decisions under any reviewer's name | reach the TRE data; change or remove a record; start code; deliver a file without an approval on record |
| Controller | read the TRE data; read the credentials of current runs in their Jobs; create and delete Jobs in `tre-run`, of the one admitted form; record a false run with false evidence and outputs | decide or deliver; run another image or command; send anything outside. What it forges still goes to a person |
| Backup | read all records | write any of them, but for a false note of a backup |

The controller, the page and the airlock Postgres are therefore inside the trust boundary,
beside the hub, the session image, the nodes, the audit volume and the administrators.

**Accepted risks.** The data custodian has to accept them in writing before real data is
loaded: a deceived or malicious reviewer; data as constants in approved code; a few bits
with each export; differencing between releases; the trust in a log without gaps; the loss of the
newest records in a disaster; unreleased outputs kept in the records; and the screen, as before.

## Changes to the hub

The unit that needs a change makes it, in the chart and in `docs/tre-hub.md`:

- **Session roles** are also members of `tre_submitter`. The broker's `drop()` revokes that
  membership beside `tre_reader`. "Read-only by grants" gets this one exception, and live
  test 6 expects one table that a session can insert into and not read.
- **The hub** has a second OAuth service, and researchers get one more scope.
- **The database bootstrap** creates the schema `airlock` with the tables, functions and roles of this page,
  seals a closed load, and its own fixture where there was no other data, and sets the login of `tre_owner`, as
  under [The data](#the-data).
  `roles.sql` no longer gives that login by itself.
- **With the airlock off**, the bootstrap takes the login of `tre_airlock` and the membership of
  `tre_submitter` from every session role, closes and drops every run role, and empties
  `submission`, `claim`, `collection` and `output`. `tre_owner` has its login as today. If the schema is
  there, an open generation is there too, so a later turning on needs a load to be closed.
- **The Network table** gets the peers [above](#network).
- **Load data** in `docs/tre-hub.md` gets the commands under [Load data](#load-data).
- **"Durable, access-controlled evidence storage arrives with the airlock"** becomes: the
  evidence of every run that was collected is in the airlock's records. The log of sessions stays on
  the audit volume.
- **CLAUDE.md** names this page as part of the contract of `charts/tre`. The rule on the log pipeline names all
  pods of both new namespaces.

## Values and secrets

```yaml
airlock:
  enabled: false
  drain: false            # true: no new work, and running work is ended
  domain: ""              # charts/apps: tre.domain with tre-airlock as its first label
  reviewers: []           # at least one, each also in allowedUsers
  dataSize: 20Gi
  backupSize: 80Gi
  run:
    maxSeconds: 3600
    resources:
      requests: { cpu: "1", memory: 4Gi }
      limits: { cpu: "4", memory: 16Gi, ephemeral-storage: 10Gi }
```

`charts/apps` passes exactly these on, and never a secret. It refuses a value under `run` that has another form than
[Limits](#limits) says before anything of it is in the Application, and a `null` in place of `run`, `maxSeconds`,
`resources`, `limits` or a limit. A request that is `null` has the value of the limit. One that is not named keeps
its default, and `ephemeral-storage`, which has none, has the value of the limit.

| Key in the SOPS file | Secret and key | Unit |
|---|---|---|
| `airlockControllerPassword`, `airlockWebPassword`, `airlockBackupPassword` | `controller-password`, `web-password`, `backup-password` in `tre-airlock/tre-airlock-secrets` | 2 |
| `postgresAirlockPassword` | `postgres-airlock-password` in `tre-data/tre-data-secrets` and `tre-airlock/tre-airlock-secrets` | 3 |
| `airlockApiToken` | `airlock-api-token` in `tre/tre-secrets` and `tre-airlock/tre-airlock-secrets` | 6 |

- **A value or a secret appears in the chart, and in its guards, with the
  [unit](#order-of-delivery) that first uses it.**
- The rules of the other secrets apply: at least 32 characters, no space or line break,
  either `useSecretsFile` or `useExistingSecrets`, and the existing `sops-guard.yml`.
- **Each pod checks the keys that it uses before it starts**, in both modes, as the hub's `read_secrets` and the
  database bootstrap do. The chart can check only the SOPS values: a render sees nothing of a Secret that exists
  already.
- Each pod gets only the keys that it uses. Nobody may create a pod in `tre-airlock`, so
  no one can mount the others. `tre-run` has no Secret.

## Guards

`charts/tre` always refuses an entry of `allowedUsers` or `reviewers` that is no text, is empty, or has anything but
printable ASCII characters without a space, and `charts/apps` does so before anything of it is in the Application.
`charts/tre` also refuses a name that is twice in one list. A message has the name of the list and the number of the
entry, counted from 1, and nothing of the entry itself.

With `airlock.enabled`, `charts/tre` refuses to render when:

- `reviewers` is empty, or has a name that is not in `allowedUsers`;
- `dataClassification` is not `synthetic-and-open-only`;
- `domain` is missing or no lower-case host name, or equals `existingHubHost`; or it is no sibling of the hub's
  `domain`: without the first label of each, the two are not equal, or the first labels are;
- `drain` or `enabled` is not a boolean;
- `run.maxSeconds` is not a whole number from 60 to 14400; one of the three limits of
  `run.resources` is missing; a quantity has another form than [Limits](#limits) says, or is zero; a request is
  above its limit, also the default request above a limit that was lowered alone;
- `dataSize` is below 20Gi, or `backupSize` below four times `dataSize`;
- a secret in the SOPS file is missing or weak;
- Kubernetes is older than 1.30, the first version with ValidatingAdmissionPolicy in its stable API. An offline
  render compares `.Capabilities.KubeVersion`.

**A key under `airlock` that this page does not list is refused**, with the airlock on or
off. Each rule also holds when Helm skips the schema of the values. All guards of the hub
stay, and the locked digest of `jupyterhub.*` does not change.

Outside `charts/tre`, and in place before the airlock is turned on:

- `charts/argo` lists `tre-airlock` and `tre-run` as destinations of `workloads`, and allows
  that project the kinds `ValidatingAdmissionPolicy` and
  `ValidatingAdmissionPolicyBinding`.
- `charts/monitoring` drops the logs of every pod and all events of both namespaces, in its two Alloy rules
  for the TRE, and `live_check.py` compares with the new text. These rules do not depend on `airlock.enabled`.

## Tests

**Unit tests** render the chart and run the pure parts:

- Every guard, and the hosts `review.other.example` and `review.extra.lab.example` beside the hub
  `tre.lab.example`. Every program that reads a secret, with a weak and a missing one.
- Every row of the Network table against the rendered policies, both ways, and no policy besides. Security
  context, image, mounts and variables of every pod. The Role, word for word. No Secret and no claim in
  `tre-run`. The quota of zero while draining. Nothing rendered while the airlock is off. The rendered `apps`
  without a secret.
- The PodTemplate and both policies; neither text of a command has the form `$(NAME)`.
- The check, against [every case](tre-airlock-check-cases.md).
- The evidence parser: one case for each rule under [Evidence](#evidence), and a statement with a line that
  looks like a record.
- The page: **each text comes back from what is visible**, for spaces and blank lines everywhere, line ends of
  both kinds, controls, bidirectional marks, combining characters, markup and markers. Each path for each kind
  of user. Each rule for a `POST`, and an expired login. No query, form or header in the log.

**Docker integration tests**, beside `verify_postgres.py` and `verify_hub.py`. Each starts from the volumes that
the previous unit left, with the airlock on, and uses the grants of the chart. A suite grows with the units, see
[Order of delivery](#order-of-delivery):

- `verify_airlock_tre_db.py`: the grants of every role in this page and nothing beyond them; the budget and its
  two conditions. **Loads:** a writer that is held open over the close, a login that is still starting, a late,
  a repeated and an empty close, a second open, a restart in the middle, the first generation with and without
  the fixture and with data from before, a claim before the seal, and beside an open in both orders. **A second
  launcher** whose login waits while the role is closed, its rows are swept and the role is dropped.
  **Two controllers** that close and drop the same roles at once; one without the lock, or without the records,
  which keeps the deadlines and sweeps nothing; a handoff before the former holder has a connection to the TRE
  database, in the middle of a sweep, before the intake and just after a proof of the lock; a role that somebody
  holds, also until just before the 3 seconds are over; a reaper whose connection ends between two looks, and one
  whose read hangs.
  **Evidence**, against the real log: every supported and refused statement, a rotation, a first file that is
  gone, a cut line, a crash and a restart of the server, 100 MB of foreign traffic, 1000 refused logins by
  another session, and no copy of a statement in the log after ten readings.
- `verify_airlock_records.py`: every state; every refusal in [Operations](#operations); **each pair of
  `reserve`, `finish`, `fail`, `approve`, `reject`, `deliver` and `recover` with two connections, in both orders
  of commit**, and a `fail` for a waiting export behind a `reserve`; both sides of the start and of the end of a window;
  [every route](#what-the-requester-sees) of the requester just before, at and after a cutoff, also for a review
  that ends by itself; no role can write a table. **Backup and recovery:** two backups started together; a dump
  that was cut in half gets no name and no note; a volume without room keeps the last two; a restored dump gives
  the same manifests, refuses all until `recover`, and delivers nothing before a new backup; a restored note, a
  backup during a recovery, and a repeated `recover` do not count.
- `verify_airlock_job.py`, with k3s in one container, on the oldest and the newest supported version: the Job as
  written is admitted; each field that is changed, added or left out is refused, in a Job and in a pod created
  directly; a quota of zero refuses even the pod as written; the spec of the running pod gives the hash of the
  template; the hash of code with `$(PGPASSWORD)`, `$$(`, quotes and no last line feed; an empty log after a
  write to `/proc/1/fd/1`; every case of the collector; a second start of `run` and of `collect`.
- `verify_airlock_controller.py`: one export from submission to bundle; every line of the tables of
  [reasons and crashes](#the-controller), and each outage there; a load that opens while the Job waits; a
  collector that has ended while the API still says that it runs; a lost answer to the create, with and without
  a Job, and to `finish`; **a proof of the lock that fails after `reserve`**, before the roles and before the Job:
  the next holder ends the export with `system`, or with `data-changed` after a load was opened, and no role or Job
  comes later; **a request for the Job that is delayed after the last proof**, until the next holder has ended the
  export: the Job may come, no claim succeeds, and the sweep deletes it; **a Job that arrives after it was not
  found**, before and after the roles are closed for that; a pause before and after the collector's
  `COMMIT`; the code of another export with its own right hash; a PodTemplate that changes between reservation
  and create.
- `verify_airlock_page.py`, in Chromium and Firefox: hub, page and database. The login on another host and back,
  a callback that is used twice, a logout, a reviewer who is removed while a view is open; view, decision,
  download and each refusal; a bundle that is opened after the chart got another image; a lost reply to a
  decision and to a delivery.

### Live tests

Against a deployed airlock with synthetic data, as three logged-in people: a researcher and two reviewers.
**Tests 18 and 19 void approvals and end runs, so they are done only on an installation of its own whose state
is synthetic and disposable, and before anybody else has access.** Before unit 6, results are read from the
database, and what a test says about the page waits for that unit. The parts that need no browser extend
`live_check.py`.

1. A counts-by-year program goes from `psql` in a session to a file on the researcher's
   computer. The hash of the file is the one that the reviewer saw.
2. From `desktop`: the page, the controller, the airlock Postgres and a running run pod are
   unreachable, by address and by name.
3. From `desktop`: the session's role inserts into `airlock.submission` and can do nothing else in the
   schema, also not by becoming another role. After the budget is used up with undone inserts the next one
   fails, and works again within two minutes.
4. From a run: no connection to the internet, cloud metadata, the Kubernetes API, the hub, the airlock
   Postgres, the page, a session or another run, and no name resolves. The same probe reaches the TRE
   database.
5. **The addresses.** The audit log shows the run with the reader role of its execution and exactly the address in
   the pod's `status.podIPs`, and a session with its own, also when both pods are on one node and when
   the database is on another. If this fails, the evidence has no foundation and unit 4c does
   not go on.
6. Three programs fail with `evidence`: one logs in with the credential of a live session, which the
   tester put into its code; one with that of another run, which fails too; one sets a password for its
   role, with which `desktop` then logs in. Fifty wrong passwords from `desktop` change nothing.
7. A run prints rows, writes to `/proc/1/fd/1` and to the termination message, and fails a
   statement whose error has a value. The log store has nothing from `tre-run` or
   `tre-airlock`, neither logs nor events. The Ingress log has no name of a file.
8. Outputs with a count of 3, a column `person_id`, a full date, a zero-width character, a
   link, a pipe and a file `x-<number>.txt` each fail with the listed reason. None reaches the reviewer.
9. A program with rows as constants passes the check, the page shows the code whole, and the
   flags "long constant" and "value in the code" are raised.
10. The researcher sees no hash, output, name, size, exit status or time before the approval,
    on any path. An export is 404 until the next full hour, also when it was decided before, and
    a failure shows only after the next full hour.
11. A person who is no reviewer gets 404 for a review, and the reviewer for their own export. A decision without
    the page's `Origin`, without the form token, with the view of the second reviewer or after the login was
    revoked is refused. A page on another host of the domain cannot open a view.
12. A reviewer, on the pages of a requester, gets 404 for an approved export, and a page on another host cannot
    cause a delivery. After a rejection of an approved export the next download fails, also while the backup is
    suspended.
13. The SQL on the page is that of the audit volume for this execution, statement for
    statement, compared by an operator.
14. With the controller's service account: a Job in `tre-run` whose template has another
    image, command, mount or label is refused, and so are a Job in any other namespace,
    reading a Secret or a log, and `exec`. A right can be for one name only, so it is asked for by the name of each
    Secret and each pod there is.
15. The controller is deleted during a run, and once more during the finish: there is one claim and one
    Job. The run pod is deleted by an operator, and the node of another is drained: both exports fail,
    and neither program starts a second time.
16. A program that runs too long ends with `time-limit`, its role cannot log in, and its last
    statement has ended within two minutes.
17. A load is opened during a run: the export fails with `data-changed`. Until the load is sealed
    nothing starts, and afterwards `tre_owner` cannot log in. What waited runs then. The restart that seals it ends both sessions.
18. The newest backup, restored as under [Restore](#restore): same manifests, no delivery before
    `recover` and a new backup, and none of an old approval ever.
19. [Turn off](#turn-off) during a run: no pod is left before the policies of the run go, and a pod started by
    hand in `tre-run`, equal to the template, is refused while it drains and after the last sync. Turned on
    again soon, the page stays away until a new backup was made.
20. The certificate of the page is issued while its namespace enforces `restricted`.

### Before real data

The guard on `dataClassification` is removed by a pull request of its own, which nobody
merges before all of this holds:

- all live tests passed on the versions and the configuration that are deployed, tests 18 and 19 on a disposable
  installation with the same, and their record is linked;
- the custodian has accepted the [accepted risks](#threat-model) in writing;
- the four points below are confirmed;
- backups are copied off the cluster, and one was restored;
- traffic between nodes is encrypted, because the page and the hub speak HTTP inside the
  cluster;
- the login has the dedicated identity provider that the hub's contract asks for.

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

One pull request each. The rule: **nothing becomes reachable before its guard exists, and no value, secret,
quota, network peer or test exists before the unit that first uses it.** Suites and live tests are cumulative: a
unit runs what the units before it brought, and adds what its row names. `airlock.enabled` can stay off in any
unit. With it on, moving from one unit to the next is a sync: the bootstraps bring new tables and grants to the
existing volumes when their pods restart, before any client connects.

**The sync to unit 7 restarts two pods: the airlock Postgres and the page.** Choose a time without reviews. Until both are back, the
page may not answer at all, or with 503. **Its restart ends every login on the page**: a link then leads to the login, and a form that was open before
is refused with 403, and nothing of it is kept. Everybody opens `/exports` and logs in again. A reviewer opens the export from the review list again, which
makes a new view, and fills the form in there. A requester opens their export again, and downloads from there. When an answer did not come, look first
at what the page says of the export: the decision can be on record. The hub goes on.

**The same version brings the [cleanup of the shared catalogs](tre-hub.md#what-a-session-can-write-to-the-data-volume), so its sync
restarts the TRE database and the controller too.** That ends all research sessions, and every run that still needs the database. So choose a time without sessions,
and tell the researchers [what it costs](tre-hub.md#what-a-restart-costs-a-researcher). Exports that wait start after it.

| Unit | Brings | Verified by | After it |
|---|---|---|---|
| 1. Frame | `enabled`; both namespaces with default deny; the quota of `tre-run` at zero; `charts/apps`, `charts/argo`, `charts/monitoring`, CLAUDE.md; what stays when it is turned off | unit tests; in k3s, a Job and a pod are refused; default deny, and what stays after turning off | two sealed, empty namespaces |
| 2. Records | `dataSize`, `backupSize`; airlock Postgres, tables, all functions, backup; the three passwords. No login role has `EXECUTE` on anything but `note_backup` | `verify_airlock_records.py`, on SQL fixtures, with grants that the test makes; the shipped ones by themselves | a database that nobody uses, and its backups |
| 3. Submission | `drain`; `submission`, `reset_budget`, the change of the broker; the controller with intake only; its password for the TRE database, its network rows, its grants on `take_in` and `fail` | `verify_airlock_tre_db.py`: `submission`, the budget, the broker, intake and their grants; `verify_postgres.py`; live test 3 | exports wait as `submitted` |
| 4a. Run: database | run roles, `claim`, `collection`, `output`, generations of the data, `run_log`, the parser, the reaper, the sweep of rows and roles | `verify_airlock_tre_db.py`: the rest, with rows made by the test for the sweep | no Job exists yet |
| 4b. Run: template | `run.*`; PodTemplate, both admission policies, network policy `run`, launcher, collector. The quota stays at zero | unit tests; `verify_airlock_job.py`, with its own quota, a database of fixtures and a Role that the test makes | nothing can start |
| 4c. Run: execution | the controller's Role, the quota with its totals, the grant on `reserve`, starting, finishing and the sweep of Jobs | `verify_airlock_controller.py`: real failures, crashes, outages, a proof of the lock that fails after `reserve`, a request for the Job that is delayed after the last proof, and `system` in place of a check. `verify_airlock_job.py` with the shipped Role. Live tests 4 to 7, 14 to 17, 19, what they say about the page excepted | programs run. A run that fails has its real reason. One that would go on to the check ends with `system` |
| 5. Check and bundle | check and its cases, the grant on `finish` | unit tests; `verify_airlock_controller.py`: a bundle on record, and a lost reply to `finish`; live test 8 | exports wait `in review` |
| 6. Review | `domain`, `reviewers`; the hub's service and its token, the page, flags, lists and views, grants on `own_exports`, `open_view` and `reject` | `verify_airlock_page.py`: login, visibility, views, a rejection and its lost reply, and that approval and download are refused; `verify_hub.py`; live tests 2, 4, 7, 9 to 11, 13, 20, with the second reviewer | exports can be rejected, and nothing can be approved |
| 7. Release | approval and download, with the grants on `approve` and `deliver` | `verify_airlock_page.py`: approval, download and their lost replies, the cutoff with an approved export; live tests 1, 12, 18, and 19 again with an approved export | the airlock works |
| 8. Agent, optional | the agent, its table, values, secret, policy and role | tests with a stub that lies, never ends or never answers | notes of a model |
| 9. Real data | the guard on the classification, the status of this page | [Before real data](#before-real-data) | the custodian decides |

- **No file can leave before unit 7.** Two things cross the border from unit 6 on, on purpose and with all
  their rules: a reviewer sees unreleased output, and the requester sees state and word.
- Approval and delivery come together, so no approval from a test waits for downloads to begin.

## Operating

The commands use two functions:

```bash
tre_psql() { kubectl -n tre-data exec tre-postgres-0 -c postgres -- psql -U postgres -d tre "$@"; }
airlock_psql() { kubectl -n tre-airlock exec airlock-postgres-0 -c postgres -- psql -U postgres -d airlock "$@"; }
```

### Turn on

The steps are the same for the first and for each later time. **Values reach `tre` only through `apps`, so sync
that first.**

1. Sync `argo` and `monitoring`, and check that both exclusions are live, as for the hub.
2. Add the DNS record of the page. Set `tre.airlock` with its values, `enabled: true` **and `drain: true`**.
   With `tre.useSecretsFile`, add the secrets to the SOPS file and sync `apps`. With `tre.useExistingSecrets`,
   go as in step 6 of the [hub's guide](tre-hub.md#enable-the-hub):

   ```bash
   # appAutoSync.tre: false is set together with tre.airlock
   argocd app sync apps
   argocd app sync tre --resource :Namespace:tre-airlock --resource :Namespace:tre-run
   # create tre-airlock/tre-airlock-secrets, add the new keys to the two Secrets of the hub,
   # remove appAutoSync.tre and sync apps
   ```

3. Sync `tre`. **The hub and the TRE database restart**, so choose a time without sessions. The restart
   [ends them all](tre-hub.md#what-a-restart-costs-a-researcher), and so does the one in step 4.
   ArgoCD applies the airlock in the same waves as the hub: namespaces first, then network policies, the quota,
   the PodTemplate and the admission policies, then Secrets, ConfigMaps, RBAC and the internal TLS certificate,
   then the always-running workloads with `airlock-postgres-data`, and last the page's Issuer, Certificate and
   Ingress together with the backup CronJob and its volume claim `airlock-backup`. On a StorageClass with
   `volumeBindingMode: WaitForFirstConsumer`, a new `airlock-backup` claim can be `Pending` until the first
   scheduled or manual backup triggers binding. When the last wave applies cleanly, the sync finishes without
   waiting for the claim, while the Application can show as `Progressing` until it binds and the page's
   certificate is issued independently.

   If ArgoCD creates `airlock-backup` and the API server rejects another object of the last wave, such as
   `CronJob/airlock-backup`, the sync operation stays `Running` while waiting for `airlock-backup` to become
   healthy and does not retry by itself. `argocd app get tre --show-operation` shows `Phase: Running` with the
   claim waiting and the rejected object carrying the API server's error in the `MESSAGE` column. Correct the
   cause of that rejection, then run `argocd app terminate-op tre`, wait until
   `argocd app get tre --show-operation` no longer shows a running operation, and run `argocd app sync tre`.
   If the CronJob already exists, you can instead make the first backup by hand as in step 5 so the claim binds.
   Do not set `drain: false` until step 5 has succeeded.
4. If a load is open, close it, see [Load data](#load-data). A test fixture that this start created is sealed
   already only if there was no other table or view in `cdm` and `vocab` and no load was open. Until the newest
   generation is sealed, no export starts. If the data may have changed since an older seal, open and close a
   new load, see [The data](#the-data).
5. Make a new backup, also when there are older ones. It ends well only after its note is on record:

   ```bash
   job=airlock-backup-$(date +%s)
   kubectl -n tre-airlock create job --from=cronjob/airlock-backup "$job" &&
   kubectl -n tre-airlock wait --for=condition=complete --timeout=30m "job/$job"
   ```

6. Only when that has succeeded, set `drain: false` and sync `apps` and `tre`. The page and the runs start.
7. Run the [live tests](#live-tests), 18 and 19 on a disposable installation only. Then researchers start a new
   session, which has the right to submit.

### Turn off

A pod that still runs must never lose its policies. So there are two steps:

1. Set `airlock.drain: true`, and sync `apps` and `tre`. The quota of `tre-run` goes to zero first, so no new
   pod is admitted. One that waited for a node can still start and claim until its roles are closed. The page
   has no pod, and the backup goes on. The controller restarts, takes nothing in, ends every run with `system`,
   closes the roles and deletes the Jobs. **The airlock is drained when this prints `DRAINED`**, and not before.
   A command that fails prints it neither:

   ```bash
   ( set -eu
     kubectl -n tre-airlock rollout status deployment/airlock-controller --timeout=5m
     quota=$(kubectl -n tre-run get quota tre-run -o jsonpath='{.spec.hard.pods} {.spec.hard.count/jobs\.batch} {.status.hard.pods} {.status.hard.count/jobs\.batch}')
     left=$(kubectl -n tre-airlock get pods -l app=airlock-web -o name && kubectl -n tre-run get jobs,pods -o name &&
       tre_psql -Atc "SELECT rolname FROM pg_roles WHERE rolname ~ '^tre_[rw]_' AND (rolcanlogin
         OR EXISTS (SELECT FROM pg_stat_activity WHERE usename = rolname))" &&
       airlock_psql -Atc "SELECT id FROM airlock.export_state WHERE state = 'running'")
     echo "quota: $quota; left: $left"
     [ "$quota" = "0 0 0 0" ] && [ -z "$left" ] && echo DRAINED )
   ```

2. Set `airlock.enabled: false` and `airlock.drain: false`, and sync `apps` and `tre`.

| Goes | Stays, with `Prune=false,Delete=false` |
|---|---|
| controller, page, backup, airlock Postgres, Ingress, Secrets of the chart | both namespaces |
| the policies that open a path | `default-deny` in both |
| the controller's Role and service account | the quota at zero, both admission policies, their bindings and the PodTemplate |
| logins and grants of the airlock in the TRE database | the volumes for records and backups |

The exclusions in `charts/monitoring` always stay. **Skipping the first step is not supported**: what is no
longer rendered keeps its last state, so the quota would still admit pods. Whoever did it sets `enabled` and
`drain` to true, waits for `DRAINED`, and goes on with step 2.

**What was waiting:** a submission that was not taken in is deleted with the second step. An export on record
stays, and its times go on. When the airlock is on again, see [Turn on](#turn-on), one that waited for a run
gets it, one in review can be decided, and an approval whose window is open is good again. What stays may be
deleted by hand once `tre-run` is empty, and the records only when nobody needs them.

Two things about deleting by hand:

- **While a pod or a Job is left in `tre-run`, neither the PodTemplate nor the namespace may go.** Without the
  template the policies refuse every update, and to remove a finalizer is one. `tre-run-pods` then keeps a pod that
  has the finalizer of the Job controller. `tre-run-jobs` keeps a Job that is being deleted and has the finalizer
  `foregroundDeletion` or `orphan`. So the namespace stays as well. What has no finalizer goes, because the policies
  do not look at a DELETE. **To write the template again helps**, but not once `tre-run` is being deleted: then
  nothing can be created in it. What helps there is to delete the binding that is in the way, `tre-run-pods` for a
  pod and `tre-run-jobs` for a Job.
- **When both policies or both bindings were deleted, restart every API server before the quota is raised again.**
  This is what 1.30.14 and 1.37.4 did, and no promise of Kubernetes: the API server went on comparing with the
  PodTemplate from before the deletion. Two minutes later it still refused each run of a changed template, and
  admitted the old form. While the spec of the template and its label `app` are the same, nothing shows. After a
  restart of the API server both versions followed the template again. When the template had been deleted as well,
  1.30.14 found none until the restart, and refused every run. When only one of the two bindings was deleted, both
  versions went on following the template. Tried on clusters with one API server, and with no other policy that has a
  PodTemplate as its parameter. Not tried: other versions and a longer wait.

**In both cases the quota stays at zero until the template, both policies and both bindings are back and work
again.** They do when a dry run, `kubectl create --dry-run=server`, of the Job of a run is refused by the quota only,
and one with another spec by `tre-run-jobs`. A dry run of a Job makes no pod, so the same pair is needed for a pod,
by someone who may create pods there: the pod of a run is refused by the quota only, and one with another spec by
`tre-run-pods`. The comparison is kept by each API server, so every one of them is asked.

### Load data

Announce it: the database restarts, which [ends all research sessions](tre-hub.md#what-a-restart-costs-a-researcher) and all
runs that still need it. With the airlock on, a load as
in the hub's guide has one command before it and two after it. A load can be open already, as after the first
turning on. Then the first command prints its number, and the second one is left out:

```bash
tre_psql -Atc "SELECT generation FROM airlock.dataset WHERE sealed_at IS NULL AND dataset IS NULL"
tre_psql -Atc "SELECT airlock.open_load()"      # prints the number of a new load
# the load job, as in the hub's guide. Without it, if the data that is there is what you name
tre_psql -c "SELECT airlock.close_load(<number>, '<dataset>', '<version>', '<vocabulary version>')"
kubectl -n tre-data rollout restart statefulset/tre-postgres
kubectl -n tre-data rollout status statefulset/tre-postgres
tre_psql -c "SELECT * FROM airlock.dataset ORDER BY generation DESC LIMIT 1"   # sealed_at is set
```

Until the last line shows `sealed_at`, no export starts. A run that was going on when the load was
opened fails. If the names were wrong, open and close a load again. The database gives the
numbers, and a refused call uses one up.

### An export that failed

The page tells the requester the reason. `airlock.failure.detail` has the operator's side of
it, `airlock.check_result.findings` each finding, and `airlock.result.log` the evidence. All
three are as sensitive as the data.

### Restore

1. Turn ArgoCD's automatic sync of `tre` off, scale the controller and the page to 0, and suspend the backup. From
   here on, start no backup by hand. A Job that runs goes on, and a Job can wait to try again with no active
   pod, so go on only when both lists come without an error, every Job in the first is
   `Complete` or `Failed`, and the second is empty:

   ```bash
   kubectl -n tre-airlock get jobs -l app=airlock-backup
   kubectl -n tre-airlock get pods -l app=airlock-backup --field-selector=status.phase!=Succeeded,status.phase!=Failed
   ```

   A Job that is neither must be deleted, or waited for. Otherwise it can back up the empty database of step 2
   and leave that as the newest verified dump.

2. Stop the airlock Postgres. On the data volume, rename the old directory instead of deleting it, or take a new
   volume if it has no room for both. Start the airlock Postgres. The bootstrap creates a new cluster with roles
   and an empty schema.
3. Start a pod that mounts the backup volume read-only. Check that the SHA-256 of the dump is the one
   in its name.
4. As `postgres`: `airlock_psql -c "DROP SCHEMA airlock CASCADE"`. Then stream the dump. Nothing is
   stored on the way:

   ```bash
   set -o pipefail  # without it, a source that fails after the receiver ended well looks like success
   kubectl -n tre-airlock exec <pod> -- cat <dump> |
     kubectl -n tre-airlock exec -i airlock-postgres-0 -c postgres -- \
       pg_restore -U postgres -d airlock --exit-on-error
   ```

5. Restart the airlock Postgres, so that its bootstrap brings schema and grants to the state of the chart.
   Compare the number of exports and the newest records with what is known, and write down the gap: deliveries
   after the dump have no record.
6. Read the newest generation and go on from it. Without this nothing works:

   ```bash
   airlock_psql -c "SELECT * FROM airlock.generation ORDER BY id"
   airlock_psql -c "SELECT airlock.recover(<newest id>, '<what happened>')"
   ```

7. Resume the backup and make a new one, as in step 5 of [Turn on](#turn-on).
8. When it has succeeded, start the controller and the page, and turn the automatic sync on again.

### Change a secret

With `tre.useSecretsFile`, a sync restarts what uses it. With `tre.useExistingSecrets`:

```bash
kubectl -n tre-airlock rollout restart statefulset/airlock-postgres \
  deployment/airlock-controller deployment/airlock-web
kubectl -n tre-data rollout restart statefulset/tre-postgres  # postgres-airlock-password
```

The restart of the TRE database [ends all research sessions](tre-hub.md#what-a-restart-costs-a-researcher) and all runs that still need it.
The hub restarts itself for `airlock-api-token`. The next backup reads its new password.

### Size the volumes

Estimates: an export usually takes a few hundred kilobytes, and at most about 10 MB. Ten people with 10 of the
largest a day fill 20 GiB in about three weeks. The backup volume holds two dumps, room for the next one and
some more, so it is four times the data volume. Enlarge both before 80 %:

```bash
kubectl -n tre-airlock exec airlock-postgres-0 -c postgres -- df -h /var/lib/postgresql/data
kubectl -n tre-airlock logs -l app=airlock-backup --tail=5   # each run ends with the space that is left
```

## Notes for implementers

This section is normative. It has what the reviews of this contract found easy to get wrong, by the
[unit](#order-of-delivery) that has to get it right. The design was tried with a prototype. Where that was laxer
than this contract, the note says so, and the contract holds.

**Unit 2. Records**

- The manifest must name each of its columns. The prototype takes whole rows (`to_jsonb`), so a column that a
  later version adds would make every older bundle disagree with its text.
- Each function that is about an export must refuse a null id. The prototype skips lock and state for it.
- `finish` must refuse an empty list of addresses, a null in it, and an empty log. The prototype takes them.
- Each function must take the time once, after its lock, and use it for what it allows and for the row that it
  writes. Windows are half-open, 720 and 336 hours long. `first_delivery` is the smallest `delivery.at`. The
  tests must have a transaction that waits across a deadline, and two recoveries around one.
- `own_exports` must use `clock_timestamp()`, and one cutoff for the whole request, also when `deliver` waits
  for a lock across the full hour.
- The age of a backup must be tested as `now - 6 hours < begun <= now`, so that a start in the future cannot
  count. A clock of the database that goes back can make an older dump count again.
- The start of a dump must be sent as a timestamp with its offset, `+00`, whatever the zone of the session.
- After the rename the directory of the dumps must be synced, before the note.
- The Jobs and pods of the backup must carry `app: airlock-backup`, also when an operator starts them.
- A restore must fail when either side of its pipe fails, and must begin again with an empty schema.
- The bootstrap must bring a restored schema and its grants to the state of the chart before any client
  connects, because a dump from before an upgrade brings the old functions back.

**Unit 3. Submission**

- After a recovery the same submission can be in the dump and in the TRE database. Intake must look for its id
  among all exports first, `void` ones included. Only a row that is not on record becomes a new export.
- The controller must look at the current list again before it reserves, and fail the export of a removed person
  with `system`, also after a time in which the airlock was off. An export that is reserved already goes on: for
  this rule, the reservation is the start.

**Unit 4a. Run: database and evidence**

- The hub's `cancel_overdue`, `end_sessions.sql` and `refuse_to_sessions` select `tre_s_`. They must cover
  `tre_r_` and `tre_w_` too, with a test that has an overdue run beside a live session.
- `U&` must be looked for in the raw text, before literals are removed. The prototype of the second revision
  looked only outside of them, and `E'\''` hid it.
- The parser must require exactly one writer connection, also with a row in `collection`, and must refuse a
  connection of the reader that comes before the claim and is empty. The prototype accepts both.
- Statements and plans must be matched within each connection, and then listed by their place in the log. The
  prototype lists one connection after the other.
- `pg_current_logfile()` gives a path. The reservation must keep its last part only. The last file must be
  chosen among names of audit files, or another file in the directory makes a good reading fail.
- The rule for `SET` is about the statement. It must match the whole name of the setting. A `SELECT` that calls
  `set_config` is a query, has a plan and passes, and changes nothing that the evidence rests on.
- The words of the flags must be matched without regard to case, as [Flags](#flags) says. A function in `FROM` for which the plan has no name must be
  shown as unknown and raise "other source". The prototype sees only nodes with a name.
- The parser must have a version. A later one must give the same list for older evidence, or keep the older
  parser for it.
- Evidence of a failed run is kept only as far as it was read and is certainly of this pod. The detail must say
  why bytes are missing, for example more than 4 MiB or a pod that is gone.

**Unit 4b. Run: template**

- Both containers must get `TRE_POD_UID` from `metadata.uid`, and name database, port, `sslmode` and
  `channel_binding` themselves. `dnsPolicy: None` must have a nameserver, which may be `127.0.0.1`.
- The hash of the pod's spec does not cover annotations. The controller must also compare the Job's template,
  and the annotations that are no secret, with what it meant to create.

**Unit 4c. Run: execution**

- The claim must be looked up by the name of the reader role and the collection by that of the writer role. The
  addresses that are compared must be those that the reading of the log got.
- If the first reading of the pod finds none, or `collect` ended, the log must not be read for it.
- A change of the permitted class restarts the TRE database. Runs that are reserved then must fail, and the
  controller must read the class again before each reservation. It must also see that the database lets runs in, which
  it does not during the cleanup with which each start begins.
- When the reply to `finish` or `fail` is lost, the controller must read the result again before it cleans up.
  If the export is still `running`, it goes on from the inputs that are still there.
- The API server writes `"items": null` for an empty list of which only the metadata was asked for (seen with 1.30.14
  and 1.37.4). That is no Job, and not an error. Anywhere else a `null` is no answer.
- An execution whose reader role is closed before its deadline, and which collected nothing, was ended by a controller or by the database.
  Its reason is `system`, and never `code-failed`, `time-limit` or `data-changed`. From the deadline on, a closed role says nothing.
- The sweep deletes every Job in `tre-run` that belongs to no `running` execution, whatever its name is. It lists the
  Jobs before it reads the records, so a Job of a later reservation is not in its list.

**Unit 5. Check**

- Every exception in the check must become a `form` finding. The prototype catches only its own.

**Unit 6. Review**

- `cache_max_age = 0` of `HubOAuth` means forever. Every protected request must ask with `use_cache=False`.
- The callback of the hub's classes leads to `/` when the state is gone and the browser is logged in. The page
  must answer 403 then. The callback's URL must be the registered one, and the cookie of the state must be for
  this host only.
- The path after a login must be a local `GET` path of the page. Forms must be read from the body only. The
  tests must have a cookie that a sibling planted, a field twice in body and query, a callback that is used
  again after a logout, and both logs, of answers and of errors.
- The reviewed part must have, for each file, number, name, whole text and hash, and the entrypoint: two files
  can have the same bytes. The hash in the view must be compared with the manifest computed anew. The tests must
  open a new view from one that carries an approval.
- The text must stay readable without the style sheet: the markup must keep spaces by itself, and the end of a
  last line without a line feed must have a visible mark. The browser tests must include a style sheet that does
  not load.
- After a decision without a reply the page must wait for the lock on the export, and then look in a new
  statement for a decision with this view. Another reviewer may have decided the same.
- A reason must be trimmed before its length is checked.

**Unit 7. Release**

- An id that does not exist, and a file of somebody else, must be 404 also while no backup is recent. Only after
  owner, visibility, window and file were checked may the page say that a download has to wait.
- The page must hold the whole file until the delivery is committed, and only then send it.

## Decisions made here

The owner decided the frame: run-only exports, one reviewer who is not the requester, an agent that only
advises, a plain Job with the database as its only path, append-only records, one hard check without an
override, the whole code in view, and synthetic data until the live tests pass. The rest was decided here. This
table has what the text above gives no reason for:

| Decision | Rejected | Why |
|---|---|---|
| The run and the session are kept apart by evidence: every login from the pod's address counts | pools of addresses, rules in `pg_hba.conf`, client certificates | Cilium gives addresses by node, not by namespace, and the code holds whatever its container holds |
| A grammar for tables, with fixed names of columns | rules that look for bad values | such rules let `3.0`, `03` and unnamed columns pass. The price: an honest table may need other names |
| Two namespaces, one chart | a chart `tre-airlock` | the airlock changes the database, the policies and the services of `charts/tre` |
| Released outputs are the run's bytes | a cleaned copy | it breaks the plain claim that this file is what the code wrote |
| No second run against an empty copy of the data | a run that shows what comes from constants | one condition in the code defeats it |
| No hash chain over the records | each record with the hash of the one before | it helps only against a superuser, who is trusted |

## Assumed

These are tested only on the cluster, or not at all:

| Assumption | If it is wrong | Found by |
|---|---|---|
| Cilium lets the database see a pod's own address. k3s with its own network does | every export fails with `evidence`, none passes | live test 5 |
| Cilium selects every pod of a namespace by the namespace alone | a run reaches something it should not | live test 4 |
| the audit volume and the log collector lose nothing that was written, and the clock of that node never goes back past a rotation | a statement is missing on the reviewer's page | nothing. See [Whether it is complete](#whether-it-is-complete) |
| cert-manager's solver runs under `restricted` | the page gets no certificate | live test 20 |
| no mutating webhook of the cluster changes pods in `tre-run` | every run is refused | live test 4 |
| Firefox handles `Origin` as Chromium does | decisions are refused there | `verify_airlock_page.py` |

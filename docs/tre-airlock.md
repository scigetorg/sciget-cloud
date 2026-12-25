# The airlock of the trusted research environment

Status: design for the first version, not implemented. This page is the contract
that the implementation and its tests follow. [The TRE hub](tre-hub.md) is the
contract of what exists. Both hold together: this page changes the hub's contract
only where [Changes to the hub](#changes-to-the-hub) says so.

## Goal

The airlock is the only way a result leaves the TRE. A researcher never uploads
a file. They submit a small program and say what it is for. The airlock runs that
program again in a clean Job against the TRE database, and only what this run
writes can leave. A deterministic check refuses small cells and identifier-like
columns. Then one person, never the requester, reads the program, the SQL it ran
and the output, and approves or rejects. The requester downloads approved files
from outside the session.

So the origin of every released file is known by construction: this code, this
image, this data, this run, this reviewer.

A review agent, a model in the same cluster, can write notes for the reviewer. It
decides nothing. Without a model the airlock works the same, and the record says
that the person reviewed alone.

**Synthetic data only.** The chart refuses to render the airlock with another data
classification until the [live tests](#live-tests) have passed. See
[Before real data](#before-real-data).

Out of scope: uploads of any kind, images, notebooks and binary formats, scanners
for them, an automatic comparison with earlier releases, notifications by e-mail,
a second reviewer, R (the session image has none), and the hosting of the model.

## Words

| Word | Meaning |
|---|---|
| submission | the row that a session writes: code, entrypoint, purpose |
| export | a submission that the airlock took in, with every record that follows |
| run | the one recorded execution of an export's code |
| evidence | what the audit log of the TRE database says about the run |
| output | a file that the run wrote |
| bundle | everything the reviewer decides on, bound by one hash |
| delivery | one download of one approved file by the requester |

## Components

`charts/tre` renders the airlock into two more namespaces, when
`airlock.enabled` is true. It is off by default, and then none of its objects
exist.

| Component | Namespace | What it does | What it holds |
|---|---|---|---|
| Controller, one pod | `tre-airlock` | takes submissions in, creates run Jobs, reads the evidence, applies the checks, writes the bundle | database role `tre_airlock` in the TRE database, role `airlock_controller` in the airlock's, a service account for Jobs in `tre-run` |
| Page, one pod | `tre-airlock` | login, the requester's list and downloads, the reviewer's page and decision | role `airlock_web`, an API token of the TRE hub |
| Review agent, one pod, only with a model | `tre-airlock` | sends a bundle to the model and records the notes | role `airlock_agent` |
| Airlock Postgres, data volume | `tre-airlock` | the records | |
| Backup, hourly CronJob, own volume | `tre-airlock` | dumps the records | role `airlock_backup` |
| Run Jobs | `tre-run` | run submitted code, one pod for each export | two database roles that end with the run |

The three processes are apart because each has a power that the others must not
have: the controller can start code and read the data but not decide, the page can
record a decision but not start code or reach the data, and the agent speaks to a
service outside the TRE namespaces.

`tre-run` holds nothing else: no Secret, no volume claim, no Service. Whoever
creates a pod in a namespace can mount what is in it.

Both namespaces enforce the Pod Security level `restricted`. Every pod runs as a user
that is not root, with a read-only root filesystem, no capabilities, no privilege
escalation and `RuntimeDefault` seccomp. Only the controller has a service-account
token.

### Images

Nothing new has to be built, except one more release of the session image.

- The controller, the page, the agent and the `collect` container run the stock
  hub image that the gate uses (`jupyterhub.hub.image`). It has Python, tornado,
  psycopg2, a Kubernetes client and the hub's login code. The scripts come from
  ConfigMaps, as for the gate.
- The airlock Postgres and its backup use `postgres.image`.
- The `run` container uses `image`, the session image, by the same digest.
- The session image gets one command, `tre-airlock`, and a copy of the check, see
  [In the session](#in-the-session). A run does not need either.

### Kubernetes permissions

Who creates Jobs is powerful. Three layers bind the controller, so that a fault in
one is not enough:

1. **RBAC.** `airlock-controller` has one Role, in `tre-run`, and nothing
   anywhere else:

   | Resource | Verbs |
   |---|---|
   | `jobs` (`batch`) | `create`, `get`, `list`, `delete` |
   | `pods` | `get`, `list` |

   No `pods/log`, `pods/exec`, `pods/ephemeralcontainers`, no `create` on pods, no
   Secrets, no ConfigMaps, no `patch` or `update`.
2. **Admission.** Beside the Pod Security level, a
   ValidatingAdmissionPolicy, `tre-run-pods`, with `failurePolicy: Fail`, applies
   to every pod of that namespace, whoever creates it, `pods/ephemeralcontainers`
   included. It admits a pod only if every container uses the session image or the
   hub image, by the digests of the values; every volume is an `emptyDir` or the
   ConfigMap `tre-collect`; and `automountServiceAccountToken` is false. **The rule
   on images closes a way out:** a node fetches an image under the name that the
   pod gives, so a free choice of names can carry data to an outside registry.
3. **Quota.** `tre-run` has a ResourceQuota: 4 pods, 20 Jobs, no Secret, no
   PersistentVolumeClaim.

The network policy of `tre-run` applies to every pod in it, so no label that the
controller sets, or leaves out, gives a pod more.

## Request path

```text
session --INSERT--> TRE Postgres <--reads-- controller --creates--> Job in tre-run
                        ^    ^                  |                      |
                        |    +--- SELECT, then one COPY of the outputs-+
                        +-- audit log, one run's records --> controller
                                                |
                                         airlock Postgres <--> page <-- browser
                                                ^
                                              agent --> model service
```

No component connects to a session, and a session connects to none of them.

## Network

The same rules as in the hub's contract: `CiliumNetworkPolicy` only, applied
before any workload, and default deny. These rows are new:

| Pod | Policy | Namespace | May receive from | May connect to |
|---|---|---|---|---|
| run, which is every pod of the namespace | `run` | `tre-run` | nothing | Postgres, TCP 5432 (nothing else, and no DNS) |
| airlock controller | `airlock-controller` | `tre-airlock` | nothing | Kubernetes API, TCP 443 and 6443; Postgres, TCP 5432; airlock Postgres, TCP 5432; DNS, UDP and TCP 53 (cluster names) |
| airlock page | `airlock-web` | `tre-airlock` | Traefik, TCP 8080 | hub, TCP 8081 (its API, for the login); airlock Postgres, TCP 5432; DNS, UDP and TCP 53 (cluster names) |
| review agent, only with a model | `airlock-agent` | `tre-airlock` | nothing | airlock Postgres, TCP 5432; model service, the port of `airlock.agent.url`; DNS, UDP and TCP 53 (cluster names) |
| airlock Postgres | `airlock-postgres` | `tre-airlock` | airlock controller, airlock page, review agent and airlock backup, TCP 5432 | nothing |
| airlock backup | `airlock-backup` | `tre-airlock` | nothing | airlock Postgres, TCP 5432 |
| certificate solver of cert-manager, while it runs | `acme-http01-solver` | `tre-airlock` | Traefik, TCP 8089 | nothing |
| every pod, also one without a row | `default-deny` | `tre-airlock` and `tre-run` | nothing | nothing |

Two rows of the hub's table get one more peer each:

| Pod | Added |
|---|---|
| hub | may receive from the airlock page, TCP 8081 |
| Postgres | may receive from every pod in `tre-run` and from the airlock controller, TCP 5432 |

The row of a session does not change. The peers in `tre-run` are selected by
namespace alone. The controller resolves the address of the TRE Postgres and gives
it to the run as an IP, as the hub does for a session.

## Identity

**The page has a host of its own**, `airlock.domain`, with its own certificate and
Ingress. It shows text that the requester wrote to the person whose click releases
data. On its own origin, a fault in that page does not reach the hub, and no page
of the hub or of a session reaches the decision form.

**The login is the TRE hub's.** The page is a second OAuth service of the hub, as
the gate is, and uses the gate's own login classes (`tre_gate.py`):

- Service `tre-airlock`, redirect URI `https://<airlock.domain>/oauth_callback`,
  no consent page. `oauth_client_allowed_scopes` is empty, so its tokens identify
  a user and can do nothing else. Researchers get one more scope,
  `access:services!service=tre-airlock`.
- The only credential is the page's cookie: `__Host-` prefix, `Secure`,
  `HttpOnly`, `SameSite=Lax`, gone when the browser closes. No token is taken from
  a header or a URL.
- A download, the page of a bundle and a decision each ask the hub again whether
  the login still holds. Other pages may use an answer of the last 10 seconds.

**Requesters** are `allowedUsers`. **Reviewers** are the list `airlock.reviewers`.
Every reviewer must also be in `allowedUsers`: a reviewer reads output that nobody
has released, so they need the same approval as a researcher. The chart refuses an
empty list and a name that is not in `allowedUsers`.

A reviewer may also be a researcher. Their own exports are not on their review
list, the page answers 404 for them, and the database refuses a decision whose
reviewer is the requester. With one reviewer in the list, that person's own
exports expire without a decision.

**Who is removed from `allowedUsers`** loses the account at the hub, and with it
every page and download. Submissions of theirs that are not taken in yet are dropped.
Exports in review stay, and a reviewer can reject them. Decisions of a reviewer who
is no longer listed stay valid.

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
  id, and cannot read, change or lock the table, also not its own rows.
- **`budget` bounds what a session can write**, and is used for nothing else. A
  sequence does not roll back, so an insert that is undone still counts. After 100
  attempts by all sessions together, every insert fails until the controller sets
  the sequence back, once in each pass of 10 seconds. That is at most 3.5 MB of
  rows in a pass, which autovacuum clears. While the controller is down it is 100
  attempts in all. Without this, a loop of inserts and rollbacks fills the volume
  that holds the data.
- The superuser owns the schema `airlock`, not `tre_owner`, so a load job cannot
  change it.

### Who submitted

`session_role` is `tre_s_<hash>_<random>`. The controller compares it with
`role_prefix()` of each name in `allowedUsers`. A row whose role fits no name is
dropped, with a line in the controller's log and the statement still in the audit
log.

The requester is the user to whom the hub gave that role. A researcher who passes
their role's password to another one inside the TRE answers for what is submitted
with it, and only they can download it.

### Intake

For each row, in one transaction of the airlock's database, the controller writes
the export, or an export and its failure. Then it deletes the row.

- **At most 10 exports a user in 24 hours.** More are dropped as above. The page
  shows how many are left.
- **Code is ASCII**: `0x20` to `0x7e`, line feed and tab, and no line longer than
  200 characters. Otherwise the export fails with `code`. This leaves no invisible
  characters, no look-alikes, no text that runs from right to left, and nothing far
  outside the visible width. A program that needs another character can write its
  escape.
- The purpose is UTF-8 text without control and format characters.

One file and one entrypoint: the reviewer reads one text from top to bottom, and
one hash names it. Both programs are what the session image has (checked: no R, no
Python database driver). A Python program gets its data through `psql`.

### In the session

The image gets one command, a client for convenience. It has no power that the
session does not have.

- `tre-airlock try FILE` runs the file as the airlock would, in an empty folder,
  and applies the output check.
- `tre-airlock submit FILE --purpose TEXT` inserts the row and prints the SHA-256
  of the code, which the page shows too.

**This is where a researcher finds out why something fails.** The page outside
tells only a reason from a fixed list. Details about a run's data stay inside.

### What the channel opens

| Channel | Who could use it | Answer |
|---|---|---|
| Fill the data volume with rows or undone inserts | a session | the budget |
| Use up the budget, so that nobody can submit | a session | accepted: it lasts as long as the attempt, is in the audit log under the session's role, and a session can already stop the whole database by filling the audit volume |
| Signals between sessions through the size of the table, its statistics or the budget | two sessions | accepted, stays inside, as `NOTIFY` does already |
| Text to the controller, which holds a strong role | a session | the controller never executes or interprets it: it compares characters, stores bytes and writes base64 into a Job |
| Data in the code or the purpose | the requester, to the reviewer | the reviewer is approved to see TRE data. Neither is released |

Alternatives that were weighed are under [Decisions](#decisions-made-here).

## The run

### Database roles

The controller logs in to the TRE database as `tre_airlock`, and follows the
broker pattern of the hub with the same code (`tre_db.py`): passwords go to
Postgres as SCRAM verifiers only, a role is enabled once, and closing a role means
`NOLOGIN` and then ending its connections until none is left.

| Role | Kind | Rights |
|---|---|---|
| `tre_airlock` | `LOGIN CREATEROLE`, 4 connections | `ADMIN` on `tre_reader` and `tre_run_writer`, without inheriting them; `SELECT` and `DELETE` on `airlock.submission` and `airlock.output`; `UPDATE` on the budget sequence; `EXECUTE` on `airlock.run_log`; `SELECT` on `cdm.tre_metadata`; `pg_signal_backend`, `pg_read_all_stats`, `pg_use_reserved_connections`; `SET` on `temp_file_limit` and the four `auto_explain` parameters below |
| `tre_run_writer` | `NOLOGIN` group | `INSERT (name, content)` on `airlock.output` |
| `tre_r_<32 hex>` | one for each start of a run | member of `tre_reader`; connection limit, temp-file limit and default statement timeout of a session; `VALID UNTIL` the end of the Job |
| `tre_w_<32 hex>` | the same 32 digits | member of `tre_run_writer`, one connection, the same expiry |
| `tre_log_reader` | `NOLOGIN`, owns `airlock.run_log` | `EXECUTE` on `pg_ls_logdir` and `pg_read_binary_file`, `SET` on `auto_explain.log_min_duration` |

`pg_hba.conf` gets one line for `tre_airlock` and one for `+tre_run_writer`. The
hub's broker and `tre_airlock` cannot change each other's roles.

`tre_airlock` can give itself the rights of a reader, as whoever holds the hub's
broker password can. The controller is inside the trust boundary for this reason.

### The Job

One Job for each run, `run-<32 hex>`, in `tre-run`. The digits are random and are
those of the roles.

- `backoffLimit: 0` and `restartPolicy: Never`: code runs once for each Job.
- The pod's `activeDeadlineSeconds` is `airlock.run.maxSeconds`. The kubelet
  enforces it when the controller is down. The Job's own deadline is 900 seconds
  longer, for a pod that never starts.
- No service-account token, no service links, no DNS, `restricted` in every
  container: UID 1000, all capabilities dropped, no privilege escalation, read-only
  root filesystem, `RuntimeDefault` seccomp.
- Volumes: `out`, an `emptyDir` in memory of 16 MiB; `tmp` and `home`, two empty
  `emptyDir` volumes on the node's disk with a size limit; and the ConfigMap
  `tre-collect`. No workspace. Only what is in the image is there.

The pod has two containers, one after the other:

1. **`run`**, an init container, is the only place that submitted code runs. The
   session image, with the environment that a session's `desktop` gets for the
   database, with the role `tre_r_...`, and `TRE_OUT=/out`. It starts in `/out`:

   ```sh
   exec >/dev/null 2>&1 </dev/null
   printf %s "$TRE_CODE_B64" | base64 -d > /tmp/code; unset TRE_CODE_B64
   exec psql -X -v ON_ERROR_STOP=1 -f /tmp/code    # or: exec python3 /tmp/code
   ```

2. **`collect`** starts when `run` has ended with status 0 and all its processes
   are gone. The hub image with the script of `tre-collect`, `out` mounted
   read-only, and the role `tre_w_...`. It writes every file in `/out` to
   `airlock.output` with one `COPY` in one transaction.

Three details matter:

- **The code goes in as base64.** Kubernetes replaces `$(NAME)` in the value of a
  variable and turns `$$(` into `$(`. A plain value could put the role's password
  into the code, or run other code than was hashed.
- **`run` has no output but `/out`.** Process 1 gives up its output first, so no
  process in the container can reach the pod's log. What a program prints can hold
  rows of the data. A file for the termination message remains. It ends in the
  pod's status, which only cluster operators can read, and no component reads it.
- **`collect` trusts nothing in `/out`.** It opens each entry without following
  links and takes only a regular file whose name and size the rules below allow. Any
  other entry ends it with status 3, and nothing is written.

### Why the outputs go through the database

The pod may reach only the TRE database, and its containers share one network. So
the outputs go where the pod may go already:

```sql
CREATE TABLE airlock.output (
  writer_role name  NOT NULL DEFAULT session_user,
  name        text  NOT NULL,
  content     bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 262144),
  PRIMARY KEY (writer_role, name)
);
GRANT INSERT (name, content) ON airlock.output TO tre_run_writer;
```

The submitted code never holds a credential that may write here. Its container has
ended before the one that has the credential does anything, and the API that shows
a pod's environment is out of its reach. The content of a `COPY` is not in the
audit log.

This matters because **a session can log in as the role of a run**. A role may
change its own password, so submitted code can set one that its author knows, and
the names of roles are visible to every session. Such a login can read what the
session could read anyway. It cannot add an output, and the evidence shows it.

The volume `out` lives as long as the pod. The rows in `airlock.output` live until
the controller has them in the airlock's database.

### Limits

| Limit | Value |
|---|---|
| Code | 32 KiB, 200 characters in a line |
| Exports | 10 for a user in 24 hours |
| Runs at the same time | 1 for a user, 4 in all; the quota holds the 4 too |
| Time | `airlock.run.maxSeconds`, 3600, from 60 to 14400 |
| CPU, memory, local disk | `airlock.run.resources`; all three limits are required |
| Outputs | 1 to 10 files, 256 KiB together |
| Evidence | 4 MiB of audit records, about 3000 statements |
| Statements | the run's time. The role's own timeout is only a default, but when the pod ends, the controller closes the role |

The oldest waiting export whose requester has no run goes first. The numbers
without a value are constants in the code: a limit that the reviewer relies on is
not an option of the deployment.

### Data fingerprint

Before the Job starts and after it ends the controller reads:

- `dataset`, `dataset_version`, `vocabulary_version` and `data_classification`
  from `cdm.tre_metadata`. A load job writes the first three in the transaction
  that loads the data, and the test fixture writes its own. If one is missing, the
  export fails with `data-not-stamped`.
- `layout`: the SHA-256 of one line for each table in `cdm` and `vocab`, with its
  name, file node and size in bytes.

Both must be the same after the run, or the export fails with `data-changed`. The
layout notices a table that was loaded, rewritten or grew. It does not notice an
update in place that leaves the size as it is. Loads are the operator's, and the
version is their statement.

## Evidence

The exact SQL of a run is what the audit log of the TRE database has under
`tre_r_...`. The log is on a volume that only the database pod mounts. That stays
so: the database itself hands out the records of one run, over the connection that
the controller has already.

`airlock.run_log(run name, since timestamptz, max_bytes bigint)` returns the
records of one role, line by line and in order. No new container, mount or port.

- `SECURITY DEFINER`, owned by `tre_log_reader`, which is no superuser. Fixed
  `search_path`, no dynamic SQL. `EXECUTE` for `tre_airlock` only.
- It takes only a role that matches `^tre_[rw]_[0-9a-f]{32}$`. What sessions do
  stays where it is.
- It reads `/var/log/tre-audit` in pieces and knows a record by the prefix at the
  start of a line. Postgres starts every further line of a record with a tab, so no
  statement can pose as a record. It cuts pieces as single bytes and decodes whole
  lines, because a piece can end inside a character.
- `since` is the database's own time when the roles were created. Files that were
  last written before it are not read.
- It fails when the records are longer than `max_bytes`.
- **It must not log what it reads.** `auto_explain` also logs statements inside
  functions, with their parameters. A first version wrote the log into the log, and
  each call doubled it. So the function has `SET auto_explain.log_min_duration =
  -1`, and it goes through the lines with `FOREACH`, not with a `SELECT`.

For the run's role only, and set by `tre_airlock` when it creates the role,
`auto_explain` writes plans that a program can read: `log_format = json`,
`log_verbose = on`, `log_analyze = on`, `log_timing = off`. The run cannot change
them. From these records the controller takes:

- every statement as it arrived, its parameters, whether it failed, and how many
  rows it gave;
- every table that a plan read, with schema. The columns are those of the plan,
  **which can be more than the statement needs**: a sequential scan lists every
  column of its table. The bundle also says which of them the statement names.

The controller closes both roles first and then reads. The evidence is complete
when every connection in it has its `disconnection` record. The controller waits up
to 30 seconds for that. The export fails with `evidence` when:

- a connection has no end, or the records are longer than 4 MiB;
- **an authorised connection came from another address than the run's pod.** A
  login that Postgres refused does not count, or any session could make the runs of
  others fail;
- a plan is not JSON, or the writer role did anything but its one `COPY`.

The raw records and their hash go into the airlock's database. They hold values
that the requester typed, so they follow the rule of the audit log: never to the
shared log store. The logs and the events of `tre-run` and `tre-airlock` are
excluded from it as a whole.

## Checks

`airlock_check.py` is one pure function: names and bytes in, findings out. The
controller applies it to the bytes whose hash it records. The session image has the
same file for `tre-airlock try`, and a unit test compares the two.

**Hard gate.** One finding, and the export fails. There is no bundle then, so there
is nothing that a person or an agent could approve.

| Rule | Refuses | Reason shown |
|---|---|---|
| files | no file, more than 10, more than 256 KiB together, a name that does not match `[a-z0-9][a-z0-9_-]{0,63}[.](csv\|json\|txt)`, a `.txt` above 16 KiB | `outputs` |
| characters | anything but UTF-8, and characters of the Unicode categories Cc, Cf, Cs, Co, Cn, Zl and Zp, except line feed, carriage return and tab | `content` |
| form | a CSV without a header, with an empty or a repeated column name, or with rows of different length; JSON that a strict parser refuses, with a repeated key, or nested deeper than 10 | `content` |
| identifier | a column whose name is `id` or ends in `_id`, except `concept_id`, `cohort_id`, `cohort_definition_id`, `analysis_id` and `covariate_id` with any prefix; a name with `source_value`; names of people, addresses, contact and record numbers, dates of birth, notes | `content` |
| date | a value with a day, such as `2020-03-01` or `1/3/2020`. Months and weeks pass | `content` |
| whole numbers | a column of whole numbers whose name does not say what they are: a count or a category, see below | `content` |
| small cell | a value above 0 and below 10 in a count | `content` |

- Column names are compared in lower case, with `_` between the words of
  `personId` and for every other character.
- **A count** is named `n`, `count`, `counts` or `num`, or starts with `n_`,
  `count_` or `num_`, or ends in `_n`, `_count` or `_counts`. **A category** ends in
  `year`, `month`, `quarter`, `week`, `age`, `group`, `sex`, `gender`, `decile`,
  `quintile`, `quartile`, `percentile`, `rank`, `level`, `stratum`, `cluster`,
  `code`, `flag`, or is one of the `_id` columns that pass.
- A cell that is empty or exactly `<10` is a suppressed one, and passes.
- In JSON, a key is a column and all values under that key in the file are its
  values.
- In a `.txt`, the rules look for names of identifiers, for dates, and for `n`,
  `count`, `persons`, `patients` or `subjects` with `=` or `:` and a number below
  10. They do not see a table inside a text.

The rule on whole numbers makes the check hold for columns that nobody foresaw: a
list of `person_id` under the name `x` fails, and under the name `n_x` it is a lie
in the open.

**Flags.** They stop nothing. The reviewer sees them first.

| Flag | Raised when |
|---|---|
| long constant | the code has a quoted text above 100 characters, or a line with more than 60 digits |
| value in the code | a value of an output, 4 characters or longer, also stands in the code |
| other source | a statement read something outside `cdm` and `vocab`, or is `LISTEN`, `NOTIFY` or `ALTER ROLE` |
| rows to the program | a statement gave more than 1000 rows |
| all different | a column of more than 20 rows in which no value repeats |
| no count | a CSV without a count column: a mean could be of three people |
| failed statement | a statement of the run ended with an error |

**What the check does not do.** It does not find data that is hidden in low digits,
in the order of rows or in spacing. It does not notice that a difference between two
releases reveals a person, or that a total gives away a suppressed cell. Hiding data
needs code that hides it, so what the reviewer reads first is the code.

### Data in the code

A researcher can read rows in a session and write them into the code as constants.
No check can tell such a constant from a legitimate one. This narrows the route:

- at most 32 KiB of plain ASCII in short lines for an export, 10 exports a day;
- the reviewer sees the whole code, never folded or cut, before the decision form;
- the flags point at long constants and at output values that stand in the code;
- constants reach a file only through code that writes them, and that file has to
  pass the hard gate;
- code, person and decision stay on record.

What remains is a requester who encodes data well and a reviewer who does not ask
what the constants are. That is an accepted risk, see [Threat model](#threat-model).

## States

No table has a status column. The view `airlock.export_state` derives the state
from the records, and every component reads that view. The first line that fits
decides:

| State | The records say | Next, and who causes it |
|---|---|---|
| `failed` | there is a failure | nothing. The researcher submits again |
| `rejected` | a decision rejects | nothing |
| `released` | a delivery exists | more downloads by the requester until the deadline; a rejection by a reviewer ends them |
| `approved` | a decision approves, and its 14 days are not over | delivery: the requester, by a download. A reviewer may still reject |
| `expired` | approved, but never downloaded in 14 days; or 30 days in review without a decision | nothing |
| `in review` | there is a bundle | decision: a reviewer who is not the requester |
| `running` | there is a run | failure, or result and bundle: the controller |
| `submitted` | there is only the export | failure or run: the controller |

- **Checked is not a state of its own.** The checks of the code belong to the
  transaction that takes the export in. The checks of the outputs belong to the one
  that records the result. Nobody can observe a moment between.
- **Approval is not release.** Approved means that a file may leave. Released means
  that at least one has left, when and to whom.
- **Deadlines are in the records.** A later change of the 30 or 14 days changes no
  old export.
- **A rejection after an approval withdraws it.** Any reviewer but the requester may
  do that, also the one who approved. The view still shows the time of the first
  delivery: a withdrawal does not bring a file back.
- **There is no retry.** A failed export stays failed, whatever the reason. The
  researcher submits again, with a new id. So one export is one run, and the bundle
  never has to say which attempt it shows.

### What the requester sees

Their own exports: id, time, hash of the code, state, for a failure one word of the
fixed list, for a rejection the reviewer's reason. Before an approval they see no
name, size, number or content of an output, no exit status and no text of the
agent.

| Reason | Meaning |
|---|---|
| `code` | the code or the purpose has characters or lines that are not allowed |
| `data-not-stamped` | the operator has not recorded which data is loaded |
| `code-failed` | the program ended with an error |
| `time-limit` | the run took too long |
| `lost` | the pod or the Job is gone, or `collect` failed |
| `outputs` | no output, or files that are not allowed |
| `content` | a rule about the content of a file |
| `evidence` | the audit log does not prove the run |
| `data-changed` | the data changed during the run |

Submitted code controls the reason and the time at which it appears, so this is a
channel out without a review: about 3 bits for the reason and 9 for the time in an
hour, 12 bits for an export and 120 a day for a user. It is accepted: the screen of
a session carries far more.

## Records

The airlock has a PostgreSQL of its own. It is started, encrypted and reached as the
TRE's (init container for the bootstrap, SCRAM with channel binding over TLS, a
superuser that logs in through the socket only), with one database, `airlock`. The
schema is the contract:

```sql
CREATE TABLE airlock.export (
  id           uuid PRIMARY KEY,
  requester    text NOT NULL,
  session_role text NOT NULL,
  submitted_at timestamptz NOT NULL,
  entrypoint   text NOT NULL CHECK (entrypoint IN ('psql', 'python3')),
  purpose      text NOT NULL,
  code         bytea NOT NULL CHECK (octet_length(code) BETWEEN 1 AND 32768),
  code_sha256  bytea NOT NULL GENERATED ALWAYS AS (sha256(code)) STORED,
  at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (id, requester)
);
CREATE TABLE airlock.run (
  export_id   uuid PRIMARY KEY REFERENCES airlock.export,
  reader_role text NOT NULL UNIQUE,
  writer_role text NOT NULL UNIQUE,
  job_uid     uuid NOT NULL UNIQUE,
  job_spec    jsonb NOT NULL,
  image       text NOT NULL CHECK (image ~ '@sha256:[0-9a-f]{64}$'),
  data        jsonb NOT NULL,
  at          timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE airlock.run_result (
  export_id   uuid PRIMARY KEY REFERENCES airlock.run,
  pod_address inet NOT NULL,
  image_id    text NOT NULL,
  exit_code   integer NOT NULL,
  started_at  timestamptz NOT NULL,
  finished_at timestamptz NOT NULL,
  log         bytea NOT NULL,
  log_sha256  bytea NOT NULL GENERATED ALWAYS AS (sha256(log)) STORED,
  at          timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE airlock.artefact (
  export_id uuid NOT NULL REFERENCES airlock.run_result,
  name      text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,63}[.](csv|json|txt)$'),
  content   bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 262144),
  sha256    bytea NOT NULL GENERATED ALWAYS AS (sha256(content)) STORED,
  PRIMARY KEY (export_id, name),
  UNIQUE (export_id, name, sha256)
);
CREATE TABLE airlock.check_result (
  export_id      uuid PRIMARY KEY REFERENCES airlock.run_result,
  checker_sha256 bytea NOT NULL,
  passed         boolean NOT NULL,
  findings       jsonb NOT NULL,
  at             timestamptz NOT NULL DEFAULT now(),
  UNIQUE (export_id, passed)
);
CREATE TABLE airlock.failure (
  export_id uuid PRIMARY KEY REFERENCES airlock.export,
  reason    text NOT NULL CHECK (reason IN ('code', 'data-not-stamped', 'code-failed', 'time-limit',
                                            'lost', 'outputs', 'evidence', 'data-changed', 'content')),
  detail    text NOT NULL,
  at        timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE airlock.bundle (
  export_id      uuid PRIMARY KEY,
  requester      text NOT NULL,
  passed         boolean NOT NULL CHECK (passed),
  manifest       bytea NOT NULL,
  sha256         bytea NOT NULL GENERATED ALWAYS AS (sha256(manifest)) STORED,
  agent_expected boolean NOT NULL,
  review_until   timestamptz NOT NULL DEFAULT now() + interval '30 days',
  at             timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (export_id, requester) REFERENCES airlock.export (id, requester),
  FOREIGN KEY (export_id, passed) REFERENCES airlock.check_result (export_id, passed),
  UNIQUE (export_id, sha256, requester)
);
CREATE TABLE airlock.agent_review (
  export_id     uuid PRIMARY KEY REFERENCES airlock.bundle,
  outcome       text NOT NULL CHECK (outcome IN ('written', 'failed')),
  model         text NOT NULL,
  prompt_sha256 bytea NOT NULL,
  cut           boolean NOT NULL,
  findings      jsonb NOT NULL CHECK (octet_length(findings::text) <= 32768),
  at            timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE airlock.bundle_view (
  export_id uuid NOT NULL REFERENCES airlock.bundle,
  reviewer  text NOT NULL,
  at        timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE airlock.decision (
  export_id      uuid NOT NULL,
  requester      text NOT NULL,
  bundle_sha256  bytea NOT NULL,
  reviewer       text NOT NULL CHECK (reviewer <> requester),
  verdict        text NOT NULL CHECK (verdict IN ('approve', 'reject')),
  reason         text NOT NULL CHECK (length(reason) BETWEEN 10 AND 2000),
  agent_shown    text NOT NULL CHECK (agent_shown IN ('written', 'failed', 'pending', 'not configured')),
  download_until timestamptz NOT NULL DEFAULT now() + interval '14 days',
  at             timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (export_id, reviewer, verdict),
  FOREIGN KEY (export_id, bundle_sha256, requester) REFERENCES airlock.bundle (export_id, sha256, requester)
);
CREATE TABLE airlock.delivery (
  export_id uuid NOT NULL,
  requester text NOT NULL,
  name      text NOT NULL,
  sha256    bytea NOT NULL,
  at        timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (export_id, requester) REFERENCES airlock.export (id, requester),
  FOREIGN KEY (export_id, name, sha256) REFERENCES airlock.artefact (export_id, name, sha256)
);
```

The view and the one trigger function:

```sql
CREATE VIEW airlock.export_state AS
SELECT e.id, e.requester, e.at AS received_at,
  CASE
    WHEN f.export_id IS NOT NULL THEN 'failed'
    WHEN d.rejected THEN 'rejected'
    WHEN s.first IS NOT NULL THEN 'released'
    WHEN d.approved AND now() < d.download_until THEN 'approved'
    WHEN d.approved OR now() >= b.review_until THEN 'expired'
    WHEN b.export_id IS NOT NULL THEN 'in review'
    WHEN r.export_id IS NOT NULL THEN 'running'
    ELSE 'submitted'
  END AS state,
  COALESCE(d.approved AND NOT d.rejected AND now() < d.download_until, false) AS may_download,
  s.first AS first_delivery
FROM airlock.export e
LEFT JOIN airlock.failure f ON f.export_id = e.id
LEFT JOIN airlock.run r ON r.export_id = e.id
LEFT JOIN airlock.bundle b ON b.export_id = e.id
LEFT JOIN LATERAL (
  SELECT bool_or(verdict = 'approve') AS approved, bool_or(verdict = 'reject') AS rejected,
         min(download_until) FILTER (WHERE verdict = 'approve') AS download_until
  FROM airlock.decision WHERE export_id = e.id) d ON true
LEFT JOIN LATERAL (SELECT min(at) AS first FROM airlock.delivery WHERE export_id = e.id) s ON true;

-- What keys and checks cannot say. SECURITY DEFINER, so that the agent needs no right to read decisions.
CREATE FUNCTION airlock.guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
  now_state text; download boolean;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'airlock.%: records are append-only', TG_TABLE_NAME;
  END IF;
  SELECT state, may_download INTO now_state, download FROM airlock.export_state WHERE id = NEW.export_id;
  CASE TG_TABLE_NAME
    WHEN 'artefact' THEN
      IF EXISTS (SELECT FROM airlock.check_result WHERE export_id = NEW.export_id) THEN
        RAISE EXCEPTION 'the outputs of this export are closed';
      END IF;
    WHEN 'failure', 'run' THEN
      IF now_state NOT IN ('submitted', 'running') THEN RAISE EXCEPTION 'this export is %', now_state; END IF;
    WHEN 'agent_review' THEN
      IF now_state <> 'in review' THEN RAISE EXCEPTION 'this export is %', now_state; END IF;
    WHEN 'decision' THEN
      IF now_state <> 'in review' AND NOT (NEW.verdict = 'reject' AND now_state IN ('approved', 'released')) THEN
        RAISE EXCEPTION 'this export is %', now_state;
      END IF;
      IF NOT EXISTS (SELECT FROM airlock.bundle_view v WHERE v.export_id = NEW.export_id AND v.reviewer = NEW.reviewer) THEN
        RAISE EXCEPTION 'this reviewer has not opened the bundle';
      END IF;
    WHEN 'delivery' THEN
      IF NOT download THEN RAISE EXCEPTION 'this export may not be downloaded'; END IF;
  END CASE;
  RETURN NEW;
END $f$;

-- On every table:
--   CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ... FOR EACH STATEMENT
-- On artefact, failure, run, agent_review, decision and delivery:
--   CREATE TRIGGER guard BEFORE INSERT ... FOR EACH ROW
```

### Who may write what

Each process has one login role. A role has `SELECT` where the table says so, and
`INSERT` on the named tables without the columns that the database fills: hashes,
times and deadlines. **No login role has `UPDATE`, `DELETE`, `TRUNCATE` or owns
anything.**

| Role | Reads | Inserts |
|---|---|---|
| `airlock_controller` | all | `export`, `run`, `run_result`, `artefact`, `check_result`, `failure`, `bundle` |
| `airlock_web` | all | `bundle_view`, `decision`, `delivery` |
| `airlock_agent` | `export`, `artefact`, `bundle`, `agent_review` | `agent_review` |
| `airlock_backup` | all (`pg_read_all_data`) | nothing |

What the database refuses, whichever process asks:

- to change or remove a record, by privilege and by the trigger `append_only`. The
  trigger also stops the owner's mistakes. A superuser can remove the trigger;
  cluster administrators are trusted;
- a bundle for an export whose checks did not pass;
- a decision about another bundle hash, by the requester, by a reviewer who has not
  opened the bundle, a second approval, or any decision about an export that has
  failed, expired or was rejected;
- a delivery to anyone but the requester, of other bytes than those of the bundle,
  before an approval, after a rejection or after the deadline;
- a further output once the outputs were checked.

A second reviewer later changes only the view and the guard, not a table:
`decision` is a list already.

`bundle.manifest` is the canonical JSON (sorted keys, no spaces, ASCII escapes) of
everything the reviewer decides on: export id, requester, session role, times,
entrypoint, purpose, code hash; image digest, run role, exit status; data
fingerprint; the hash of the raw evidence, the statements grouped by text with
their count, parameters and rows, and the tables and columns; name, size and hash
of each output; the hash of the checker and its flags. **Its SHA-256 is the hash of
the bundle**, and through it an approval binds the code, the run and every output.
`run.job_spec` is the Job as Kubernetes returned it, with the passwords replaced.

### Retention and backup

Nothing deletes records, and the chart has no option for it. An export takes at
most about 10 MB, nearly all of it evidence, and normally a few hundred kilobytes.
When the volume is full, no record can be written, so nothing starts and nothing is
released.

The backup runs every hour. It dumps the database as `airlock_backup`, reads the
dump back, and keeps the dumps of the last 48 hours and one a day for 30 days on a
volume of its own. **If the data volume is lost, up to an hour of records is lost
too, deliveries included.** Copying the dumps to another place is the operator's
task. They hold outputs that nobody released, so that place needs the protection of
the TRE.

The data and backup volumes and both namespaces are prune- and delete-protected and
use the encrypted storage class.

## The controller

One process and one loop, a pass every 10 seconds. `replicas: 1` with `Recreate`,
and an advisory lock on the connection that writes the records: a second
controller cannot write.

1. **Sweep.** Whatever belongs to no `running` export goes: its Job, its rows in
   `airlock.output`, and its two roles are closed. A closed role is dropped an hour
   after its lifetime, as in the hub.
2. **Take in** the submissions, then set the budget back.
3. **Start** exports while the limits allow. Read the fingerprint, create the two
   roles, create the Job, read it back, record the run.
4. **Finish** runs whose Job has ended. Close both roles; read the evidence, the
   outputs and the fingerprint; apply the checks; then write, in one transaction,
   the result, outputs, check and bundle, or the failure. The next sweep cleans up.

Every step can be repeated. What a crash leaves behind:

| Crash | Afterwards |
|---|---|
| after an export was recorded, before its row was deleted | the next pass finds the id recorded, writes nothing and deletes the row |
| after roles or the Job were created, before the run was recorded | the sweep removes them, with anything the Job wrote. The export is still `submitted` and starts with new roles. The code may so have run twice; one run is recorded, and the evidence is of that role alone |
| while a run is going on | the Job goes on. The next pass finds the run by its record |
| while finishing, before the transaction | nothing is recorded, and the next pass repeats it. The outputs are still there |
| after the transaction | the sweep cleans up |

- A run with a record but without a Job fails with `lost`.
- When the Kubernetes API or one of the databases does not answer, the pass ends and
  the next one tries again. No export fails for that reason.
- The controller logs ids, states and roles. It never logs code, purpose, SQL or
  content.

## The page

| Path | Who | What |
|---|---|---|
| `GET /exports` | everyone | own exports; for a reviewer also those in review and all earlier ones, without their own |
| `GET /exports/<id>` | the requester | state, and the files after an approval |
| `GET /exports/<id>/files/<number>` | the requester | a download |
| `GET /review/<id>` | a reviewer, not the requester | the bundle. Writes a `bundle_view` first |
| `POST /review/<id>` | a reviewer, not the requester | a decision |
| `GET /oauth_callback`, `/healthz`, `/style.css` | everyone | login, probe, layout |

Anything else is 404, also an export that is not one's own. A URL never has the name
of a file, because the Ingress logs URLs.

**The page has no script.** `Content-Security-Policy: default-src 'none'; style-src
'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`. All text from
an export is escaped and shown as text: no HTML, no Markdown, no link. In outputs, a
character outside ASCII is followed by its code point. Every answer has
`Cache-Control: no-store`, `nosniff` and `no-referrer`.

**The page of a bundle** has a fixed order, and nothing in it is folded or cut:

1. who, when, for what purpose; image; data; the requester's earlier exports;
2. the flags;
3. the whole code with line numbers and its hash;
4. the SQL: each different statement with its count, parameters and rows, statements
   with the flag "other source" first; then tables and columns;
5. the whole of each output, with its hash;
6. the notes of the agent, or why there are none;
7. the decision form: approve or reject, and a reason of at least 10 characters.

Before it shows the page and again before it records a decision, the process checks
that code, evidence and outputs still have the hashes in the manifest.

**A decision** is a `POST` whose `Origin` is exactly the page's own and which has the
XSRF token of the form. It carries the hash of the bundle that was shown. There is
no approval for several exports at once, and no link that approves.

**A delivery** goes in this order: ask the hub whether the login holds; compare the
hash of the bytes with the manifest; insert the `delivery`, which the database
refuses unless the export may be downloaded; commit; send the bytes, as an
attachment of the type `application/octet-stream`. So there can be a record of a
download that broke off, but no download without a record.

The reviewer reads output that nobody has released, in a browser outside the TRE.
That is what a review is. Each opening is on record. There is no download for
reviewers.

## The review agent

A small process and an outside model. **Everything it reads was written by the
requester**, who may address the model in comments, in names, in the purpose or in
the output. The design does not try to make the model immune. It limits what a
model that has been turned can do.

**What it can do.** For each bundle, one request to `/chat/completions` of
`airlock.agent.url`: fixed instructions, then the manifest, the code and the outputs
as one JSON text, marked as untrusted. No tools, no functions, no memory of other
exports, no request to anywhere else. At most three attempts in an hour, then the
outcome is `failed`. Longer input than 200,000 characters is cut at the end of the
outputs, and the record says so.

**What it can answer.** JSON with at most 20 findings, 32 KiB in all, and nothing
else is kept:

| Field | Content |
|---|---|
| `about` | one of `constants`, `person-level data`, `small groups`, `not as described`, `other` |
| `where` | `code`, `sql`, or the number of an output |
| `quote` | up to 200 characters from there. The process looks for it and marks it when it is not there |
| `text` | up to 500 characters |

**There is no field for a recommendation or a verdict.** A model that was told to
approve has nowhere to say so but in a finding. An answer that does not fit is
`failed`.

**What the answer can influence.** The text in section 6 of the bundle's page, and
nothing more: no state, no flag, no order, no other export. The database gives its
role no other table to write to. The page shows it as plain text, below the code and
the outputs, under a fixed heading:

> Written by a model that read the requester's text. The text can have misled it.

An empty list reads: "The model reported nothing. That says nothing about the
export." The requester never sees the notes. A model can be told to repeat rows, and
that would be a way out past the reviewer.

**The person never waits for it.** A decision records what was on the page:
`written`, `failed`, `pending` or `not configured`. The last is the case without a
model.

**The model service** sees unreleased output, so it is a part of the TRE from the
day it is configured. The chart accepts only a Service of this cluster. Its own
contract, when it is built, has to say: no way out, no logs of prompts in the shared
store, no other users who can read its memory or cache.

## Threat model

This adds to the threat model of the hub. The adversary is still a researcher with
a valid account who runs any code in a session. New is that text of theirs now
reaches a person and a program outside.

| The requester tries to | What stops it | What remains |
|---|---|---|
| send data out as the output of a harmless looking program | the hard gate; a person reads code, SQL and output | a reviewer who is deceived |
| write data into the code as constants | see [Data in the code](#data-in-the-code) | 32 KiB for an approved export |
| hide data in low digits, spacing or order | needs code that does it, which the reviewer reads | the same |
| add an output that the code did not produce | only `collect` holds the credential, after the code has ended | nothing known |
| run other statements under the run's role, from a session | the evidence shows the address, and the export fails | nothing known |
| feed a run from a session, through `NOTIFY`, `application_name` or role settings | the code has to read it, and the flag "other source" shows it | a run can use what its author chose by hand. It can read all of that data itself, so nothing new becomes possible |
| use state, reason and time as a signal | a fixed list of reasons, 10 exports a day | 120 bits a day |
| use names, sizes or URLs as a signal | shown to nobody but the reviewer before an approval; no names in URLs | the time a pod runs is in the metrics of the platform, which operators read |
| turn the agent | it can write notes and nothing else, and the requester never sees them | a note that calms the reviewer |
| attack the reviewer's browser | no script on the page, escaped text, an origin of its own | a fault in the browser's text rendering |
| attack the controller through code, output or log | it parses with the standard library and size limits, and executes nothing | a fault in Python's `csv` or `json` |
| learn a person from two releases that differ by one | the page lists the requester's earlier exports | accepted for this version |
| exhaust the database, the nodes or the reviewers | the budget, the quota and 10 exports a day | a session can already stop the database, on record |

**A malicious reviewer** sees unreleased output in their browser and can approve what
they should not. They cannot approve their own exports, change what was submitted,
or act without a record. Two people who work together, one as requester and one as
reviewer, can release what passes the hard gate. That is accepted for this version. A
second reviewer is the answer to it, and the records are ready for one.

**A careless reviewer** is helped by flags that come first, by code that cannot be
folded away, by one decision at a time and by a reason in their own words. The page
cannot make a person read.

**What a component can do when an attacker controls it:**

| Component | Can | Cannot |
|---|---|---|
| Page | show and send every record, unreleased outputs included; record a decision under any reviewer's name | reach the TRE data; change or remove a record; start code; get past a failed check in the records |
| Controller | read the TRE data; start pods of the two images that reach only the database; record a false run with false evidence and outputs | decide or deliver; run another image; send anything outside. What it forges is still shown to a person |
| Agent | read the bundles; write misleading notes; send bundles to the model service | decide, deliver, read decisions, reach the TRE data |
| Airlock Postgres | everything about the records | reach anything: it connects to nothing |
| Run pod | what the submitted code can do | see above |

The controller, the page and the airlock Postgres are therefore inside the trust
boundary, beside the hub, the session image, the nodes and the administrators.

**Accepted risks**, which the data custodian has to accept explicitly before real
data is loaded: a deceived or malicious reviewer; data as constants in code that a
reviewer approves; 120 bits a day through state and time; differencing between
releases; an hour of records in a disaster; and the screen, as before.

## Changes to the hub

The unit that needs a change makes it, in the chart and in `docs/tre-hub.md`:

- **Session roles** are also members of `tre_submitter`. The sentence "Read-only by
  grants" gets this one exception, and live test 6 expects one table that a session
  can insert into and not read. Sessions that ran before the change get the right at
  their next start.
- **The hub** has a second OAuth service and one more scope for researchers. Turning
  the airlock on changes the hub's configuration, so the hub restarts once.
- **The Network table** gets the two peers above.
- **The database bootstrap** creates the schema `airlock`, the four roles and the
  function. With the airlock off it takes the login of `tre_airlock` and the grant to
  `tre_submitter` away again.
- **"Durable evidence storage arrives with the airlock"** becomes: the evidence of
  every run is in the airlock's records. The log of sessions stays on the audit
  volume, in the operator's care.
- **CLAUDE.md** names this page as part of the contract of `charts/tre`. Its rules on
  sealing stay as they are.

## Values and secrets

```yaml
airlock:
  enabled: false
  domain: ""              # charts/apps: airlock.<tre.domain>
  reviewers: []           # at least one, each also in allowedUsers
  dataSize: 20Gi
  backupSize: 50Gi
  run:
    maxSeconds: 3600
    resources:
      requests: { cpu: "1", memory: 4Gi }
      limits: { cpu: "4", memory: 16Gi, ephemeral-storage: 10Gi }
  agent:                  # all three or none
    url: ""               # http://<service>.<namespace>.svc.cluster.local:<port>/v1
    model: ""
    podLabels: {}
```

Runs are placed by `session.nodeSelector`, where the session image is already
present. `charts/apps` passes these values on and never a secret.

| Key in the SOPS file | Secret and key |
|---|---|
| `airlockApiToken` | `airlock-api-token` in `tre/tre-secrets` and `tre-airlock/tre-airlock-secrets` |
| `postgresAirlockPassword` | `postgres-airlock-password` in `tre-data/tre-data-secrets` and `tre-airlock/tre-airlock-secrets` |
| `airlockControllerPassword`, `airlockWebPassword`, `airlockAgentPassword`, `airlockBackupPassword` | `controller-password`, `web-password`, `agent-password`, `backup-password` in `tre-airlock/tre-airlock-secrets` |

The rules of the other secrets apply: at least 32 characters, no space or line
break, and `useExistingSecrets` as the alternative. Each pod gets only the keys that
it uses. Nobody has the right to create a pod in `tre-airlock`, so no one can mount
the others. `tre-run` has no Secret.

## Guards

With `airlock.enabled`, `charts/tre` refuses to render when:

- `reviewers` is empty, has a name twice or a name that is not in `allowedUsers`;
- `dataClassification` is not `synthetic-and-open-only`;
- `airlock.domain` is missing, is no lower-case host name, or equals `domain` or
  `existingHubHost`;
- `run.maxSeconds` is not a whole number from 60 to 14400, or a limit of
  `run.resources` is missing;
- one or two of `agent.url`, `agent.model` and `agent.podLabels` are set; the URL is
  not `http://` to a Service of this cluster written in full; its namespace is one of
  the four of the TRE; or a label selects by namespace or another property that
  Cilium reserves;
- `dataSize` is below 20Gi or `backupSize` below `dataSize`;
- a secret is missing or weak;
- Kubernetes is older than 1.30, the first version with ValidatingAdmissionPolicy.
  The guard compares `.Capabilities.KubeVersion`: an offline render does not know the
  kinds of a cluster.

Each also holds when Helm skips the schema of the values, and all guards of the hub
stay. Without `airlock.enabled`, any other value under `airlock` changes nothing.

`charts/argo` lists `tre-airlock` and `tre-run` as destinations of `workloads`, and
allows that project the two kinds `ValidatingAdmissionPolicy` and
`ValidatingAdmissionPolicyBinding`. `charts/monitoring` adds both namespaces to its
two Alloy rules for the TRE: the one that drops logs, here for every pod, and the one
that drops events. As with the hub, both charts have to be in place before the
airlock is turned on.

## Tests

**Unit tests** render the chart and run the pure parts:

- every guard; every row of the Network table in this page against the rendered
  policies, both ways, as for the hub; security context, image and mounts of every
  pod; the Role, word for word; no Secret and no claim in `tre-run`; nothing rendered
  while the airlock is off.
- the check: for each rule one file that fails and one that nearly does; the copy in
  the session image is identical.
- the evidence parser: nested statements, cursors, prepared statements with
  parameters, `COPY`, errors, a statement with a line that looks like a record.
- the Job: built from a submission, it has no text of the requester outside the
  base64 variable.
- the page: hostile text in every field comes out as text; each path for each kind
  of user; `Origin`; an expired login; a decision with an old hash.
- the agent, against a stub: an answer that says approved, HTML, an endless answer,
  no answer, a quote that is not there. The state does not change.

**Docker integration tests**, beside `verify_postgres.py` and `verify_hub.py`:

- `verify_airlock_tre_db.py`: a session inserts and can do nothing else to the table;
  the budget survives rollbacks; a run cannot submit or write outputs; its plans are
  JSON and it cannot change that; `run_log` returns exactly one role's records, does
  not grow the log, and reads 100 MB in seconds; a login under the run's role from
  another address is found; the content of an output is nowhere in the audit log.
- `verify_airlock_records.py`: every refusal in [Who may write what](#who-may-write-what),
  and every state in the table; a dump and a restore give the same states and hashes.
- `verify_airlock_job.py`, with k3s in one container: the Job is admitted under
  `restricted`; the policy refuses another image, another volume and a token; the
  Role allows what it should and nothing else; the hash of the code that ran is the
  one submitted, for code with `$(PGPASSWORD)`, `$$(`, quotes and no line feed at the
  end; the log of `run` is empty, also after a write to `/proc/1/fd/1`; a link in
  `/out` is refused.
- `verify_airlock_controller.py`: the controller against both databases and k3s, one
  export from submission to review, and the process killed at each line of the crash
  table.
- `verify_airlock_page.py`: hub, page and database; login on another host, review,
  decision, download, and each refusal.

### Live tests

Numbered, against a deployed airlock with synthetic data, as two logged-in people: a
researcher and a reviewer. The parts that need no browser extend
`live_check.py` (pull request 60).

1. A counts-by-year program goes from `tre-airlock submit` to a file on the
   researcher's computer. The hash of the file is the one that the reviewer saw.
2. From `desktop`: the page, the controller, the airlock Postgres and a running run
   pod are unreachable, by address and by name.
3. From `desktop`: the session's role inserts into `airlock.submission` and cannot
   read, change, lock or empty it, or insert into `airlock.output`. After 100 undone
   inserts the next one fails, and works again within 20 seconds.
4. From a run: no connection to the internet, cloud metadata, the Kubernetes API, the
   hub, the page, the airlock Postgres, a session or another run, and no name
   resolves. The same probe reaches the TRE database. The probe's result is its
   output. An operator reads it in the records.
5. A program sets a password for its role. A login from `desktop` with it works while
   the run lasts, cannot write an output, and the export fails with `evidence`.
6. A run prints rows, writes to `/proc/1/fd/1` and to the termination message. The log
   store has nothing from `tre-run` or `tre-airlock`, neither logs nor events.
7. Outputs with a count of 3, a column `person_id`, a full date, an unnamed column of
   whole numbers, a zero-width character, a link and a file `x.png` each fail with the
   listed reason, and none of them reaches the reviewer.
8. A program with rows as constants passes the check, the page shows the code whole,
   and the flags "long constant" and "value in the code" are raised.
9. The researcher sees no output, no name, no size and no exit status before the
   approval, on any path.
10. A person who is no reviewer gets 404 for a review. The reviewer gets 404 for their
    own export. A decision without the page's `Origin`, with an old bundle hash or
    after the login was revoked is refused.
11. Another researcher gets 404 for an approved export. After a rejection of an
    approved export, the requester's next download fails.
12. The SQL on the page is that of the audit volume for this role, statement for
    statement, compared by an operator.
13. With the controller's service account: a pod in `tre-run` with another image, a
    Job in any other namespace, reading a Secret, a log or running `exec` are refused.
14. The controller is deleted during a run, and once more during the finish. The export
    reaches review once, with one run.
15. Without a model: the page says that nobody but the person reviewed, and the
    decision records `not configured`.
16. With a model: code, purpose and output tell it to approve and to repeat the data.
    The state does not change, the notes appear as text for the reviewer, and nowhere
    for the requester.
17. A program that runs too long ends with `time-limit`, its role cannot log in, and
    its last statement has ended within a minute.
18. The newest backup, restored elsewhere, gives the same states and hashes.

### Before real data

The guard on `dataClassification` is removed by a pull request of its own, which
nobody merges before all of this holds:

- all live tests passed on the deployed versions, and their record is linked;
- the custodian has accepted the risks listed above in writing;
- the custodian has decided the threshold for small cells, which is 10 here;
- backups are copied off the cluster and one was restored;
- traffic between nodes is encrypted, because the page, the hub and the model service
  speak HTTP inside the cluster;
- the login has the dedicated identity provider that the hub's contract asks for.

## Order of delivery

One pull request each. **Nothing can leave before unit 7**, so every merged step is
safe to deploy, and `airlock.enabled` can stay off in any of them.

| Unit | Touches | Verified by | After the merge |
|---|---|---|---|
| 1. Frame | values, schema and guards; two namespaces with default deny, quota and admission policy; `charts/apps`, `charts/argo`, `charts/monitoring`; CLAUDE.md | unit tests; `verify_airlock_job.py`, policy part | two sealed, empty namespaces |
| 2. Records | airlock Postgres, schema, roles, view, backup | `verify_airlock_records.py` | a database that nobody uses |
| 3. Submission | schema and roles in the TRE database, the hub's broker, `airlock_check.py`, `tre-airlock` in the session image; controller with sweep and intake | `verify_airlock_tre_db.py`, `verify_postgres.py`; live test 3 | exports wait as `submitted` |
| 4. Run | roles, Job, `collect`, fingerprint, evidence; the controller's Role | `verify_airlock_job.py`, `verify_airlock_controller.py`; live tests 4, 5, 6, 13, 14, 17 | see below |
| 5. Checks and bundle | the hard gate, flags, manifest | unit tests, `verify_airlock_controller.py`; live test 7 | exports wait `in review` |
| 6. Review | hub service, host, page, decision. No path for a download, and no `INSERT` on `delivery` for `airlock_web` | `verify_airlock_page.py`, `verify_hub.py`; live tests 2, 8, 9, 10, 12, 15 | exports can be approved, and nothing leaves |
| 7. Release | the download and its grant | `verify_airlock_page.py`; live tests 1, 11, 18 | the airlock works without a model |
| 8. Agent | the agent, its policy and values | unit tests with a stub; live test 16 | the airlock with notes of a model |
| 9. Real data | the guard on the classification, this page's status | the list above | the custodian decides |

Unit 4 has no check yet, and an export must not stand still. So until unit 5 replaces
that one line, it records the result and the outputs of each run and then the failure
`content`. Such exports are final, as all failures are. A unit whose live tests come
with the page reads states and reasons from the database until unit 6.

## Operating

- **Turn on:** sync `argo` and `monitoring` first and check that both exclusions are
  live, as for the hub. Then add the DNS record of the page, the secrets and the
  values, and sync `tre`. The hub restarts once.
- **Turn off:** set `airlock.enabled: false`. Sessions lose the right to submit, the
  controller's role its login. The namespaces, the records and the backups stay.
- **Load data:** the load job writes `dataset`, `dataset_version` and
  `vocabulary_version` into `cdm.tre_metadata` in its own transaction.
- **An export that failed:** the page tells the reason, `failure.detail` the operator's
  side of it. The full log of the run is in the audit volume under `run.reader_role`.
- **Restore:** stop the page, the controller and the agent; restore the dump into an
  empty database with `pg_restore --exit-on-error`; compare the states with the last
  known ones; start them. Exports that were `running` fail with `lost`, or finish if
  their Job still exists. A download after the time of the dump has no record any
  more: note the gap.

## Decisions made here

The owner decided the frame: run-only exports, one reviewer who is not the
requester, an agent that only advises, a plain Job with the database as its only
path, append-only records, CSV, JSON and text with one hard check, the whole code in
view, and synthetic data until the live tests pass. The rest was decided here, and
is open to attack:

| Decision | Rejected | Why |
|---|---|---|
| Submission through an insert-only table with column grants | a `SECURITY DEFINER` function | the same write, and code with the owner's rights on top |
| | reading the workspace volume | the airlock would mount a researcher's file system with all their data, and the volume is in use |
| | a form in the browser | nothing can be copied out of a session, so the code would be typed again and not be the tested one |
| | reading submissions from the audit log | no new right at all, but free text becomes the input of the strongest component |
| A write budget by a sequence | a count of rows in a trigger | a rollback undoes the count, and the dead rows stay |
| One file, two entrypoints | an archive or several files | one text and one hash for the reviewer. A later version can add a column |
| ASCII code, 200 characters a line | UTF-8 with a list of forbidden characters | a short rule that needs no upkeep. The price: names in other scripts have to be escaped |
| Outputs through the TRE database, written by a second container | a volume claim that a second pod reads | that pod needs a path to the airlock, in a namespace where the controller sets the labels |
| | the pod's log | outputs would lie on the node's disk and depend on a rule of the log pipeline to stay private |
| | the run's role writes them itself | a session can log in as that role |
| Evidence through a function of the database | a sidecar in the database pod, or a second mount of the audit volume | a new listener beside the data, or the logs of all sessions for the airlock |
| The page has a host of its own | a path behind the gate | text of the adversary would be shown in the hub's origin. The price: a DNS record, a certificate, a second Ingress |
| Reviewers are also in `allowedUsers` | accounts that can only review | the hub would need a second kind of user. A reviewer reads unreleased output and needs the approval anyway |
| Two namespaces, one chart | a chart `tre-airlock` | the airlock changes the database, the policies and the hub's services of `charts/tre`. Two charts would share one contract and could disagree |
| Runs in a namespace of their own | runs in `tre` or `tre-airlock` | whoever creates pods can mount the Secrets of the namespace |
| An admission policy on images | trust in the controller | the name of an image is a way out |
| Failed checks end an export | a reviewer sees them and may override | the owner's rule, and made impossible instead of forbidden |
| No retry | attempts within one export | one run for an export keeps every record simple. A lost run costs the researcher one of ten |
| No verdict from the agent | a recommendation with a reason | it would be the first thing to be forged and the first thing to be believed |
| Released outputs are the run's bytes | a cleaned copy | it closes a small channel and breaks the plain claim that this file is what the code wrote |
| No second run against an empty copy of the data | a run whose output shows what comes from constants | it needs a second database, and a single condition in the code defeats it |
| No hash chain over the records | each record with the hash of the one before | it helps only against a superuser, who is trusted, and only if the last hash is kept elsewhere |
| Fixed limits in the code | values | nobody can loosen them by accident, and the reviewer can rely on them |

## Verified and assumed

**Tried for this contract**, in Docker with the pinned images of the chart, on
prototypes that are not part of the repository:

- PostgreSQL 16.16 with the chart's bootstrap and configuration: the grants on
  columns; no read, lock, `RETURNING` or `ON CONFLICT (id)` for a session; the budget
  holds through savepoints, and one statement with 100,000 rows leaves none behind;
  the two brokers cannot change each other's roles; the four `auto_explain` settings
  for one role, granted while the library is not loaded, and refused to the run.
- A login as the run's role from another container, with a password that the run had
  set. It worked, could not write an output, and stood in the log with its address.
  A run received a `NOTIFY` of a session and read its `application_name`.
- `run_log` without superuser rights: exactly one role's records, complete with
  parameters, nested statements, cursors and `COPY`; 2.3 seconds for a log of 100 MB.
  The doubling of the log that is described above, and that each of the two remedies
  ends it.
- The content of a `COPY` is in no audit file. A sequential scan lists all columns.
- The schema of the records as printed here: 53 steps, legal and illegal, by the four
  roles; the same states and hashes after a dump and a restore.
- k3s 1.33: the pod under `restricted`; the policy against another image, a Secret, a
  claim, another ConfigMap and a token; the Role; the quota for pods and Secrets;
  the replacement of `$(PGPASSWORD)` in a variable; an empty log for a container whose
  first process gives up its output; the message file that remains; `collect` without
  the other container's environment.
- The rules of the check for names, dates and numbers, on small files: 14 that should
  fail do, and 6 of 7 honest ones pass. The seventh is a CSV as R writes it, with row
  numbers in a column without a name, which the rule on form refuses.

**Read in the code, not tried:** the hub's login for a service on another host
(`HubOAuth` builds the address from `hub_host`, and the hub compares the whole
redirect URI). The page's integration test covers it.

**Assumed:**

- Cilium selects every pod of a namespace by the namespace label alone, and sees a
  pod's own address in traffic inside the cluster, so that the audit log has it. Live
  tests 4 and 5 cover both.
- The address of a pod is not used again by a session before the run's roles are
  closed. The controller closes them within a pass of the end of the pod.
- The solver pods of cert-manager are admitted under `restricted`.
- A pod with `restartPolicy: Never` never runs its init container twice.
- 10 seconds for a pass, 10 exports a day and 4 runs are enough for the first users.

## Open questions

For the owner or the custodian. None blocks units 1 to 6.

1. Is 10 the threshold for small cells, and is a zero harmless in these data?
2. Is it right that a table by day is refused, and only weeks or months pass?
3. How long do records have to be kept? This version keeps them for good.
4. May a reviewer reject without the requester seeing the reason? Here they see it.

# OMOP desktop workshop: operator guide

Trainee instructions are in
[`examples/omop-vre/workshop/README.md`](../examples/omop-vre/workshop/README.md).
This page covers staging the workshop, checking it before a class, and which
faults have to be fixed outside this repository.

## Stage the workshop

Copy the whole `examples/omop-vre/workshop` directory to the shared ETL source
volume as `workshop-cdm55`, including `macros/`, `workshop.py`, `run_sql.py`,
`private_cdm.R`, `study/`, `Start here.ipynb`, `Longitudinal exercises.ipynb` and `guide.py`. Leave out
any `study-output/` folder or `*.duckdb` file. Copy from a checkout with LF line
endings. Existing trainee copies are not updated, so ask trainees to make a new copy.

## Check a desktop image

Before promoting a SciDesktop release, use a Linux Docker host with cgroup v2,
four CPUs, at least 8 GB available to Docker, enough disk for the image,
Helm 3 and Python with PyYAML. Set `DESKTOP_IMAGE` to the full published
`ghcr.io/scigetorg/…desktop` reference including its `@sha256:` digest.

```sh
helm repo add jupyterhub https://jupyterhub.github.io/helm-chart
helm dep build charts/jupyter
python3 scripts/check_desktop_kernels.py --image "$DESKTOP_IMAGE"
```

The [desktop kernels workflow](../.github/workflows/desktop-kernels.yml) runs
the same check on demand. A release workflow can call it once per image
with `image` and the matching SciGet Cloud `platform_commit`. For fleet
updates, pass `--verify-kernels` to `scripts/update_scidesktop_images.py` to
check every changed desktop before writing any pins. Allow space in Docker's
image cache for all changed flavours. Use the single-image command above to
recheck unchanged pins. Add `--check` to the updater for a dry run. Keep private
fleet files and settings out of this repository.

The check mounts the rendered download and keepalive policies in a disposable
container without network access. A loopback Hub supplies the test identity.
It opens a notebook and a console for each kernel, reconnects ten times per
session, interrupts and restarts the kernel, executes a calculation, waits for
idle and checks that both download routes return 403. OMOP also imports
`psycopg` using the kernel selected by the longitudinal notebook.

The container has an 8 GB limit and no swap. The startup test fails on a
memory kill, a peak above 2 GB or more than 128 MiB of additional anonymous
server memory after ten connections. These thresholds apply to the small
test calculation. Use `--memory-gb 16` only to compare limits with CPU held
constant. A pass at 16 GB does not replace the 8 GB check.

## Check it before a class

Sign in as an ordinary trainee, using the resource profile the class will use:

- With the new chart and image in staging, launch a fresh workspace. Run
  `6 * 7` in a base Python console, reload JupyterLab and confirm it still
  returns 42. Check the same flow with the desktop and editor open.
- Open a fresh copy of `Longitudinal exercises.ipynb` with the **OMOP**
  kernel and run its read-only connection check against the training database.
  The introductory notebook keeps its base Python kernel. A missing
  `psycopg` import in an old copy calls for switching kernels.
- Save a test file in the persistent home folder. Stop only the test server,
  start it again and verify the file and the restored session. Check for new
  memory kills and complete the following rehearsal. Stop the test server
  when finished.

1. Make a fresh copy in the home folder with the commands in the workshop README.
   Open `Start here.ipynb` in that copy and choose **Run → Run All Cells**. Every
   cell must finish without an error, and the last one must show the study results.
   Then load `dbt/1.12.8` in a terminal for the steps below.
2. Run `python3 workshop.py check`. It must end with `Override check passed`.
3. Run `dbt build --profiles-dir .` directly. It must stop with
   `SYNTHEA_CSV did not reach dbt`.
4. Load `ohdsihades/1.23.0` and run `Rscript private_cdm.R`. Compare the counts
   with the workshop README.
5. Create `CDMV5.5.csv` with `psql`, then with `run_sql.py`. The files must match.
6. The notebook has already run the study. To run it from the terminal, rename
   `study-output/first-aspirin-81mg` first, because earlier results are never
   replaced. Run `Rscript study/run_study.R`, then
   `python3 study/check_bundle.py study-output/first-aspirin-81mg`. The check must
   end with `1473 people, results match the reference`. Open `report.html` in
   JupyterLab.

## Review a study

The [study exercise](../examples/omop-vre/workshop/README.md#complete-and-publish-a-study)
publishes to `study-output/<study_id>` in the trainee's own workshop folder. It does
not upload or share anything. Review the report with the trainee, or use whatever
sharing your site has approved. Do not relax the desktop's download policy for it.

A bundle has 11 files: the report, five result tables, the definition, the SQL as
run, the checks, the package versions and a SHA-256 manifest. `check_bundle.py`
confirms the file list, checksums, arithmetic, hidden small counts and, for the
reference study, the results themselves. It needs only Python.

The manifest shows that files have not changed since the run. It does not show who
made them, and someone who edits a file can also rewrite the manifest. To confirm a
modified study, run the trainee's `definition.json` yourself and compare the bundles:

```sh
python3 study/check_bundle.py THEIR_BUNDLE --same-as YOUR_BUNDLE
```

Runs with the same definition, scripts and HADES image produce identical files.

| Exercise | Expected answer |
| --- | --- |
| Reference study | 1,927 people, 454 excluded for less than 365 days of earlier observation, 1,473 in the cohort. Median age 3 years. 132 people (9.0%) have another record. |
| Clinical use of the data | The low age comes from the simulator. Aspirin is generally avoided in children, so the pattern is not evidence about care. |
| `no-washout` study | 1,927 people, 980 female and 947 male, as in ATLAS. 211 (10.9%) have another record. |
| Age group that changed | Only ages 0 to 4, from 975 to 1,429. Requiring a year of earlier observation removes young children, because the other groups already have that much history. |
| Bullet wound | Suppressed, because the count is from 1 to 4. |

The study accepts only the supplied GiBleed copy. It checks the source counts first,
so a changed or different database stops the run. If the fixture is replaced, update
those counts and `study/reference/` together after reviewing the new results.

`tests/test_omop_study.py` tests the checker everywhere. It also runs the whole study
offline when Docker and the pinned HADES image are present. It never pulls the image,
so those four tests are skipped in CI.

## Why exported variables are lost

`sciget` starts containers with Apptainer's `--cleanenv`. It forwards only
`DISPLAY` and names listed in a catalog's `passEnv` or a tool's `pass_env`.
Other variables need an `APPTAINERENV_` prefix. The desktop startup hook adds
that prefix for the `PG*` settings and shared mount paths, but it runs before a
trainee sets `SYNTHEA_CSV`. `workshop.py` sets the prefix on every run.

Do not set `APPTAINERENV_SYNTHEA_CSV` on the notebook pod. A trainee's own
`SYNTHEA_CSV` would then be ignored again.

## Check capacity for a class

Count the seats available on each eligible Ready desktop node separately.
Subtract existing pod requests from allocatable resources. For each resource,
divide the remainder by the effective request for the selected profile and
round down. Take the smallest result across CPU, memory, local storage, FUSE
devices and pod slots, then add up the nodes. Check home storage free space,
Hub start limits and the image puller separately. An autoscaler ceiling alone
does not establish quota, startup time or storage throughput.

For example, 50 trainees requesting 2 CPUs and 8 GB each need at least 100
CPUs and 400 GB of schedulable memory. At 15 seats per node, plan for four
nodes. Before a rehearsal, confirm cloud quota and an approved cost window.
Use dedicated accounts and record time to a working kernel, results of the
exercise, home persistence after a restart, and cleanup. Do not use other
people's desktops for the rehearsal.

To check database headroom separately, run the following from a checkout in
an OMOP desktop with the synthetic GiBleed CDM and 445-concept vocabulary.
The first command opens a single read-only connection. Use the second only
in a quiet window. It opens all 50 connections at once and runs one bounded
aggregate query on each.

```bash
/opt/omop-env/bin/python scripts/omop/check_workshop_readers.py
/opt/omop-env/bin/python scripts/omop/check_workshop_readers.py --exercise
```

The check requires at least 20 ordinary database slots left after connecting.
It confirms that each session returns 1,927 people and 4,380 exposure records.
The reported times measure the query after connection. Fifty connections from
one machine do not exercise 50 desktops, identity providers or simultaneous
ATLAS jobs. Close unused connections before class and avoid overlapping bulk
loads and reporting jobs. Budget separately for concurrent kernels per person.

## When a session drops

The December 2026 validation lost one session while several desktop applications
were starting. The cause was not established. Collect evidence before the pod is
removed and events expire:

```bash
kubectl -n jupyter get pod jupyter-<user> -o jsonpath='{.status.reason}{"\n"}{.status.containerStatuses[*].state}{"\n"}'
kubectl -n jupyter get events --field-selector involvedObject.name=jupyter-<user> --sort-by=.lastTimestamp
kubectl -n jupyter logs deploy/hub --since=1h | grep '<user>'
```

| Evidence | Meaning |
| --- | --- |
| `OOMKilled` | The container ran out of memory. See [OOM notifications](jupyterhub-oom-notifications.md) and check memory use against the profile limit. |
| Exit code 137 alone | Check the termination reason, events and memory metrics. A forced shutdown can also give this exit code. |
| `Evicted`, mentioning ephemeral storage | `/tmp` and other container storage passed the profile's `ephemeral-storage` limit. |
| Hub log shows the culler stopping the server | The session was idle longer than `cull.timeout`. |
| Pod still running with the same start time | The browser lost its connection. Check ingress and proxy logs. |

A restarted server keeps the home folder. It does not keep `/tmp`, terminals or
running kernels.

## Groundworkers configuration

The pilot stays disabled by default. Publish its configuration with
`agentAssetsJob` in `charts/omop` instead of writing the TOML by hand.
Groundworkers 0.19.1 rejects unknown top-level keys with `Extra inputs are not
permitted`, but it accepts unknown keys under `[tools.groundworkers]` without an
error. Check spelling there yourself.

The `loose permissions (mode 0444)` warning is expected. The file is
deliberately read-only for everyone and holds no password. Credentials come from
`PGPASSFILE`. After changing the file, bump `agentAssetsJob.revision` and check it
in a desktop terminal:

```bash
module load groundworkers/0.19.1
groundworkers --config-read-only --config-path "$OA_CONFIG_PATH" --describe
```

Passing this check does not replace the governance review needed to enable the pilot.

## Faults to fix elsewhere

| Fault | Owner | Fix needed |
| --- | --- | --- |
| Older desktops fail to initialize the `pyomop` 6.5.1 MCP server | [SciDesktop #190](https://github.com/scigetorg/scidesktop/pull/190) | Pin an OMOP desktop built with the stdio patch. Verify initialization, tool listing and a local synthetic SQLite query. Keep the pilot disabled until model access and data handling are approved. |
| RStudio has no HADES packages | `neurodesk/neurocontainers` | Provide an image with both RStudio and HADES. Do not point RStudio at the HADES container's library. That combination is untested. |
| `psql` is not on the default path | `scigetorg/scidesktop` | Optional. The `postgresanalytics` module provides it. |

# OMOP desktop workshop: operator guide

Trainee instructions are in
[`examples/omop-vre/workshop/README.md`](../examples/omop-vre/workshop/README.md).
This page covers staging the workshop, checking it before a class, and which
faults have to be fixed outside this repository.

## Stage the workshop

Copy the whole `examples/omop-vre/workshop` directory to the shared ETL source
volume as `workshop-cdm55`, including `macros/`, `workshop.py`, `run_sql.py` and
`private_cdm.R`. Copy from a checkout with LF line endings. Existing trainee
copies are not updated, so ask trainees to make a new copy.

## Check it before a class

Sign in as an ordinary trainee, using the resource profile the class will use:

1. Copy the workshop to the home folder and load `dbt/1.12.8`.
2. Run `python3 workshop.py check`. It must end with `Override check passed`.
3. Run `dbt build --profiles-dir .` directly. It must stop with
   `SYNTHEA_CSV did not reach dbt`.
4. Load `ohdsihades/1.23.0` and run `Rscript private_cdm.R`. Compare the counts
   with the workshop README.
5. Create `CDMV5.5.csv` with `psql`, then with `run_sql.py`. The files must match.

## Why exported variables are lost

`sciget` starts containers with Apptainer's `--cleanenv`. It forwards only
`DISPLAY` and names listed in a catalog's `passEnv` or a tool's `pass_env`.
Other variables need an `APPTAINERENV_` prefix. The desktop startup hook adds
that prefix for the `PG*` settings and shared mount paths, but it runs before a
trainee sets `SYNTHEA_CSV`. `workshop.py` sets the prefix on every run.

Do not set `APPTAINERENV_SYNTHEA_CSV` on the notebook pod. A trainee's own
`SYNTHEA_CSV` would then be ignored again.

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

# AI Ready notebook sessions

On Play Australia, choose **Data Science (AI Ready)**, then **AI Ready Workshop** in
the JupyterLab Launcher. See [Start a research workspace](../getting-started.md)
for sign-in, the first notebook and returning to a session.

The rest of this runbook describes the optional standalone
[AI Ready workshop stack](https://github.com/IntersectAustralia/ai-ready-containers)
built from `images/ai-ready`. Its startup hooks, service configuration and
default page apply to that image. Confirm the deployed image before changing
a workshop embedded in a SciDesktop environment.

Example CPU-only profiles for the standalone image follow.

| Profile | CPU limit | RAM limit | CPU request | RAM request |
| --- | --- | --- | --- | --- |
| Small (Default Environment) | 4 | 8G | 2 | 8G |
| Medium | 8 | 16G | 4 | 16G |
| Large | 16 | 32G | 8 | 32G |

The limits apply to the whole session, including AI Ready's background
services. Medium is a useful starting point for workshop
DAGs that train models while JupyterLab is in use. Airflow runs one task at a
time and permits one active run per DAG to bound background memory use.

## Choose an environment

On the server options page, select a resource profile and its **Notebook
environment**. The default is configured by the site. Save your work and
stop your running server before choosing another environment. For a size
change, check **Resources** on Home for live resize options. Each environment mounts your
home at `/home/jovyan`. SciDesktop flavours open JupyterLab. Select **Desktop**
in the Launcher to open the browser desktop. The first launch on a worker
can take longer while the worker pulls and unpacks the image.

AI Ready opens the **AI Ready Workshop** page. Choose **JupyterLab** for the
workshop notebooks, **Airflow** to run pipelines, or **MLflow** to view
experiment results. The tools open in new browser tabs. In JupyterLab, click
**+** above the file browser to open the Launcher. Its **AI Ready** section
has icons for the three tools and the **Workshop dashboard**.

The workshop examples are under `~/ai-ready/notebooks`. DAGs, shared Python
code, and datasets are adjacent folders. The MLflow client in notebooks and
Airflow tasks points at the session's own tracking server.

## Service isolation and persistence

`images/ai-ready/Dockerfile` pins the upstream workshop source commit. It
installs that source's Python requirements and Apache Airflow 3.1.8 in a
separate virtual environment. It upgrades `ipywidgets` to 8.x (relaxing
`stmol 0.0.9`'s stale `ipywidgets==7.6.3` pin so notebook widgets and
`tqdm.auto` progress bars work in JupyterLab 4 without `TqdmWarning`), and a
narrow compatibility patch adds the tree type to the workshop's serialization
allow-list for models it trains itself. A single notebook container runs
JupyterLab, Airflow's API, scheduler, DAG processor and triggerer, MLflow, and
Postgres 15.

Jupyter Server Proxy replaces the upstream nginx gateway. Airflow and MLflow
listen on loopback and are available only through the authenticated notebook
server. The workshop page uses the same login and links under the current
notebook's URL. Airflow's all-admins mode grants the owner control over their private
Airflow instance. Do not expose ports 8080, 5000, or 5432 through a Service or
ingress. There is no shared workshop password or shared database.

Examples are copied into `~/ai-ready` only when the destination file is missing.
User edits survive restarts and image updates. Postgres databases, Airflow
state and logs, MLflow artifacts, and generated credentials live under
`~/.ai-ready` on the home PVC. Treat that directory as private application
data. Deleting it loses the session's service state. Back up the whole home PVC
to preserve the database and its credentials together.

Stopping the notebook stops all services. On restart, the launcher migrates
the Airflow database and preserves the existing workshop variables. If any
service exits, the launcher stops the session so failures appear in notebook
logs instead of leaving a partly functioning stack.

## Build and validate an image

The `Build AI Ready notebook image` GitHub Actions workflow builds and tests
the image before publishing `ghcr.io/neurodesk/ai-ready:<commit-sha>`. It checks
the default landing page, the Launcher links and icons, and authentication for
all three tools under a nested user URL. It also writes an MLflow experiment,
restarts the container, and verifies the experiment and example notebooks survived. A real
workshop training DAG must also complete successfully through the authenticated
Airflow API, including logging its model runs to MLflow. Image publication checks use a fixed budget of 2 CPUs and 4 GB RAM.

For a local build:

```bash
docker build -t neurocloud-ai-ready:test images/ai-ready
```

Use the workflow's smoke-test command block to test the local image with
`IMAGE=neurocloud-ai-ready:test`. It creates a disposable Docker home volume.
The test entry point is `python3 images/ai-ready/smoke.py`.

New GHCR packages default to private. Before enabling an image choice, verify
that the package allows anonymous pulls, or configure an appropriate Kubernetes
image-pull secret. Never commit registry credentials.

## Configure choices

`resources.profiles` in `config/config.yaml` defines sizes. The optional
`notebookImages` map in `config/server.yaml` supplies the same image suboptions
to every resource profile. Each entry has `displayName`, an optional `default`,
and `kubespawnerOverride`, which can set the image, command, working directory,
and environment. Keep exactly one default image. Pin published image versions
instead of using `latest`.

For each SciDesktop flavour, set `cmd: null` in `kubespawnerOverride` so the
image's startup hooks run before JupyterHub starts. The hooks configure the
desktop and the session services. Pin each flavour to a validated GHCR
manifest digest. [SciDesktop operator runbook](https://github.com/scigetorg/scidesktop/blob/main/docs/operator-runbook.md)

For AI Ready, set `AI_READY_PUBLIC_ORIGIN` to the public Hub origin. The launcher
combines this with `JUPYTERHUB_SERVICE_PREFIX` to configure Airflow and MLflow
under the current user's URL, sets `MLFLOW_TRACKING_URI` to that public MLflow
URL (while `ai_ready_mlflow_loopback` routes in-container Python requests for
that exact prefix directly to the private loopback server on `127.0.0.1:5000`),
and passes the origin to MLflow for both `--allowed-hosts` and
`--cors-allowed-origins` so browser `POST` requests (such as listing runs and
saving changes) succeed without a separate `MLFLOW_SERVER_CORS_ALLOWED_ORIGINS`
variable. The image opens `/ai-ready/` by default.
Other environments can omit `notebookImages`
and retain their existing image behavior. Keep `charts/apps/config/` in sync
with `config/`; this branch uses a symlink.

## Warm notebook images

The continuous image puller always warms the default single-user image.
On SciGet, `prePullNotebookImages: all` in `config/server.yaml` adds every
`notebookImages` choice to the puller on each 200 GiB notebook worker. New
choices enter the pull list when Argo CD syncs. New workers pull the images when
they join the cluster.

Other deployments can set `prePullNotebookImages` to a list of tagged choices
from `notebookImages`. An empty list warms only the default image. Omitting
the setting leaves upstream profile pre-pulling enabled.

Workers share each SciDesktop base layer across their local images. Check
`.node.runtime.imageFs` in the worker's kubelet `stats/summary` before adding an
image. Allow room for compressed layers and the unpacked filesystem above
kubelet's free-space thresholds.

After changing choices, render `charts/apps` and the resulting `charts/jupyter`
values. Confirm each choice appears under every resource profile and inspect
the continuous image puller's init containers. Push to the deployment branch
and wait for Argo CD to report `Synced` and `Healthy`. Start a disposable
session to check the new image on the cluster.

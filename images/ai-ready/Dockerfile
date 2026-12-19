FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ARG UPSTREAM_REVISION=26250b89d323c9981fc1a88c9fe2c0f69993b58d
ARG UPSTREAM_SHA256=1d56fd33eaaa535b0ba812c6b909f8a15a5636ab772d2738e8615ef96c4b835a
LABEL org.opencontainers.image.source="https://github.com/scigetorg/sciget-cloud" \
      org.opencontainers.image.description="Intersect AI Ready workshop stack for JupyterHub" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HOME=/home/jovyan \
    PATH=/usr/lib/postgresql/15/bin:$PATH \
    OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      postgresql-15 tini curl ca-certificates libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 --shell /bin/bash jovyan
RUN curl -fsSL "https://codeload.github.com/IntersectAustralia/ai-ready-containers/tar.gz/${UPSTREAM_REVISION}" \
      -o /tmp/ai-ready-upstream.tar.gz \
    && echo "${UPSTREAM_SHA256}  /tmp/ai-ready-upstream.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/ai-ready-upstream.tar.gz -C /opt \
    && rm -f /tmp/ai-ready-upstream.tar.gz \
    && mv "/opt/ai-ready-containers-${UPSTREAM_REVISION}" /opt/ai-ready-upstream \
    && printf '%s\n' "$UPSTREAM_REVISION" > /opt/ai-ready-upstream/REVISION

# Airflow has its own dependency set. Keep it separate from notebook packages.
# stmol 0.0.9 pins ipywidgets==7.6.3, which fails to import on Python 3.12 /
# IPython 9 (missing ipython_genutils) and breaks JupyterLab 4 widgets and
# tqdm.auto progress bars. Upgrade ipywidgets to 8.x and relax stmol's stale
# metadata pin so pip check stays strict for all other dependencies.
RUN pip install -r /opt/ai-ready-upstream/docker/base/requirements.txt \
      'jupyterhub==5.5.5' 'jupyterlab>=4.2,<5' 'jupyter-server-proxy==4.4.0' \
      'jupyter-app-launcher==0.3.3' \
    && pip install 'ipywidgets==8.1.9' \
    && python -c 'from pathlib import Path; import importlib.metadata as m; p = Path(m.distribution("stmol")._path) / "METADATA"; s = p.read_text(); old = "Requires-Dist: ipywidgets (==7.6.3)\n"; assert s.count(old) == 1; p.write_text(s.replace(old, "Requires-Dist: ipywidgets (>=7.6.3)\n", 1))' \
    && python -m venv /opt/airflow-env \
    && /opt/airflow-env/bin/pip install 'apache-airflow[postgres]==3.1.8' \
      -r /opt/ai-ready-upstream/docker/airflow/requirements.txt \
    && pip check && /opt/airflow-env/bin/pip check

# The workshop serializes its own trained tree model. Recent skops versions
# require this concrete type alongside the upstream calibration types.
RUN python - <<'PYTHON'
from pathlib import Path
path = Path("/opt/ai-ready-upstream/content/src/vep_pipeline.py")
source = path.read_text()
needle = "            skops_trusted_types=[\n"
assert source.count(needle) == 1
path.write_text(source.replace(needle, needle + '                "sklearn.tree._tree.Tree",\n'))
PYTHON

COPY start.py /usr/local/bin/start-ai-ready
COPY jupyter_server_config.py ai_ready_dashboard.py ai_ready_dashboard.html ai_ready_mlflow_loopback.py /opt/ai-ready/
COPY jp_app_launcher_ai_ready.yaml ai_ready_workshop.svg /usr/local/share/jupyter/jupyter_app_launcher/
# JupyterLab decodes icon SVG strings as URIs. Escape literal percentages as XML entities.
RUN set -e; for app in jupyterlab airflow mlflow; do \
      sed 's/%/\&#37;/g' "/opt/ai-ready-upstream/docker/nginx/html/img/$app.svg" \
        > "/usr/local/share/jupyter/jupyter_app_launcher/$app.svg"; \
    done
RUN set -e; for site in /usr/local/lib/python3.12/site-packages /opt/airflow-env/lib/python3.12/site-packages; do \
      printf '/opt/ai-ready\nimport ai_ready_mlflow_loopback; ai_ready_mlflow_loopback.install()\n' \
        > "$site/ai_ready_mlflow_loopback.pth"; \
      chmod 644 "$site/ai_ready_mlflow_loopback.pth"; \
    done
RUN chmod 755 /usr/local/bin/start-ai-ready /opt/ai-ready \
    && chmod 644 /opt/ai-ready/*.py /opt/ai-ready/*.html \
    && chmod 644 /usr/local/share/jupyter/jupyter_app_launcher/*
USER 1000:100
WORKDIR /home/jovyan
EXPOSE 8888
ENTRYPOINT ["/usr/bin/tini", "-g", "--"]
CMD ["start-ai-ready"]

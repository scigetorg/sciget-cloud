# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Session image of the trusted research environment. One image, two commands:
# /opt/tre/gateway.sh and /opt/tre/session.sh. README.md has the contract.
FROM ghcr.io/scigetorg/omopdesktop@sha256:a52a8e9100f9188c7833cb85b04b934a8768e813d858381297f64aff7bd618a7

USER root
# Packages come from a dated, signed snapshot of the Ubuntu archive.
ARG APT_SNAPSHOT=20261223T000000Z
RUN apt-get update --snapshot "${APT_SNAPSHOT}" \
    && apt-get install -y --no-install-recommends --snapshot "${APT_SNAPSHOT}" postgresql-client x11-utils \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=a+rX,go-w rootfs/ /
RUN /opt/selkies/bin/python /opt/tre/patch_selkies.py \
    && /opt/selkies/bin/python -m compileall -q -f /opt/selkies/lib/python3.*/site-packages/selkies \
    && install -d -m 0755 /run/tre /tmp/.X11-unix \
    && /opt/selkies/bin/python /opt/tre/check_build.py \
    && rm /opt/tre/*.py /opt/tre/reviewed.sha256 \
    && psql --version && command -v xprop
USER 1000

# Neutral, so that a container's `args` (KubeSpawner's `cmd`) picks the half.
ENTRYPOINT ["/usr/bin/tini", "-g", "--"]
CMD ["/opt/tre/session.sh"]
HEALTHCHECK NONE

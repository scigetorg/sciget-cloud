FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747 AS builder

ARG LXCFS_VERSION=6.0.6
ARG LXCFS_SHA256=386339ba4cde289b0f6df4fe7a614caa1e45dd91bc0200b4aff6c51bf9d5ef9e

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      gcc \
      libfuse3-dev \
      meson \
      ninja-build \
      pkg-config \
      python3-jinja2 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN curl -fsSL "https://github.com/lxc/lxcfs/releases/download/v${LXCFS_VERSION}/lxcfs-${LXCFS_VERSION}.tar.gz" -o lxcfs.tar.gz && \
    echo "${LXCFS_SHA256}  lxcfs.tar.gz" | sha256sum -c - && \
    tar -xzf lxcfs.tar.gz && \
    cd "lxcfs-${LXCFS_VERSION}" && \
    meson setup build --prefix=/usr -Dinit-script=sysvinit -Ddocs=false -Dtests=false && \
    ninja -C build && \
    DESTDIR=/out ninja -C build install

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747

LABEL org.opencontainers.image.source="https://github.com/scigetorg/sciget-cloud"
LABEL org.opencontainers.image.description="Prebuilt LXCFS 6.0.6 LTS daemon for SciGet Cloud container resource virtualization"

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      bash \
      gawk \
      libfuse3-4 \
      mount \
      util-linux && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/usr/ /usr/
COPY entrypoint.sh /usr/local/bin/lxcfs-entrypoint.sh
RUN chmod 0755 /usr/local/bin/lxcfs-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/lxcfs-entrypoint.sh"]

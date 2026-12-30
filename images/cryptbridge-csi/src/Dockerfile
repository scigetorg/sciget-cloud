# Modified by SciGet Contributors from upstream commit c0b3e12c: add the license text.
FROM golang:1.26-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/cryptbridge-csi/cryptbridge-csi/internal/driver.Version=${VERSION}" -o /cryptbridge ./cmd/cryptbridge

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates cryptsetup-bin dmsetup util-linux mount e2fsprogs xfsprogs \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /cryptbridge /cryptbridge
COPY LICENSE /usr/share/doc/cryptbridge-csi/LICENSE
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="CryptBridge CSI" \
    org.opencontainers.image.version="${VERSION}" \
    org.opencontainers.image.revision="${REVISION}" \
    org.opencontainers.image.licenses="Apache-2.0"
ENTRYPOINT ["/cryptbridge"]

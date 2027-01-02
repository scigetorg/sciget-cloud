# Builds a static, non-root OHDSI Ares Vue SPA image served by nginx-unprivileged.
# Achilles + DataQualityDashboard + AresIndexer static JSON/CSV outputs are mounted at
# runtime onto /var/lib/ares-data (served at /ares/data/ by charts/omop/templates/ares.yaml).
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS builder

ARG ARES_REPO=https://github.com/OHDSI/Ares.git
ARG ARES_COMMIT=f44a6dc99e6a399b53710f61eef4c8578e4d1771

RUN apk add --no-cache git python3 make g++
WORKDIR /src
RUN git init . \
  && git remote add origin "${ARES_REPO}" \
  && git fetch --depth 1 origin "${ARES_COMMIT}" \
  && git checkout --detach FETCH_HEAD

COPY patches/ /patches/
RUN git apply --check /patches/*.patch \
  && git apply /patches/*.patch
COPY --chmod=0644 env.json /src/frontend/public/env/env.json

RUN npm ci --workspace=frontend

COPY tests/ /tests/
RUN node /tests/cohorts.test.cjs

RUN NODE_OPTIONS="--max-old-space-size=4096" npm run build --workspace=frontend -- --base=/ares/ \
  && chmod -R a+rX /src/dist \
  && test -f /src/dist/index.html \
  && node -e 'const e = require("/src/dist/env/env.json"); if (e.USE_ANNOTATIONS_API !== false || e.ARES_API_URL !== "" || e.DUCKDB_ENABLED !== false || e.WEB_API_ENABLED !== false) { console.error("unexpected env.json", e); process.exit(1); }'

FROM nginxinc/nginx-unprivileged:1.30-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03

COPY --from=builder /src/dist /usr/share/nginx/html/ares

USER 101:101
EXPOSE 8080

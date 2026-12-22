#!/usr/bin/env bash
# Smoke test for the patched OHDSI WebAPI image.
# Verifies that with SECURITY_ALLOWANONYMOUSACCESS=false:
#   1. /WebAPI/info returns 200.
#   2. /WebAPI/source/sources fails closed with 401 {"message":"Unauthorized"}.
#   3. /WebAPI/user/login/otc?code=<unknown-uuid> reaches LoginController.OTC
#      and returns 401 with "Invalid or expired code" (NOT Spring Security 401).
#   4. /WebAPI/user/login/otc?code=<valid-uuid> returns 200 with the stored JWT,
#      marks the code revoked, and rejects a replay with 401.

set -euo pipefail

IMAGE="${1:-webapi-otc-test:local}"
PG_IMAGE="postgres:16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa"
NET="webapi-smoke-net-$$"
PG_NAME="webapi-smoke-pg-$$"
APP_NAME="webapi-smoke-app-$$"

cleanup() {
  docker rm -f "$APP_NAME" "$PG_NAME" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create "$NET" >/dev/null

docker run -d --name "$PG_NAME" --network "$NET" \
  -e POSTGRES_DB=webapi \
  -e POSTGRES_USER=ohdsi_admin_user \
  -e POSTGRES_PASSWORD=smoke-admin-pw \
  "$PG_IMAGE" >/dev/null

for _ in $(seq 1 30); do
  if docker exec -e PGPASSWORD=smoke-admin-pw "$PG_NAME" psql -h 127.0.0.1 -U ohdsi_admin_user -d webapi -c "SELECT 1" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker exec -e PGPASSWORD=smoke-admin-pw "$PG_NAME" psql -h 127.0.0.1 -U ohdsi_admin_user -d webapi -v ON_ERROR_STOP=1 -c "CREATE SCHEMA IF NOT EXISTS webapi;" >/dev/null

docker run -d --name "$APP_NAME" --network "$NET" -p 127.0.0.1:0:8080 \
  -e JAVA_OPTS="-Xms512m -Xmx1g" \
  -e DATASOURCE_DRIVERCLASSNAME=org.postgresql.Driver \
  -e DATASOURCE_URL="jdbc:postgresql://${PG_NAME}:5432/webapi?currentSchema=webapi" \
  -e DATASOURCE_USERNAME=ohdsi_admin_user \
  -e DATASOURCE_PASSWORD=smoke-admin-pw \
  -e DATASOURCE_OHDSI_SCHEMA=webapi \
  -e SPRING_JPA_PROPERTIES_HIBERNATE_DEFAULT_SCHEMA=webapi \
  -e SPRING_BATCH_REPOSITORY_TABLEPREFIX=webapi.batch_ \
  -e SPRING_FLYWAY_URL="jdbc:postgresql://${PG_NAME}:5432/webapi?currentSchema=webapi" \
  -e SPRING_FLYWAY_USER=ohdsi_admin_user \
  -e SPRING_FLYWAY_PASSWORD=smoke-admin-pw \
  -e FLYWAY_DATASOURCE_USERNAME=ohdsi_admin_user \
  -e FLYWAY_DATASOURCE_PASSWORD=smoke-admin-pw \
  -e SPRING_FLYWAY_SCHEMAS=webapi \
  -e SPRING_FLYWAY_TABLE=flyway_schema_history \
  -e SPRING_FLYWAY_BASELINE_VERSION=3.0.0 \
  -e FLYWAY_BASELINE_VERSION=3.0.0 \
  -e SPRING_FLYWAY_PLACEHOLDERS_OHDSISCHEMA=webapi \
  -e SECURITY_ALLOWANONYMOUSACCESS=false \
  -e SECURITY_JWT_ALGORITHM=HS256 \
  -e SECURITY_JWT_SECRET="smoke-test-jwt-secret-at-least-32-bytes-long" \
  -e SECURITY_AUTH_DB_ENABLED=false \
  -e SECURITY_AUTH_OIDC_ENABLED=false \
  "$IMAGE" >/dev/null

PORT=$(docker port "$APP_NAME" 8080/tcp | head -n1 | awk -F: '{print $NF}')
BASE="http://127.0.0.1:${PORT}/WebAPI"

ready=0
for _ in $(seq 1 90); do
  if curl -fsS "${BASE}/info" >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! docker ps --filter "name=^/${APP_NAME}$" --format '{{.Names}}' | grep -q "^${APP_NAME}$"; then
    echo "WebAPI container exited prematurely:" >&2
    docker logs "$APP_NAME" | tail -n 60 >&2
    exit 1
  fi
  sleep 2
done
if [ "$ready" -ne 1 ]; then
  echo "WebAPI did not become ready within 180s:" >&2
  docker logs "$APP_NAME" | tail -n 60 >&2
  exit 1
fi

echo "1. Checking /WebAPI/source/sources fails closed (401 Unauthorized)..."
src_body=$(mktemp)
src_code=$(curl -sS -o "$src_body" -w '%{http_code}' "${BASE}/source/sources")
cat "$src_body"; echo ""
[ "$src_code" = "401" ] || { echo "Expected 401 on /source/sources, got $src_code" >&2; exit 1; }
grep -q '"Unauthorized"' "$src_body" || { echo "Expected Unauthorized message on /source/sources" >&2; exit 1; }
rm -f "$src_body"

echo "2. Checking /WebAPI/user/login/otc reaches LoginController.OTC (not Spring Security)..."
otc_body=$(mktemp)
otc_code=$(curl -sS -o "$otc_body" -w '%{http_code}' "${BASE}/user/login/otc?code=00000000-0000-0000-0000-000000000000")
cat "$otc_body"; echo ""
[ "$otc_code" = "401" ] || { echo "Expected 401 for unknown OTC, got $otc_code" >&2; exit 1; }
grep -q 'Invalid or expired code' "$otc_body" || { echo "Expected 'Invalid or expired code' from LoginController.OTC" >&2; exit 1; }
rm -f "$otc_body"

echo "2b. Checking non-GET methods on /WebAPI/user/login/otc are denied by Spring Security..."
for method in HEAD POST PUT DELETE; do
  m_body=$(mktemp)
  if [ "$method" = "HEAD" ]; then
    m_code=$(curl -sS --max-time 15 -I -o "$m_body" -w '%{http_code}' "${BASE}/user/login/otc?code=00000000-0000-0000-0000-000000000000")
  else
    m_code=$(curl -sS --max-time 15 -X "$method" -o "$m_body" -w '%{http_code}' "${BASE}/user/login/otc?code=00000000-0000-0000-0000-000000000000")
  fi
  if [ "$m_code" != "401" ] && [ "$m_code" != "403" ]; then
    echo "Expected 401 or 403 for $method /user/login/otc, got $m_code: $(cat "$m_body")" >&2
    rm -f "$m_body"
    exit 1
  fi
  if grep -q 'Invalid or expired code' "$m_body"; then
    echo "Expected $method /user/login/otc to be blocked before LoginController.OTC" >&2
    rm -f "$m_body"
    exit 1
  fi
  rm -f "$m_body"
done

echo "3. Checking valid OTC redemption (200 OK + Cache-Control: no-store + single-use revocation)..."
TEST_UUID="11111111-2222-3333-4444-555555555555"
docker exec "$PG_NAME" psql -U ohdsi_admin_user -d webapi -v ON_ERROR_STOP=1 -c "
  INSERT INTO webapi.sec_one_time_code (code, login, origin, jwt_token, created_at, expires_at, revoked)
  VALUES ('${TEST_UUID}', 'aaf:smoke@example.org', 'OIDC', 'smoke-test-jwt-value', NOW(), NOW() + INTERVAL '5 minutes', FALSE);
" >/dev/null

ok_hdr=$(mktemp)
ok_body=$(mktemp)
ok_code=$(curl -sS -D "$ok_hdr" -o "$ok_body" -w '%{http_code}' "${BASE}/user/login/otc?code=${TEST_UUID}")
cat "$ok_body"; echo ""
[ "$ok_code" = "200" ] || { echo "Expected 200 for valid OTC, got $ok_code" >&2; exit 1; }
grep -q '"smoke-test-jwt-value"' "$ok_body" || { echo "Expected stored JWT in OTC response" >&2; exit 1; }
grep -qiE '^cache-control:.*no-store' "$ok_hdr" || { echo "Expected Cache-Control: no-store on 200 OTC response; got:" >&2; cat "$ok_hdr" >&2; exit 1; }
rm -f "$ok_hdr" "$ok_body"

replay_body=$(mktemp)
replay_code=$(curl -sS -o "$replay_body" -w '%{http_code}' "${BASE}/user/login/otc?code=${TEST_UUID}")
cat "$replay_body"; echo ""
[ "$replay_code" = "401" ] || { echo "Expected 401 on OTC replay, got $replay_code" >&2; exit 1; }
grep -q 'Invalid or expired code' "$replay_body" || { echo "Expected 'Invalid or expired code' on replay" >&2; exit 1; }
rm -f "$replay_body"

echo "ALL WEBAPI OTC SMOKE CHECKS PASSED."

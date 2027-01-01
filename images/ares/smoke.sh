#!/usr/bin/env bash
# Smoke-test a built OHDSI Ares image with the real rendered charts/omop nginx.conf
# against both empty and populated /var/lib/ares-data fixtures, plus an optional
# headless browser check when Playwright/Chromium is available.
set -euo pipefail

IMAGE="${1:?usage: smoke.sh <ares-image-ref>}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

tmp="$(mktemp -d)"
cid=""
cleanup() {
  if [ -n "${cid}" ]; then
    docker rm -f "${cid}" >/dev/null 2>&1 || true
  fi
  rm -rf "${tmp}"
}
trap cleanup EXIT

# Render the real nginx.conf from charts/omop so nginx config and SPA stay tested together.
python3 - "${REPO_ROOT}" "${tmp}/nginx.conf" <<'PY'
import pathlib, subprocess, sys, yaml

repo, out_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
proc = subprocess.run(
    [
        "helm", "template", "omop", "charts/omop", "-n", "omop",
        "--set", "existingSecret=omop-secrets",
        "--set", "domain=omop.example.org",
        "--set", "email=ops@example.org",
    ],
    cwd=repo,
    capture_output=True,
    text=True,
    check=True,
)
for doc in yaml.safe_load_all(proc.stdout):
    if doc and doc.get("kind") == "ConfigMap" and doc["metadata"]["name"] == "omop-ares-config":
        out_path.write_text(doc["data"]["nginx.conf"], encoding="utf-8")
        out_path.with_name("sciget-layout.css").write_text(doc["data"]["sciget-layout.css"], encoding="utf-8")
        out_path.with_name("reports.html").write_text(doc["data"]["reports.html"], encoding="utf-8")
        break
else:
    raise SystemExit("omop-ares-config not found in rendered chart")
PY

mkdir -p "${tmp}/empty-data" "${tmp}/fixture-data/CDM1/20260101"
cat > "${tmp}/fixture-data/index.json" <<'JSON'
{"sources":[{"cdm_source_key":"CDM1","cdm_source_name":"Test CDM","cdm_source_abbreviation":"CDM1","releases":[{"release_id":"20260101","release_name":"2026-01-01","dqd_execution_date":"2026-01-01","count_person":100,"count_data_quality_issues":0}]}]}
JSON
printf 'a,b\n1,2\n' > "${tmp}/fixture-data/network-performance.csv"
printf '{"chart":[]}\n' > "${tmp}/fixture-data/CDM1/notes.json"
printf 'x,y\n3,4\n' > "${tmp}/fixture-data/CDM1/20260101/cdmsource.csv"
printf 'domain,count_records\nMeasurement,120\nObservation,35\n' > "${tmp}/fixture-data/CDM1/20260101/records-by-domain.csv"
cat > "${tmp}/fixture-data/CDM1/20260101/person.json" <<'JSON'
{
  "SUMMARY": [{"ATTRIBUTE_VALUE":"Test CDM"},{"ATTRIBUTE_VALUE":"100"}],
  "GENDER_DATA": [{"CONCEPT_NAME":"MALE","COUNT_VALUE":48},{"CONCEPT_NAME":"FEMALE","COUNT_VALUE":52}],
  "AGE_GENDER_DATA": [{"AGE":35,"CONCEPT_NAME":"MALE","COUNT_VALUE":48},{"AGE":35,"CONCEPT_NAME":"FEMALE","COUNT_VALUE":52}],
  "BIRTH_YEAR_DATA": [{"YEAR":"1991","COUNT_PERSON":100}],
  "RACE_DATA": [{"CONCEPT_NAME":"Unknown","COUNT_VALUE":100}],
  "ETHNICITY_DATA": [{"CONCEPT_NAME":"Unknown","COUNT_VALUE":100}]
}
JSON
printf 'secret\n' > "${tmp}/fixture-data/secret.txt"
ln -s /etc/passwd "${tmp}/fixture-data/escape.json"
chmod -R a+rX "${tmp}"

# Validate nginx.conf syntax directly inside the built image.
docker run --rm --entrypoint nginx \
  -v "${tmp}/nginx.conf:/etc/nginx/nginx.conf:ro" \
  -v "${tmp}/empty-data:/var/lib/ares-data:ro" \
  "${IMAGE}" -t

start_container() {
  local data_dir="$1"
  if [ -n "${cid}" ]; then
    docker rm -f "${cid}" >/dev/null 2>&1 || true
    cid=""
  fi
  cid="$(docker run -d -p 127.0.0.1::8080 \
    --read-only \
    --tmpfs /tmp:rw,nosuid,nodev \
    --tmpfs /var/cache/nginx:rw,nosuid,nodev \
    -v "${tmp}/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "${tmp}/sciget-layout.css:/usr/share/nginx/html/ares/sciget-layout.css:ro" \
    -v "${tmp}/reports.html:/usr/share/nginx/html/ares/reports.html:ro" \
    -v "${data_dir}:/var/lib/ares-data:ro" \
    "${IMAGE}")"
  # Keep cid in the parent shell so the exit trap removes the container.
  port="$(docker port "${cid}" 8080/tcp | head -n 1 | awk -F: '{print $NF}')"
  for _ in $(seq 1 40); do
    if curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  docker logs "${cid}" >&2 || true
  return 1
}

assert_status() {
  local url="$1" expected="$2"
  local got
  got="$(curl -s -o /dev/null -w '%{http_code}' "${url}")"
  if [ "${got}" != "${expected}" ]; then
    echo "FAIL: ${url} returned HTTP ${got}, expected ${expected}" >&2
    exit 1
  fi
}

# 1. Empty PVC checks
start_container "${tmp}/empty-data"
base="http://127.0.0.1:${port}"
assert_status "${base}/ares/" 200
curl -fsS "${base}/ares/" | grep -Fq 'href="/ares/sciget-layout.css"'
curl -fsS "${base}/ares/sciget-layout.css" | cmp - "${tmp}/sciget-layout.css"
curl -fsS "${base}/ares/reports.html?view=quality" | grep -Fq '<h1>Published reports</h1>'
assert_status "${base}/ares/data/index.json" 404
for notes in notes.json CDM1/notes.json; do
  test "$(curl -fsS "${base}/ares/data/${notes}")" = '{}'
  headers="$(curl -fsSI "${base}/ares/data/${notes}")"
  grep -qi '^content-type: application/json' <<<"${headers}"
  grep -qi '^cache-control:.*no-store' <<<"${headers}"
  grep -qi '^x-content-type-options:.*nosniff' <<<"${headers}"
done
assert_status "${base}/ares/data/.staging/notes.json" 403
assert_status "${base}/ares/data/CDM1/20260101/notes.json" 404
assert_status "${base}/ares/data/CDM1/20260101/cohort_index.csv" 404
assert_status "${base}/ares/assets/does-not-exist.js" 404

shell_headers="$(curl -fsSI "${base}/ares/")"
grep -qi '^cache-control:.*no-cache' <<<"${shell_headers}"
grep -qi '^x-content-type-options:.*nosniff' <<<"${shell_headers}"
grep -qi '^x-frame-options:.*SAMEORIGIN' <<<"${shell_headers}"
grep -qi "^content-security-policy:.*frame-ancestors 'self'" <<<"${shell_headers}"
grep -qi "^content-security-policy:.*connect-src 'self'" <<<"${shell_headers}"

env_json="$(curl -fsS "${base}/ares/env/env.json")"
python3 - "${env_json}" <<'PY'
import json, sys
cfg = json.loads(sys.argv[1])
assert cfg["USE_ANNOTATIONS_API"] is False, cfg
assert cfg["ARES_API_URL"] == "", cfg
assert cfg["DUCKDB_ENABLED"] is False, cfg
assert cfg["WEB_API_ENABLED"] is False, cfg
PY

# Optional headless browser verification against empty PVC (must not crash or load wasm).
# Set ARES_BROWSER_CHECK=1 (as CI does) to require Chrome + Node instead of skipping.
chrome="$(command -v chromium || command -v google-chrome || true)"
if [ "${ARES_BROWSER_CHECK:-0}" = "1" ]; then
  if [ -z "${chrome}" ] || ! command -v node >/dev/null 2>&1; then
    echo "FAIL: ARES_BROWSER_CHECK=1 requires chromium/google-chrome and node on PATH" >&2
    exit 1
  fi
fi
if [ -n "${chrome}" ] && command -v node >/dev/null 2>&1; then
  echo "Running headless Chromium crash check against empty Ares PVC..."
  node - "${base}/ares/" "${chrome}" "${tmp}/chrome-profile" "${tmp}" <<'NODE'
const { spawn } = require("child_process");
const { copyFileSync, cpSync } = require("fs");

const url = process.argv[2];
const chromeBin = process.argv[3];
const userDataDir = process.argv[4];
const proc = spawn(chromeBin, [
  "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-gpu-sandbox",
  "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
  "--remote-debugging-port=0",
  `--user-data-dir=${userDataDir}`,
  "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });

async function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function run() {
  let stderr = "";
  const wsUrl = await new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error("Chromium CDP endpoint did not start:\n" + stderr.slice(-800))),
      30000,
    );
    proc.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
      const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
    proc.on("error", (err) => { clearTimeout(timer); reject(err); });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited early (${code}):\n${stderr.slice(-800)}`));
    });
  });

  const ws = new WebSocket(wsUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let nextId = 1;
  const pending = new Map();
  const requests = [];
  const exceptions = [];
  let crashed = false;
  let sessionId = null;

  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data.toString());
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(msg.error.message));
      else resolve(msg.result);
    } else if (msg.sessionId === sessionId) {
      if (msg.method === "Network.requestWillBeSent") {
        requests.push(msg.params.request.url);
      } else if (msg.method === "Runtime.exceptionThrown") {
        exceptions.push(msg.params.exceptionDetails?.text || "exception");
      } else if (msg.method === "Inspector.targetCrashed") {
        crashed = true;
      }
    }
  };
  const send = (method, params = {}, sid = undefined) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    const payload = { id, method, params };
    if (sid) payload.sessionId = sid;
    ws.send(JSON.stringify(payload));
  });

  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  ({ sessionId } = await send("Target.attachToTarget", { targetId, flatten: true }));

  await send("Page.enable", {}, sessionId);
  await send("Network.enable", {}, sessionId);
  await send("Runtime.enable", {}, sessionId);
  await send("Page.navigate", { url }, sessionId);

  // Poll up to 20s for the clean missing-index UI, then hold 2s to ensure stability.
  let text = "";
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    if (crashed) throw new Error("Browser renderer crashed (targetCrashed)!");
    const evalRes = await send("Runtime.evaluate", {
      expression: "document.body ? document.body.innerText : ''",
      returnByValue: true,
    }, sessionId);
    text = evalRes.result.value || "";
    if (text.includes("Index file is missing")) break;
    await sleep(250);
  }
  await sleep(2000);

  if (crashed) throw new Error("Browser renderer crashed (targetCrashed)!");
  if (!text.includes("Index file is missing")) {
    throw new Error("Expected 'Index file is missing' UI message within 20s, got: " + JSON.stringify(text));
  }

  // Populate only the temporary fixture, then navigate from Home to a real
  // network overview. Check control bounds as well as the document width.
  const fixtures = process.argv[5];
  copyFileSync(fixtures + "/fixture-data/index.json", fixtures + "/empty-data/index.json");
  cpSync(fixtures + "/fixture-data/CDM1", fixtures + "/empty-data/CDM1", { recursive: true });
  const mobile = { width: 390, height: 844, mobile: true, deviceScaleFactor: 1 };
  await send("Emulation.setDeviceMetricsOverride", mobile, sessionId);
  await send("Page.navigate", { url: url + "?populated" }, sessionId);
  async function evaluate(expression) {
    const { result, exceptionDetails } = await send("Runtime.evaluate", {
      expression, returnByValue: true,
    }, sessionId);
    if (exceptionDetails) throw new Error(exceptionDetails.text);
    return result.value;
  }
  async function waitFor(expression) {
    const deadline = Date.now() + 20000;
    do {
      if (await evaluate(expression)) return;
      await sleep(150);
    } while (Date.now() < deadline);
    throw new Error("Timed out waiting for " + expression);
  }
  async function checkLayout(selector) {
    const fits = await evaluate(`(() => {
      const nodes = [...document.querySelectorAll(${JSON.stringify(selector)})];
      const viewport = document.documentElement.clientWidth;
      return nodes.length > 0 && document.documentElement.scrollWidth === viewport &&
        scrollX === 0 && nodes.every(node => {
          const box = node.getBoundingClientRect();
          return box.width > 0 && box.left >= 0 && box.right <= viewport;
        });
    })()`);
    if (!fits) throw new Error("Off-screen ARES controls: " + selector);
  }
  await waitFor("location.search === '?populated' && /explore data sources/i.test(document.body?.innerText)");
  await checkLayout("#app button");
  async function press(key, windowsVirtualKeyCode, text = "") {
    const event = { key, code: key, windowsVirtualKeyCode };
    await send("Input.dispatchKeyEvent", { ...event, type: text ? "keyDown" : "rawKeyDown", text }, sessionId);
    await send("Input.dispatchKeyEvent", { ...event, type: "keyUp" }, sessionId);
  }
  await press("Tab", 9);
  await waitFor("document.activeElement.matches('button') && /explore data sources/i.test(document.activeElement.innerText) && scrollX === 0");
  await press("Enter", 13, "\r");
  await waitFor("document.querySelector('#network-data-quality-overview table')?.innerText.includes('Test CDM')");
  for (const width of [320, 390, 768, 1280]) {
    await send("Emulation.setDeviceMetricsOverride", { ...mobile, width }, sessionId);
    await checkLayout("#explorer .p-inputwrapper, #network-data-quality-overview .p-panel-title");
  }

  // The source link opens a release table with a 50rem minimum width and
  // three charts. Keep the table scrollable without widening the page.
  const overview = "#network-data-quality-overview";
  await evaluate(`document.querySelector("${overview} table a").focus()`);
  await press("Enter", 13, "\r");
  await waitFor(`document.querySelector("${overview} .basis-full tbody")?.innerText.includes("2026-01-01")`);
  for (const width of [320, 390, 768, 1280]) {
    await send("Emulation.setDeviceMetricsOverride", { ...mobile, width }, sessionId);
    // ECharts resizes asynchronously after the viewport changes.
    await waitFor(`(() => {
      const charts = [...document.querySelectorAll("${overview} canvas")];
      return charts.length >= 3 && charts.every(chart => {
        const box = chart.getBoundingClientRect();
        const panel = chart.closest(".p-panel").getBoundingClientRect();
        return box.width > 200 && box.left >= panel.left && box.right <= panel.right;
      });
    })()`);
    await checkLayout(`${overview} .p-panel, ${overview} .p-panel-title, ${overview} .p-panel-icons > .flex`);
    if (width <= 390) {
      const reachable = await evaluate(`(() => {
        const table = document.querySelector("${overview} .basis-full .p-datatable-wrapper");
        table.scrollLeft = table.scrollWidth;
        const last = table.querySelector("tbody td:last-child a").getBoundingClientRect();
        const bounds = table.getBoundingClientRect();
        return table.scrollLeft > 0 && last.left >= bounds.left && last.right <= bounds.right && scrollX === 0;
      })()`);
      if (!reachable) throw new Error("Release table's last column is unreachable at " + width);
    }
  }

  // The population link should open a populated report with readable totals.
  await evaluate(`document.querySelector("${overview} .basis-full tbody a").focus()`);
  await press("Enter", 13, "\r");
  const badges = "#app .gap-36 .p-badge";
  await waitFor(`document.querySelectorAll("${badges}").length === 3 && document.querySelectorAll("#app canvas").length >= 4`);
  for (const width of [320, 390, 768, 1280]) {
    await send("Emulation.setDeviceMetricsOverride", { ...mobile, width }, sessionId);
    await checkLayout(badges);
    const clipped = await evaluate(`[...document.querySelectorAll("${badges}")].some(badge =>
      badge.scrollHeight > badge.clientHeight || badge.scrollWidth > badge.clientWidth)`);
    if (clipped) throw new Error("Clipped population summary at " + width);
  }

  // Enter through both Data2Evidence links, including the rendered landing page.
  for (const [view, report] of [["quality", "data_quality?tab=overview"], ["characterization", "person"]]) {
    await send("Page.navigate", { url: url + "reports.html?view=" + view }, sessionId);
    const route = "#/cdm/CDM1/20260101/" + report;
    await waitFor("location.hash === " + JSON.stringify(route) + " && document.querySelector('#app')?.children.length > 0");
  }
  const wasmReqs = requests.filter((u) => u.includes(".wasm"));
  if (wasmReqs.length) throw new Error("Unexpected DuckDB WASM download: " + wasmReqs.join(", "));
  const localhostReqs = requests.filter((u) => u.includes("localhost:3000"));
  if (localhostReqs.length) throw new Error("Unexpected localhost:3000 request: " + localhostReqs.join(", "));
  if (exceptions.length) throw new Error("Uncaught page exceptions: " + exceptions.join("; "));
  ws.close();
  console.log("Headless Chromium checks passed for the empty PVC and responsive network, source and population reports.");
}

run().catch((err) => {
  console.error("FAIL:", err.message);
  process.exitCode = 1;
}).finally(() => {
  proc.kill("SIGKILL");
});
NODE
fi

# 2. Populated fixture checks (JSON + CSV + deny rules)
start_container "${tmp}/fixture-data"
base="http://127.0.0.1:${port}"
assert_status "${base}/ares/data/index.json" 200
test "$(curl -fsS "${base}/ares/data/CDM1/notes.json")" = '{"chart":[]}'
assert_status "${base}/ares/data/network-performance.csv" 200
assert_status "${base}/ares/data/CDM1/20260101/cdmsource.csv" 200
assert_status "${base}/ares/data/secret.txt" 403
assert_status "${base}/ares/data/" 403
assert_status "${base}/ares/data/CDM1/" 403

# Symlink must be rejected (403 or 404).
sym_code="$(curl -s -o /dev/null -w '%{http_code}' "${base}/ares/data/escape.json")"
case "${sym_code}" in
  403|404) ;;
  *) echo "FAIL: symlink escape.json returned ${sym_code}" >&2; exit 1 ;;
esac

json_ct="$(curl -fsSI "${base}/ares/data/index.json" | tr -d '\r' | grep -i '^content-type:')"
csv_ct="$(curl -fsSI "${base}/ares/data/network-performance.csv" | tr -d '\r' | grep -i '^content-type:')"
grep -qi 'application/json' <<<"${json_ct}"
grep -qi 'text/csv' <<<"${csv_ct}"

echo "Ares smoke checks passed."

"""Helm render validation tests for experimental charts/data2evidence."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml


REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
HELM = shutil.which("helm")
DB_URL = os.environ.get("OMOP_TEST_DATABASE_URL", "")


def _helm_template(args: list[str]) -> list[dict]:
    proc = subprocess.run(
        ["helm", "template", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"helm template failed: {proc.stderr}\n{proc.stdout}")
    return [doc for doc in yaml.safe_load_all(proc.stdout) if doc is not None]


@unittest.skipUnless(HELM, "helm binary not available on PATH")
class Data2EvidenceHelmRenderTest(unittest.TestCase):
    def test_hub_mode_blocks_password_login_and_uses_loopback_broker(self):
        docs = _helm_template(["d2e", "charts/data2evidence", "--set",
            "existingSecret=runtime,domain=d2e.example.org,jupyterhubAuth.enabled=true,"
            "jupyterhubAuth.hubPublicUrl=https://hub.example.org"])
        by_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        gateway = by_name["ConfigMap", "d2e-gateway"]["data"]["Caddyfile"]
        for path in ("/trex/auth/v1/token", "/trex/auth/v1/sync-cookie", "/d2e-login/*",
                     "/trex/admin", "/trex/auth/v1/signup", "/d2e/oauth/*"):
            self.assertNotIn(path, gateway)
        self.assertIn("/jh-auth/callback", gateway)
        self.assertIn("https://hub.example.org/hub/home", gateway)
        pod = by_name["Deployment", "d2e-trex"]["spec"]["template"]["spec"]
        env = {c["name"]: {v["name"]: v.get("value") for v in c.get("env", [])}
               for c in pod["containers"]}
        self.assertEqual(env["trex"]["TREX_NATIVE_PASSWORD_LOGIN_ENABLED"], "false")
        self.assertEqual(env["trex"]["AUTO_GRANT_RESEARCHER_BY_DATASET_CODES"], "synthetic")
        self.assertEqual(env["hub-login"]["LISTEN_HOST"], "127.0.0.1")
        self.assertNotIn("TREX__SERVICE_ROLE_KEY", env["hub-login"])
        self.assertNotIn("HUB_OAUTH_CLIENT_SECRET", env["trex"])
        hub_cm = by_name["ConfigMap", "d2e-hub-auth"]["data"]
        self.assertEqual(hub_cm["hub_login.py"],
                         (REPO_ROOT / "charts/data2evidence/files/hub_login.py").read_text())
        # Default deny and authenticated route guards stay intact.
        self.assertIn("respond 403", gateway)
        self.assertIn("respond @anonymous 401", gateway)

    def test_hub_portal_uses_the_bundled_shell_and_chart_styles_only(self):
        docs = _helm_template(["d2e", "charts/data2evidence", "--set",
            "existingSecret=runtime,domain=d2e.example.org,jupyterhubAuth.enabled=true,"
            "jupyterhubAuth.hubPublicUrl=https://hub.example.org"])
        pod = next(d["spec"]["template"]["spec"] for d in docs
                   if d["kind"] == "Deployment" and d["metadata"]["name"] == "d2e-trex")
        trex = next(c for c in pod["containers"] if c["name"] == "trex")
        init = next(c for c in pod["initContainers"] if c["name"] == "configure-usermgmt")
        self.assertEqual(init["image"], trex["image"])
        shell = "/usr/src/bundled-plugins/d2e-ui/resources/portal/index.html"
        mount = next(m for m in trex["volumeMounts"] if m["mountPath"] == shell)
        self.assertEqual(mount, {"name": "plugin-config", "mountPath": shell,
                                 "subPath": "index.html", "readOnly": True})
        script, = init["args"]
        self.assertIn(json.dumps(shell), script)
        layout = re.search(r"const layout = (.*);", script).group(1)
        self.assertEqual(json.loads(layout),
                         (REPO_ROOT / "charts/data2evidence/files/portal-layout.css").read_text())
        self.assertIn("fs.writeFileSync('/work/index.html'", script)

    @unittest.skipUnless(shutil.which("node"), "Node.js required to exercise register.cjs")
    def test_hub_provider_registration_payload(self):
        docs = _helm_template(["d2e", "charts/data2evidence", "--set",
            "existingSecret=runtime,domain=d2e.example.org,jupyterhubAuth.enabled=true,"
            "jupyterhubAuth.hubPublicUrl=https://hub.example.org"])
        by_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        register_js = by_name["ConfigMap", "d2e-hub-auth"]["data"]["register.cjs"]
        harness = """
const fs = require("node:fs");
const vm = require("node:vm");
const src = fs.readFileSync(0, "utf8");
let captured = null;
const fakeFetch = async (url, init) => {
  captured = { url, method: init.method, headers: init.headers, body: JSON.parse(init.body) };
  return { status: 204 };
};
const fakeProcess = {
  env: {
    PUBLIC_HOST: "d2e.example.org",
    HUB_PROVIDER_SECRET: "prov-secret",
    TREX__SERVICE_ROLE_KEY: "svc-role-key",
  },
};
vm.runInNewContext(src, { require, process: fakeProcess, fetch: fakeFetch, AbortSignal, console });
setImmediate(() => {
  if (!captured) process.exit(2);
  process.stdout.write(JSON.stringify(captured));
});
"""
        proc = subprocess.run(
            ["node", "-e", harness],
            input=register_js,
            capture_output=True,
            text=True,
            check=True,
        )
        req = json.loads(proc.stdout)
        self.assertEqual(req["method"], "PUT")
        self.assertEqual(req["url"], "http://127.0.0.1:33001/trex/admin/federation/providers/jupyterhub")
        self.assertEqual(req["headers"]["Authorization"], "Bearer svc-role-key")
        body = req["body"]
        self.assertEqual(body["groupsSource"], "none")
        self.assertEqual(body["issuer"], "https://d2e.example.org/jh-auth")
        self.assertNotIn("claimMap", body)
        self.assertNotIn("claim_map", body)

    def test_private_render_enforces_hardening_and_zero_egress(self):
        docs = _helm_template(
            [
                "data2evidence",
                "charts/data2evidence",
                "-n",
                "data2evidence",
                "--set",
                "existingSecret=data2evidence-secrets",
                "--set",
                "domain=d2e.example.org",
                "--set",
                "email=ops@example.org",
                "--set",
                "cdmDatabase.enabled=true",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertNotIn(("Ingress", "data2evidence"), by_kn)
        self.assertNotIn("initContainers", by_kn["Deployment", "d2e-trex"]["spec"]["template"]["spec"])

        for dep_name in ("d2e-trex", "d2e-postgres"):
            dep = by_kn[("Deployment", dep_name)]
            self.assertEqual(dep["spec"]["strategy"]["type"], "Recreate")
            pod_spec = dep["spec"]["template"]["spec"]
            self.assertFalse(pod_spec["automountServiceAccountToken"])
            self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
            self.assertIn("@sha256:", pod_spec["containers"][0]["image"])

        self.assertEqual(by_kn[("NetworkPolicy", "d2e-postgres")]["spec"]["egress"], [])
        trex_np = by_kn[("NetworkPolicy", "d2e-trex")]["spec"]
        self.assertEqual(trex_np["ingress"], [])
        self.assertFalse(
            any("ipBlock" in peer for rule in trex_np["egress"] for peer in rule.get("to", []))
        )

        for pvc in ("d2e-postgres-data", "d2e-trex-data"):
            self.assertEqual(
                by_kn[("PersistentVolumeClaim", pvc)]["metadata"]["annotations"][
                    "argocd.argoproj.io/sync-options"
                ],
                "Prune=false,Delete=false",
            )
        self.assertIn(("NetworkPolicy", "d2e-default-deny"), by_kn)
        self.assertNotIn(("CronJob", "d2e-postgres-backup"), by_kn)

    def test_postgres_backup_cronjob_and_networkpolicy_render_when_enabled(self):
        docs = _helm_template(
            [
                "data2evidence",
                "charts/data2evidence",
                "-n",
                "data2evidence",
                "--set", "existingSecret=data2evidence-secrets",
                "--set", "domain=d2e.example.org",
                "--set", "email=ops@example.org",
                "--set", "postgresBackup.enabled=true",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertIn(("CronJob", "d2e-postgres-backup"), by_kn)
        pvc = by_kn[("PersistentVolumeClaim", "d2e-postgres-backup")]
        self.assertEqual(
            pvc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
            "Prune=false,Delete=false",
        )
        np_backup = by_kn[("NetworkPolicy", "d2e-postgres-backup")]["spec"]
        self.assertEqual(np_backup["ingress"], [])
        pg_from = by_kn[("NetworkPolicy", "d2e-postgres")]["spec"]["ingress"][0]["from"]
        pg_apps = {(p.get("podSelector") or {}).get("matchLabels", {}).get("app") for p in pg_from}
        self.assertIn("d2e-postgres-backup", pg_apps)

    def test_private_gateway_bootstrap(self):
        docs = _helm_template([
            "data2evidence", "charts/data2evidence", "--set",
            "existingSecret=runtime", "--set", "domain=d2e.example.org",
        ])
        trex = next(doc for doc in docs if doc["kind"] == "Deployment"
                    and doc["metadata"]["name"] == "d2e-trex")
        container = trex["spec"]["template"]["spec"]["containers"][0]
        env = {}
        for var in container["env"]:
            name = var["name"]
            self.assertNotIn(name, env)
            if "valueFrom" in var:
                ref = var["valueFrom"]["secretKeyRef"]
                self.assertEqual(ref["name"], "runtime")
                env[name] = "placeholder"
            else:
                # Kubernetes only expands earlier environment entries.
                env[name] = re.sub(r"\$\((\w+)\)", lambda m: env[m[1]], var["value"])
        self.assertEqual(env["PG_HOST"], env["PG__HOST"])
        self.assertIn("@d2e-postgres:5432/alp", env["DATABASE_URL"])
        self.assertEqual(env["TREX_OIDC_ISSUER"], "https://d2e.example.org")
        self.assertIn("https://d2e.example.org/d2e/portal/login-callback",
                      env["TREX_OIDC_CLIENT_REDIRECT_URIS"].split(","))
        self.assertEqual(env["TREX_IDP_ENABLED"], "true")
        # Trex only accepts the exact string "true".
        self.assertEqual(env["TREX_REALTIME_DISABLED"], "true")
        self.assertIn("TREX_ROOT_KEY", env)
        self.assertIn("TREX__SERVICE_ROLE_KEY", env)
        self.assertIn("alp", json.loads(env["POSTGRES_MANAGE_USERS"]))
        self.assertIn("+portal", json.loads(env["POSTGRES_MANAGE_CONFIG"])["databases"]["+alp"]["schemas"])
        exts = json.loads(env["SWARM_CONFIG"])["nodes"]["d2e"]["extensions"]
        self.assertEqual(exts[0]["config"]["port"], 33001)
        self.assertEqual(exts[1]["config"]["host"], "127.0.0.1")
        self.assertEqual(container["startupProbe"]["httpGet"]["path"], "/trex/_internal/health")
        self.assertIn("/usr/src/data", [v["mountPath"] for v in container["volumeMounts"]])

    def test_public_ingress_hard_fails_without_beta_acknowledgement(self):
        base = [
            "data2evidence",
            "charts/data2evidence",
            "-n",
            "data2evidence",
            "--set",
            "existingSecret=data2evidence-secrets",
            "--set",
            "domain=d2e.example.org",
            "--set",
            "email=ops@example.org",
            "--set",
            "ingress.enabled=true",
        ]
        with self.assertRaises(AssertionError):
            _helm_template(base)

        ack = ["--set", "experimental.acknowledgeBetaPublicIngress=true"]
        hub = ["--set", "jupyterhubAuth.enabled=true,jupyterhubAuth.hubPublicUrl=https://hub.example.org"]
        with self.assertRaisesRegex(AssertionError, "jupyterhubAuth.enabled=true"):
            _helm_template(base + ack)
        native = _helm_template(base + ack + ["--set", "experimental.allowPublicNativeAuth=true"])
        self.assertIn("Ingress", {d["kind"] for d in native})
        with self.assertRaises(AssertionError):
            _helm_template(base + ack + ["--set-string", "experimental.allowPublicNativeAuth=false"])

        docs = _helm_template(base + ack + hub)
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertIn(("Ingress", "data2evidence"), by_kn)
        ports = by_kn["NetworkPolicy", "d2e-trex"]["spec"]["ingress"][0]["ports"]
        self.assertEqual(ports, [{"protocol": "TCP", "port": 9090}])
        self.assertEqual(by_kn["Service", "d2e-trex"]["spec"]["ports"][0]["targetPort"], "portal")
        gateway = by_kn["ConfigMap", "d2e-gateway"]["data"]["Caddyfile"]
        self.assertIn("bind 127.0.0.1", gateway)

        # Quoted string "false" must be rejected by values.schema.json (never truthy).
        with self.assertRaises(AssertionError):
            _helm_template(base + ["--set-string", "experimental.acknowledgeBetaPublicIngress=false"])

        # Shared CDM defaults to dedicated omop_d2e role (never omop_webapi).
        docs_cdm = _helm_template(
            [
                "data2evidence", "charts/data2evidence", "-n", "data2evidence",
                "--set", "existingSecret=data2evidence-secrets",
                "--set", "domain=d2e.example.org",
                "--set", "email=ops@example.org",
                "--set", "cdmDatabase.enabled=true",
            ]
        )
        trex = next(d for d in docs_cdm if d["kind"] == "Deployment" and d["metadata"]["name"] == "d2e-trex")
        env = {e["name"]: e.get("value") for e in trex["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(env["OMOP_CDM_PGUSER"], "omop_d2e")

    def test_tls_accepts_existing_issuer_or_certificate(self):
        base = ["d2e", "charts/data2evidence", "--set",
                "existingSecret=runtime,domain=d2e.example.org,ingress.enabled=true,"
                "experimental.acknowledgeBetaPublicIngress=true,jupyterhubAuth.enabled=true,"
                "jupyterhubAuth.hubPublicUrl=https://hub.example.org"]

        def render(extra):
            return {(d["kind"], d["metadata"]["name"]): d for d in _helm_template(base + ["--set", extra])}

        default = render("email=ops@example.org")
        self.assertIn(("Issuer", "letsencrypt"), default)
        self.assertEqual(default["Certificate", "data2evidence-tls"]["spec"]["issuerRef"],
                         {"name": "letsencrypt", "kind": "Issuer"})

        # No ACME email is needed when the chart does not create the issuer.
        shared = render("tls.issuerKind=ClusterIssuer,tls.issuerName=campus-ca")
        self.assertNotIn("Issuer", {kind for kind, _ in shared})
        self.assertEqual(shared["Certificate", "data2evidence-tls"]["spec"]["issuerRef"],
                         {"name": "campus-ca", "kind": "ClusterIssuer"})

        supplied = render("tls.existingSecret=campus-tls")
        self.assertFalse({"Issuer", "Certificate"} & {kind for kind, _ in supplied})
        self.assertNotIn(("NetworkPolicy", "d2e-acme-http01-solver"), supplied)
        self.assertEqual(supplied["Ingress", "data2evidence"]["spec"]["tls"],
                         [{"hosts": ["d2e.example.org"], "secretName": "campus-tls"}])

        for bad in ("tls.issuerKind=Unknown", "tls.acmeServer=http://acme.example.org"):
            with self.assertRaises(AssertionError):
                render("email=ops@example.org," + bad)

    def test_results_tabs_never_claim_a_completed_run(self):
        docs = _helm_template(["d2e", "charts/data2evidence", "--set",
                               "existingSecret=runtime,domain=d2e.example.org"])
        gateway = next(d for d in docs if d["kind"] == "ConfigMap"
                       and d["metadata"]["name"] == "d2e-gateway")["data"]["Caddyfile"]
        block = gateway.split("handle @noRuns {")[1].split("@research")[0]
        self.assertIn("forward_auth 127.0.0.1:33001", block)
        self.assertIn("respond 204", block)
        self.assertNotIn("COMPLETED", gateway)
        self.assertNotIn("copy_headers", gateway)
        # Prefect, job history and flow execution routes stay closed.
        for path in ("/d2e/jobplugins/*", "/d2e/jobplugins/prefect", "job-history"):
            self.assertNotIn(path, gateway)
        # Worker-only cohort generation returns 501 after auth and never proxies to Trex.
        gen_block = gateway.split("handle @generate {")[1].split("\n\t}")[0]
        self.assertIn("forward_auth 127.0.0.1:33001", gen_block)
        self.assertIn("uri /d2e/usermgmt/api/me", gen_block)
        self.assertLess(gen_block.index("forward_auth"), gen_block.index(" 501"))
        self.assertNotIn("reverse_proxy", gen_block)
        pattern = re.search(r"@generate path_regexp (\S+)", gateway).group(1)
        self.assertRegex("/d2e/d2e-webapi/cohortdefinition/7/generate/ds", pattern)
        for path in ("/d2e/d2e-webapi/cohortdefinition", "/d2e/d2e-webapi/cohortdefinition/7",
                     "/d2e/analytics-svc/api/services/cohort"):
            self.assertNotRegex(path, pattern)

    def test_cohort_upgrade_keeps_the_restricted_role(self):
        sql = (REPO_ROOT / "scripts/omop/d2e_cohorts.sql").read_text(encoding="utf-8")
        code = re.sub(r"--.*", "", sql)
        self.assertIn("SET LOCAL ROLE d2e_training_reader;", code.split("CREATE TABLE")[0])
        self.assertIn("CREATE TABLE IF NOT EXISTS d2e_results.cohort_definition", code)
        self.assertIn("cohort_definition_id integer PRIMARY KEY", code)
        self.assertNotRegex(code, r"\b(GRANT|DROP|TRUNCATE|DELETE|INSERT INTO|ALTER)\b")

    def test_characterization_snapshot_excludes_source_values(self):
        sql = (REPO_ROOT / "scripts/omop/d2e_characterization.sql").read_text(encoding="utf-8")
        ids = {int(i) for i in re.findall(r"\d+", re.search(r"ARRAY\[([\d,\s]+)\]", sql)[1])}
        self.assertLessEqual({0, 1, 2, 104, 117, 400, 1800}, ids)
        self.assertFalse(ids & {1900, 1901})
        # Dependent views would block Achilles from dropping its tables.
        self.assertNotRegex(sql, r"CREATE (OR REPLACE )?VIEW d2e_results\.achilles")

    def test_unsupported_tabs_are_off_by_default(self):
        for auth in ("", ",jupyterhubAuth.enabled=true,"
                         "jupyterhubAuth.hubPublicUrl=https://hub.example.org"):
            docs = _helm_template(["d2e", "charts/data2evidence", "--set",
                                   "existingSecret=runtime,domain=d2e.example.org" + auth])
            by_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}
            pod = by_name["Deployment", "d2e-trex"]["spec"]["template"]["spec"]
            trex = next(c for c in pod["containers"] if c["name"] == "trex")
            paths = next(e["value"] for e in trex["env"] if e["name"] == "PLUGINS_DEV_PATH").split(":")
            mount = next(m for m in trex["volumeMounts"]
                         if m["mountPath"].startswith("/usr/src/chart-plugins/"))
            self.assertTrue(mount["readOnly"])
            annotations = by_name["Deployment", "d2e-trex"]["spec"]["template"]["metadata"]["annotations"]
            self.assertRegex(annotations["checksum/portal-defaults"], r"^[0-9a-f]{64}$")
            volume = next(v for v in pod["volumes"] if v["name"] == mount["name"])
            overlay = json.loads(
                by_name["ConfigMap", volume["configMap"]["name"]]["data"]["package.json"])
            # Later entries win when Trex merges menu items by route.
            self.assertEqual(paths[-1], str(pathlib.PurePosixPath(mount["mountPath"]).parent))
            self.assertIn("/usr/src/bundled-plugins", paths[:-1])
            self.assertEqual(overlay["trex"], {"ui": {"uiplugins": {"researcher": [
                {"route": "analysis", "defaultEnabled": False},
                {"route": "notebook", "defaultEnabled": False}]}}})
            gateway = by_name["ConfigMap", "d2e-gateway"]["data"]["Caddyfile"]
            for api in ("analysisflow", "system-portal/notebook", "code-suggestion"):
                self.assertNotIn(api, gateway)

    def test_atlas_button_only_redirects_to_the_omop_sign_in(self):
        target = "https://omop.example.org/WebAPI/user/login/openid"
        hub = ",jupyterhubAuth.enabled=true,jupyterhubAuth.hubPublicUrl=https://hub.example.org"

        def gateway(extra):
            docs = _helm_template(["d2e", "charts/data2evidence", "--set",
                                   "existingSecret=runtime,domain=d2e.example.org" + extra])
            return next(d for d in docs if d["kind"] == "ConfigMap"
                        and d["metadata"]["name"] == "d2e-gateway")["data"]["Caddyfile"]

        for off in ("", hub, f",atlasLoginUrl={target}"):
            self.assertNotIn("/atlas/", gateway(off))
        config = gateway(f"{hub},atlasLoginUrl={target}")
        matcher = config.split("@atlas {")[1].split("}")[0].split()
        self.assertEqual(matcher, ["method", "GET", "HEAD", "path", "/atlas/"])
        block = config.split("handle @atlas {")[1].split("\n\t}")[0]
        self.assertEqual([line.strip() for line in block.strip().splitlines()],
                         ["header Referrer-Policy no-referrer", f"redir {target}# 302"])
        for bad in ("http://omop.example.org/WebAPI/user/login/openid",
                    "https://user@omop.example.org/WebAPI/user/login/openid",
                    "https://omop.example.org:8443/WebAPI/user/login/openid",
                    "https://omop.example.org/atlas/", target + "?next=x", target + "#x",
                    "https://{http.request.host}/WebAPI/user/login/openid"):
            with self.subTest(bad), self.assertRaisesRegex(AssertionError, "atlasLoginUrl"):
                gateway(f"{hub},atlasLoginUrl={bad}".replace("{http", "\\{http").replace("host}", "host\\}"))

    def test_hub_mode_rejects_unresolved_broker_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            chart = pathlib.Path(tmp) / "data2evidence"
            shutil.copytree(REPO_ROOT / "charts/data2evidence", chart, ignore=shutil.ignore_patterns("tests"))
            broker = chart / "files/omop_hub_bridge.py"
            broker.unlink()
            broker.write_text("../../omop/files/jh_oidc_bridge.py")
            args = ["d2e", str(chart), "--set", "existingSecret=runtime,domain=d2e.example.org,"
                    "jupyterhubAuth.hubPublicUrl=https://hub.example.org"]
            _helm_template(args)
            with self.assertRaisesRegex(AssertionError, "symlink"):
                _helm_template(args + ["--set", "jupyterhubAuth.enabled=true"])


@unittest.skipUnless(HELM, "helm binary not available on PATH")
class Data2EvidenceAppsWiringTest(unittest.TestCase):
    PUBLIC = ("data2evidence.enabled=true,data2evidence.ingress.enabled=true,"
              "data2evidence.experimental.acknowledgeBetaPublicIngress=true,"
              "data2evidence.jupyterhubAuth.enabled=true,")

    def render(self, extra: str = "") -> dict[str, dict]:
        """Return child chart values by Application, using the OMOP VRE example."""
        args = ["apps", "charts/apps", "-n", "argo"]
        for name in ("config", "org", "server", "alerts"):
            args += ["-f", f"examples/omop-vre/{name}.yaml"]
        apps = _helm_template(args + (["--set", extra] if extra else []))
        return {
            app["metadata"]["name"]: yaml.safe_load(source["helm"]["values"])
            for app in apps for source in app["spec"].get("sources", [])
            if "values" in source.get("helm", {})
        }

    @staticmethod
    def launcher(values: dict[str, dict]) -> str | None:
        env = values["jupyter"]["jupyterhub"]["singleuser"].get("extraEnv") or {}
        return env.get("SCIDESKTOP_DATA2EVIDENCE_URL")

    def test_example_is_disabled_without_a_launcher(self):
        values = self.render()
        self.assertNotIn("data2evidence", values)
        self.assertIsNone(self.launcher(values))

    def test_private_bootstrap_has_no_launcher(self):
        values = self.render("data2evidence.enabled=true,omop.cdmPostgres.allowTrainingPortal=true")
        self.assertFalse(values["data2evidence"]["ingress"]["enabled"])
        self.assertIsNone(self.launcher(values))

    def test_published_portal_wires_launcher_sso_tls_and_cdm(self):
        values = self.render(self.PUBLIC + "omop.cdmPostgres.allowTrainingPortal=true,"
                             "data2evidence.tls.existingSecret=campus-tls")
        self.assertEqual(self.launcher(values), "https://d2e.example.org/")
        d2e = values["data2evidence"]
        self.assertEqual(d2e["tls"]["existingSecret"], "campus-tls")
        self.assertTrue(d2e["jupyterhubAuth"]["enabled"])
        self.assertTrue(values["omop"]["cdmPostgres"]["allowTrainingPortal"])
        self.assertFalse(values["omop"]["cdmPostgres"]["allowData2Evidence"])
        self.assertEqual(values["jupyter"]["jupyterhub"]["custom"]["data2evidenceOAuth"]["redirectUri"],
                         "https://d2e.example.org/jh-auth/callback")
        # The generated values must also satisfy the child chart.
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "values.yaml"
            path.write_text(yaml.safe_dump(d2e))
            docs = _helm_template(["data2evidence", "charts/data2evidence", "-f", str(path)])
        self.assertIn("Ingress", {d["kind"] for d in docs})

    def test_atlas_button_matches_the_desktop_launcher(self):
        base = self.PUBLIC + "omop.cdmPostgres.allowTrainingPortal=true,"
        for domain in ("", "omop.domain=null,"):
            values = self.render(base + domain + "omop.ingress.enabled=true")
            env = values["jupyter"]["jupyterhub"]["singleuser"]["extraEnv"]
            url = values["data2evidence"]["atlasLoginUrl"]
            self.assertTrue(url.endswith("/WebAPI/user/login/openid"))
            self.assertEqual(url, env["SCIDESKTOP_ATLAS_URL"])
        for off in ("omop.ingress.enabled=false",
                    "omop.ingress.enabled=true,omop.atlas.enabled=false",
                    "omop.ingress.enabled=true,omop.jupyterhubAuth.enabled=false",
                    "omop.enabled=false,omop.ingress.enabled=true",
                    "omop.ingress.enabled=true,data2evidence.jupyterhubAuth.enabled=false,"
                    "data2evidence.experimental.allowPublicNativeAuth=true"):
            with self.subTest(off):
                self.assertNotIn("atlasLoginUrl", self.render(base + off)["data2evidence"])

    def test_public_launcher_requires_acknowledgement_and_hub_sign_in(self):
        base = self.PUBLIC + "omop.cdmPostgres.allowTrainingPortal=true,"
        ack = "data2evidence.experimental.acknowledgeBetaPublicIngress"
        with self.assertRaisesRegex(AssertionError, "acknowledgeBetaPublicIngress=true"):
            self.render(base + f"{ack}=false")
        with self.assertRaisesRegex(AssertionError, "jupyterhubAuth.enabled=true"):
            self.render(base + "data2evidence.jupyterhubAuth.enabled=false")
        values = self.render(base + "data2evidence.jupyterhubAuth.enabled=false,"
                             "data2evidence.experimental.allowPublicNativeAuth=true")
        self.assertTrue(values["data2evidence"]["experimental"]["allowPublicNativeAuth"])

    def test_shared_cdm_requires_a_matching_network_route(self):
        enabled = "data2evidence.enabled=true,"
        with self.assertRaisesRegex(AssertionError, "allowTrainingPortal=true"):
            self.render(enabled)
        with self.assertRaisesRegex(AssertionError, "cdmPostgres.enabled=false"):
            self.render(enabled + "omop.cdmPostgres.allowTrainingPortal=true,omop.cdmPostgres.enabled=false")
        for reachable in ("omop.cdmPostgres.allowData2Evidence=true",
                          "omop.networkPolicy.enabled=false",
                          "data2evidence.cdmDatabase.enabled=false",
                          "data2evidence.cdmDatabase.host=cdm.other.svc.cluster.local"):
            self.assertIn("data2evidence", self.render(enabled + reachable))


@unittest.skipUnless(DB_URL and shutil.which("psql"), "psql and OMOP_TEST_DATABASE_URL required")
class D2eSqlScriptsTest(unittest.TestCase):
    """Live PostgreSQL execution tests for scripts/omop/d2e_cohorts.sql and d2e_characterization.sql.

    Runs against a disposable database pointed to by OMOP_TEST_DATABASE_URL; creates
    and cleans up the schemas cdm, vocab, results, d2e_training, d2e_results and
    the role d2e_training_reader.
    """

    def psql(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            ["psql", DB_URL, "-XAt", "-v", "ON_ERROR_STOP=1", *args],
            cwd=REPO_ROOT, capture_output=True, text=True, check=False,
        )
        if check and proc.returncode != 0:
            raise AssertionError(proc.stderr)
        return proc

    def cleanup(self) -> None:
        self.psql(
            "-c",
            "DROP SCHEMA IF EXISTS d2e_results, d2e_training, results, cdm, vocab CASCADE;"
            " DROP ROLE IF EXISTS d2e_training_reader;",
        )

    def setUp(self) -> None:
        self.cleanup()
        self.addCleanup(self.cleanup)
        self.psql(
            "-c",
            """
            CREATE ROLE d2e_training_reader NOLOGIN;
            CREATE SCHEMA cdm;
            CREATE SCHEMA vocab;
            CREATE SCHEMA results;
            CREATE SCHEMA d2e_training;
            CREATE SCHEMA d2e_results AUTHORIZATION d2e_training_reader;
            REVOKE USAGE ON SCHEMA cdm, vocab, results FROM PUBLIC, d2e_training_reader;
            GRANT USAGE ON SCHEMA d2e_training TO d2e_training_reader;
            CREATE TABLE d2e_training.person (person_id int);
            CREATE TABLE d2e_training.concept (concept_id int, concept_name text, domain_id text);
            GRANT SELECT ON d2e_training.person, d2e_training.concept TO d2e_training_reader;
            SET LOCAL ROLE d2e_training_reader;
            CREATE TABLE d2e_results.cohort (cohort_definition_id int, subject_id int);
            RESET ROLE;
            CREATE TABLE results.achilles_results (analysis_id int, count_value bigint);
            CREATE TABLE results.achilles_results_dist (analysis_id int, avg_value numeric);
            CREATE TABLE results.achilles_analysis (analysis_id int, analysis_name text);
            INSERT INTO results.achilles_results VALUES
              (0, 1), (1, 10), (2, 10), (104, 5), (117, 5), (400, 5), (1800, 5),
              (1900, 99), (1901, 99);
            INSERT INTO results.achilles_results_dist VALUES (104, 1.5), (1900, 9.9);
            INSERT INTO results.achilles_analysis VALUES
              (0, 'meta'), (1, 'persons'), (1900, 'source_values'), (1901, 'source_values_2');
            """,
        )

    def test_cohort_upgrade_keeps_the_restricted_role(self) -> None:
        # Running twice confirms idempotency as well as ownership, PK, and least privilege.
        for _ in range(2):
            self.psql("-f", "scripts/omop/d2e_cohorts.sql")
        owner = self.psql(
            "-c",
            "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'd2e_results.cohort_definition'::regclass",
        ).stdout.strip()
        self.assertEqual(owner, "d2e_training_reader")

    def test_characterization_snapshot_excludes_source_values(self) -> None:
        self.psql("-f", "scripts/omop/d2e_characterization.sql")
        ids = {
            int(line)
            for line in self.psql("-c", "SELECT analysis_id FROM d2e_results.achilles_results").stdout.splitlines()
            if line.strip()
        }
        self.assertTrue({0, 1, 2, 104, 117, 400, 1800} <= ids)
        self.assertFalse(ids & {1900, 1901})
        # Snapshots must be base tables (not views) so Achilles can drop and rebuild its tables.
        kinds = set(
            self.psql(
                "-c",
                "SELECT relkind FROM pg_class WHERE oid IN ("
                "  'd2e_results.achilles_results'::regclass,"
                "  'd2e_results.achilles_results_dist'::regclass,"
                "  'd2e_results.achilles_analysis'::regclass"
                ")",
            ).stdout.splitlines()
        )
        self.assertEqual(kinds, {"r"})


if __name__ == "__main__":
    unittest.main()

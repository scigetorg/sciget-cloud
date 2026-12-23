"""Helm render validation tests for experimental charts/data2evidence."""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import unittest

import yaml


REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
HELM = shutil.which("helm")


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

        docs = _helm_template(base + ["--set", "experimental.acknowledgeBetaPublicIngress=true"])
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertIn(("Ingress", "data2evidence"), by_kn)
        ports = by_kn["NetworkPolicy", "d2e-trex"]["spec"]["ingress"][0]["ports"]
        self.assertEqual(ports, [{"protocol": "TCP", "port": 9090}])
        self.assertEqual(by_kn["Service", "d2e-trex"]["spec"]["ports"][0]["targetPort"], "portal")
        gateway = by_kn["ConfigMap", "d2e-gateway"]["data"]["Caddyfile"]
        self.assertIn("bind 127.0.0.1", gateway)
        self.assertIn("respond 403", gateway)
        self.assertNotIn("/trex/admin", gateway)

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


if __name__ == "__main__":
    unittest.main()

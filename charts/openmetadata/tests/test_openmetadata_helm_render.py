"""Helm render validation tests for charts/openmetadata and charts/apps wiring."""

from __future__ import annotations

import itertools
import json
import pathlib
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
class OpenMetadataHelmRenderTest(unittest.TestCase):
    def test_private_bootstrap_render_enforces_isolation_and_security(self):
        docs = _helm_template(
            [
                "openmetadata",
                "charts/openmetadata",
                "-n",
                "openmetadata",
                "--set",
                "existingSecret=openmetadata-secrets",
                "--set",
                "domain=openmetadata.example.org",
                "--set",
                "email=ops@example.org",
                "--set",
                "ingress.enabled=false",
            ]
        )
        by_kind_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertNotIn(("Ingress", "openmetadata"), by_kind_name)
        self.assertNotIn(("Deployment", "openmetadata-jh-auth"), by_kind_name)

        app_np = by_kind_name[("NetworkPolicy", "openmetadata-app")]
        self.assertEqual(app_np["spec"]["ingress"], [])

        om_dep = by_kind_name[("Deployment", "openmetadata")]
        self.assertEqual(om_dep["spec"]["strategy"]["type"], "Recreate")
        pod_spec = om_dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])

        migrate = [c for c in pod_spec["initContainers"] if c["name"] == "migrate-db"][0]
        self.assertEqual(
            migrate["command"],
            ["/bin/bash", "./bootstrap/openmetadata-ops.sh", "migrate"],
        )

        om_ctr = pod_spec["containers"][0]
        env = {e["name"]: e for e in om_ctr["env"]}
        self.assertEqual(env["AUTHORIZER_ADMIN_PRINCIPALS"]["value"], "[]")
        self.assertEqual(env["SECURITY_CONFIG_SOURCE"]["value"], "ENV")
        self.assertEqual(env["PIPELINE_SERVICE_CLIENT_ENABLED"]["value"], "false")
        self.assertEqual(
            env["FERNET_KEY"]["valueFrom"]["secretKeyRef"]["key"], "fernet-key"
        )

        om_svc = by_kind_name[("Service", "openmetadata")]
        self.assertEqual([p["port"] for p in om_svc["spec"]["ports"]], [8585])

        for pvc_name in ("openmetadata-postgres-data", "openmetadata-elasticsearch-data"):
            pvc = by_kind_name[("PersistentVolumeClaim", pvc_name)]
            self.assertEqual(
                pvc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
                "Prune=false,Delete=false",
            )

    def test_oidc_enabled_render_exposes_only_browser_paths_and_enables_pkce(self):
        docs = _helm_template(
            [
                "openmetadata",
                "charts/openmetadata",
                "-n",
                "openmetadata",
                "--set",
                "existingSecret=openmetadata-secrets",
                "--set",
                "domain=openmetadata.example.org",
                "--set",
                "email=ops@example.org",
                "--set",
                "ingress.enabled=true",
                "--set",
                "jupyterhubAuth.enabled=true",
                "--set",
                "jupyterhubAuth.hubPublicUrl=https://play.example.org",
                "--set",
                "jupyterhubAuth.usernameEmailDomain=github.example.org",
                "--set",
                "auth.adminEmails[0]=admin@uni.example.org",
                "--set",
                "postgresBackup.enabled=true",
            ]
        )
        by_kind_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}

        ingress = by_kind_name[("Ingress", "openmetadata")]
        paths = [p["path"] for p in ingress["spec"]["rules"][0]["http"]["paths"]]
        self.assertEqual(paths, ["/jh-auth/authorize", "/jh-auth/callback", "/"])

        om_ctr = by_kind_name[("Deployment", "openmetadata")]["spec"]["template"]["spec"][
            "containers"
        ][0]
        env = {e["name"]: e for e in om_ctr["env"]}
        self.assertEqual(env["AUTHENTICATION_PROVIDER"]["value"], "custom-oidc")
        self.assertEqual(env["AUTHENTICATION_CLIENT_TYPE"]["value"], "confidential")
        self.assertEqual(
            env["AUTHENTICATION_CALLBACK_URL"]["value"],
            "https://openmetadata.example.org/callback",
        )
        self.assertEqual(env["OIDC_DISABLE_PKCE"]["value"], "false")
        self.assertEqual(env["OIDC_USE_NONCE"]["value"], "true")
        self.assertEqual(env["FORCE_SECURE_SESSION_COOKIE"]["value"], "true")
        self.assertEqual(env["AUTHORIZER_ADMIN_PRINCIPALS"]["value"], "[]")
        self.assertEqual(
            json.loads(env["AUTHORIZER_ADMIN_EMAILS"]["value"]),
            ["admin@uni.example.org"],
        )
        pub_keys = json.loads(env["AUTHENTICATION_PUBLIC_KEYS"]["value"])
        self.assertIn("http://localhost:8585/api/v1/system/config/jwks", pub_keys)
        self.assertIn(
            "http://openmetadata-jh-auth:8080/jh-auth/.well-known/jwks.json", pub_keys
        )

        self.assertIn(("Deployment", "openmetadata-jh-auth"), by_kind_name)
        self.assertIn(("CronJob", "openmetadata-postgres-backup"), by_kind_name)

        # Every non-root pod mounting a 0400/0440 Secret must set matching fsGroup.
        for name in ("openmetadata", "openmetadata-jh-auth"):
            pod_spec = by_kind_name[("Deployment", name)]["spec"]["template"]["spec"]
            sc = pod_spec["securityContext"]
            self.assertEqual(sc["fsGroup"], sc["runAsGroup"], name)
            for vol in pod_spec.get("volumes", []):
                if "secret" in vol:
                    self.assertEqual(vol["secret"]["defaultMode"], 0o440, (name, vol["name"]))

    def test_explicit_false_booleans_and_public_basic_auth_guard(self):
        # Public ingress without SSO must fail render by default.
        with self.assertRaisesRegex(
            AssertionError,
            r"openmetadata\.ingress\.enabled=true requires jupyterhubAuth\.enabled=true",
        ):
            _helm_template(
                [
                    "openmetadata",
                    "charts/openmetadata",
                    "-n",
                    "openmetadata",
                    "--set",
                    "existingSecret=openmetadata-secrets",
                    "--set",
                    "domain=openmetadata.example.org",
                    "--set",
                    "email=ops@example.org",
                    "--set",
                    "ingress.enabled=true",
                    "--set",
                    "jupyterhubAuth.enabled=false",
                ]
            )

        # internalOidcEndpoints=false without exposeOidcDiscovery=true must fail render.
        with self.assertRaisesRegex(
            AssertionError,
            r"openmetadata\.jupyterhubAuth\.internalOidcEndpoints=false requires exposeOidcDiscovery=true",
        ):
            _helm_template(
                [
                    "openmetadata",
                    "charts/openmetadata",
                    "-n",
                    "openmetadata",
                    "--set",
                    "existingSecret=openmetadata-secrets",
                    "--set",
                    "domain=openmetadata.example.org",
                    "--set",
                    "email=ops@example.org",
                    "--set",
                    "ingress.enabled=true",
                    "--set",
                    "jupyterhubAuth.enabled=true",
                    "--set",
                    "jupyterhubAuth.hubPublicUrl=https://play.example.org",
                    "--set",
                    "jupyterhubAuth.internalOidcEndpoints=false",
                    "--set",
                    "jupyterhubAuth.exposeOidcDiscovery=false",
                ]
            )

        # Explicit false values must be honored (not overridden by Helm `default true`).
        docs = _helm_template(
            [
                "openmetadata",
                "charts/openmetadata",
                "-n",
                "openmetadata",
                "--set",
                "existingSecret=openmetadata-secrets",
                "--set",
                "domain=openmetadata.example.org",
                "--set",
                "email=ops@example.org",
                "--set",
                "ingress.enabled=true",
                "--set",
                "auth.enableSelfSignup=false",
                "--set",
                "jupyterhubAuth.enabled=true",
                "--set",
                "jupyterhubAuth.hubPublicUrl=https://play.example.org",
                "--set",
                "jupyterhubAuth.internalOidcEndpoints=false",
                "--set",
                "jupyterhubAuth.exposeOidcDiscovery=true",
            ]
        )
        by_kind_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        om_env = {
            e["name"]: e["value"]
            for e in by_kind_name[("Deployment", "openmetadata")]["spec"]["template"]["spec"]["containers"][0]["env"]
            if "value" in e
        }
        self.assertEqual(om_env["AUTHENTICATION_ENABLE_SELF_SIGNUP"], "false")
        self.assertEqual(
            om_env["OIDC_DISCOVERY_URI"],
            "https://openmetadata.example.org/jh-auth/.well-known/openid-configuration",
        )
        self.assertEqual(
            om_env["AUTHENTICATION_CALLBACK_URL"],
            "https://openmetadata.example.org/callback",
        )
        jh_env = {
            e["name"]: e["value"]
            for e in by_kind_name[("Deployment", "openmetadata-jh-auth")]["spec"]["template"]["spec"]["containers"][0]["env"]
            if "value" in e
        }
        self.assertEqual(jh_env["INTERNAL_OIDC_ENDPOINTS"], "false")
        app_egress = by_kind_name[("NetworkPolicy", "openmetadata-app")]["spec"]["egress"]
        ports = [p["port"] for rule in app_egress for p in rule.get("ports", [])]
        self.assertIn(443, ports)

    def test_apps_jupyter_all_eight_optional_service_combinations(self):
        ex = REPO_ROOT / "examples" / "openstack-magnum"
        for wk_on, om_on, ga4_on in itertools.product((False, True), repeat=3):
            args = [
                "apps",
                "charts/apps",
                "-n",
                "argo",
                "-f",
                str(ex / "config.yaml"),
                "-f",
                str(ex / "org.yaml"),
                "-f",
                str(ex / "server.yaml"),
                "-f",
                str(ex / "alerts.yaml"),
                "--set",
                f"webknossos.enabled={'true' if wk_on else 'false'}",
                "--set",
                f"webknossos.ingress.enabled={'true' if wk_on else 'false'}",
                "--set",
                f"webknossos.jupyterhubAuth.enabled={'true' if wk_on else 'false'}",
                "--set",
                f"openmetadata.enabled={'true' if om_on else 'false'}",
                "--set",
                f"openmetadata.ingress.enabled={'true' if om_on else 'false'}",
                "--set",
                f"openmetadata.jupyterhubAuth.enabled={'true' if om_on else 'false'}",
                "--set",
                f"jupyterhubGoogleAnalytics.measurementId={'G-TEST1234' if ga4_on else ''}",
            ]
            docs = _helm_template(args)
            jup_apps = [
                d
                for d in docs
                if d["kind"] == "Application" and d["metadata"]["name"] == "jupyter"
            ]
            self.assertEqual(len(jup_apps), 1)
            spec = jup_apps[0]["spec"]
            source = spec.get("source") or next(
                s for s in spec.get("sources", []) if "helm" in s and "values" in s["helm"]
            )
            jup_values_raw = source["helm"]["values"]
            jup_values = yaml.safe_load(jup_values_raw)
            jh = jup_values["jupyterhub"]

            su_env = jh["singleuser"].get("extraEnv") or {}
            self.assertEqual("SCIDESKTOP_WEBKNOSSOS_URL" in su_env, wk_on)
            self.assertEqual("SCIDESKTOP_OPENMETADATA_URL" in su_env, om_on)

            hub_env = jh["hub"].get("extraEnv") or {}
            self.assertEqual("WEBKNOSSOS_OAUTH_CLIENT_SECRET" in hub_env, wk_on)
            self.assertEqual("OPENMETADATA_OAUTH_CLIENT_SECRET" in hub_env, om_on)

            extra_files = jh["hub"].get("extraFiles") or {}
            if ga4_on:
                self.assertEqual(
                    jh["hub"].get("templatePaths"),
                    ["/usr/local/etc/jupyterhub/templates"],
                )
                page = extra_files["custom-page.html"]["stringData"]
                self.assertNotIn("nav_bar_left_items", page)
                self.assertNotIn("WEBKNOSSOS", page)
                self.assertNotIn("OpenMetadata", page)
                self.assertIn("G-TEST1234", extra_files["ga4.html"]["stringData"])
            else:
                self.assertEqual(extra_files, {})
                self.assertNotIn("templatePaths", jh["hub"])

            om_apps = [
                d
                for d in docs
                if d["kind"] == "Application" and d["metadata"]["name"] == "openmetadata"
            ]
            self.assertEqual(len(om_apps), 1 if om_on else 0)


if __name__ == "__main__":
    unittest.main()

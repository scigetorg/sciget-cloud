"""Helm render tests for charts/webknossos ingress, Traefik priority, and SSO root landing."""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import unittest

import yaml


REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
HELM = shutil.which("helm")
MIDDLEWARES = "traefik.ingress.kubernetes.io/router.middlewares"

BASE_ARGS = [
    "webknossos",
    "charts/webknossos",
    "--set",
    "domain=webknossos.example.org",
    "--set",
    "email=admin@example.org",
    "--set",
    "existingSecret=webknossos-secrets",
]

AUTH_ENABLED_ARGS = [
    *BASE_ARGS,
    "--set",
    "ingress.enabled=true",
    "--set",
    "jupyterhubAuth.enabled=true",
    "--set",
    "jupyterhubAuth.hubPublicUrl=https://play.example.org",
    "--set",
    "jupyterhubAuth.organizationId=Scigetorg",
]


def _run_helm_template(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["helm", "template", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _helm_template(args: list[str]) -> list[dict]:
    proc = _run_helm_template(args)
    if proc.returncode != 0:
        raise AssertionError(f"helm template failed: {proc.stderr}\n{proc.stdout}")
    return [doc for doc in yaml.safe_load_all(proc.stdout) if doc is not None]


def _by_kind_name(docs: list[dict]) -> dict[tuple[str, str], dict]:
    return {(doc["kind"], doc["metadata"]["name"]): doc for doc in docs}


def _env_map(deploy: dict) -> dict[str, str | None]:
    container = deploy["spec"]["template"]["spec"]["containers"][0]
    return {item["name"]: item.get("value") for item in container.get("env", [])}


@unittest.skipUnless(HELM, "helm binary not available on PATH")
class WebknossosHelmRenderTest(unittest.TestCase):
    def test_root_landing_disabled_by_default_preserves_ingress_and_defaults(self):
        docs = _helm_template(AUTH_ENABLED_ARGS)
        ingresses = [doc for doc in docs if doc["kind"] == "Ingress"]
        self.assertEqual([ing["metadata"]["name"] for ing in ingresses], ["webknossos"])

        main_ing = ingresses[0]
        self.assertEqual(main_ing["metadata"]["annotations"], {
            MIDDLEWARES: "default-webknossos-browser-security@kubernetescrd",
        })
        middleware = _by_kind_name(docs)[("Middleware", "webknossos-browser-security")]
        self.assertEqual(middleware["apiVersion"], "traefik.io/v1alpha1")
        self.assertEqual(middleware["spec"]["headers"], {"frameDeny": True, "contentTypeNosniff": True})
        paths = main_ing["spec"]["rules"][0]["http"]["paths"]
        self.assertEqual(
            paths,
            [
                {
                    "path": "/jh-auth",
                    "pathType": "Prefix",
                    "backend": {"service": {"name": "webknossos-jh-auth", "port": {"number": 8080}}},
                },
                {
                    "path": "/",
                    "pathType": "Prefix",
                    "backend": {"service": {"name": "webknossos", "port": {"number": 9000}}},
                },
            ],
        )

        by_kn = _by_kind_name(docs)
        bridge_env = _env_map(by_kn[("Deployment", "webknossos-jh-auth")])
        self.assertEqual(bridge_env["ROOT_LANDING_ENABLED"], "false")

        # Keep sampleOrganization disabled and public registration disabled by default.
        wk_args = by_kn[("Deployment", "webknossos")]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertIn("-DwebKnossos.sampleOrganization.enabled=false", wk_args)
        local_conf = by_kn[("ConfigMap", "webknossos-local-conf")]["data"]["application.local.conf"]
        self.assertIn("features.registerToDefaultOrgaEnabled = false", local_conf)

    def test_root_landing_not_rendered_when_jupyterhub_auth_or_ingress_disabled(self):
        # jupyterhubAuth.enabled=false even if rootLanding.enabled=true
        docs_no_auth = _helm_template(
            [
                *BASE_ARGS,
                "--set",
                "ingress.enabled=true",
                "--set",
                "jupyterhubAuth.enabled=false",
                "--set",
                "jupyterhubAuth.rootLanding.enabled=true",
            ]
        )
        self.assertEqual(
            [d["metadata"]["name"] for d in docs_no_auth if d["kind"] == "Ingress"],
            ["webknossos"],
        )
        self.assertNotIn(("Deployment", "webknossos-jh-auth"), _by_kind_name(docs_no_auth))
        self.assertIn(("Middleware", "webknossos-browser-security"), _by_kind_name(docs_no_auth))

        # ingress.enabled=false even if jupyterhubAuth.enabled=true and rootLanding.enabled=true
        docs_no_ingress = _helm_template(
            [
                *BASE_ARGS,
                "--set",
                "ingress.enabled=false",
                "--set",
                "jupyterhubAuth.enabled=true",
                "--set",
                "jupyterhubAuth.hubPublicUrl=https://play.example.org",
                "--set",
                "jupyterhubAuth.organizationId=Scigetorg",
                "--set",
                "jupyterhubAuth.rootLanding.enabled=true",
            ]
        )
        self.assertEqual([d for d in docs_no_ingress if d["kind"] == "Ingress"], [])
        self.assertFalse(any(d["kind"] == "Middleware" for d in docs_no_ingress))
        self.assertNotIn(("Deployment", "webknossos-jh-auth"), _by_kind_name(docs_no_ingress))

    def test_middleware_preserves_operator_chain_and_does_not_change_exact_root(self):
        security = "wk-webknossos-browser-security@kubernetescrd"
        existing = "wk-auth@kubernetescrd,wk-limit@kubernetescrd"
        for chain in (existing, f"{existing},{security}"):
            with self.subTest(chain=chain):
                key = MIDDLEWARES.replace(".", r"\.")
                docs = _by_kind_name(_helm_template([
                    *AUTH_ENABLED_ARGS, "-n", "wk", "--set", "jupyterhubAuth.rootLanding.enabled=true",
                    "--set-string", "ingress.annotations." + key + "=" + chain.replace(",", r"\,"),
                ]))
                main = docs[("Ingress", "webknossos")]["metadata"]["annotations"]
                root = docs[("Ingress", "webknossos-root-landing")]["metadata"]["annotations"]
                self.assertEqual(main[MIDDLEWARES], f"{existing},{security}")
                self.assertEqual(root[MIDDLEWARES], chain)

    def test_external_browser_security_requires_explicit_boolean(self):
        args = [*BASE_ARGS, "--set", "ingress.enabled=true", "--set", "ingress.className=nginx"]
        for extra in ([], ["--set-string", "ingress.externalBrowserSecurity=true"]):
            proc = _run_helm_template([*args, *extra])
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("externalBrowserSecurity", proc.stderr)
        docs = _helm_template([*args, "--set", "ingress.externalBrowserSecurity=true"])
        self.assertFalse(any(d["kind"] == "Middleware" for d in docs))
        self.assertNotIn("annotations", _by_kind_name(docs)[("Ingress", "webknossos")]["metadata"])

    def test_root_landing_enabled_renders_dedicated_exact_ingress_with_traefik_priority(self):
        domain = "webknossos.example.org"
        docs = _helm_template(
            [
                *AUTH_ENABLED_ARGS,
                "--set",
                "jupyterhubAuth.rootLanding.enabled=true",
                "--set",
                "ingress.annotations.traefik\\.ingress\\.kubernetes\\.io/router\\.entrypoints=websecure",
            ]
        )
        by_kn = _by_kind_name(docs)
        ingresses = [doc for doc in docs if doc["kind"] == "Ingress"]
        self.assertEqual(
            [ing["metadata"]["name"] for ing in ingresses],
            ["webknossos", "webknossos-root-landing"],
        )

        main_ing = by_kn[("Ingress", "webknossos")]
        root_ing = by_kn[("Ingress", "webknossos-root-landing")]

        # Main Ingress retains /jh-auth Prefix and / Prefix unchanged.
        main_paths = main_ing["spec"]["rules"][0]["http"]["paths"]
        self.assertEqual(
            [(p["path"], p["pathType"], p["backend"]["service"]["name"]) for p in main_paths],
            [
                ("/jh-auth", "Prefix", "webknossos-jh-auth"),
                ("/", "Prefix", "webknossos"),
            ],
        )
        self.assertNotIn(
            "traefik.ingress.kubernetes.io/router.priority",
            main_ing["metadata"].get("annotations", {}),
        )

        # Dedicated exact `/` Ingress shares TLS/class/custom annotations and overrides priority.
        self.assertEqual(root_ing["spec"]["ingressClassName"], main_ing["spec"]["ingressClassName"])
        self.assertEqual(root_ing["spec"]["tls"], main_ing["spec"]["tls"])
        self.assertEqual(
            root_ing["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.entrypoints"],
            "websecure",
        )
        raw_priority = root_ing["metadata"]["annotations"][
            "traefik.ingress.kubernetes.io/router.priority"
        ]
        self.assertIsInstance(raw_priority, str)
        self.assertEqual(raw_priority, "1000")

        # Verify Traefik v3 priority arithmetic: Path("/") with explicit priority strictly
        # outranks Traefik's auto-computed rule length for `Host("<domain>") && PathPrefix("/")`.
        prefix_rule_len = len(f'Host("{domain}") && PathPrefix("/")')
        exact_rule_len = len(f'Host("{domain}") && Path("/")')
        self.assertGreater(prefix_rule_len, exact_rule_len)
        self.assertGreater(int(raw_priority), prefix_rule_len)

        # Only exact `/` routes to webknossos-jh-auth; /auth/*, /api/*, /dashboard, /datasets, /assets/* do not.
        root_rules = root_ing["spec"]["rules"]
        self.assertEqual(len(root_rules), 1)
        self.assertEqual(root_rules[0]["host"], domain)
        self.assertEqual(
            root_rules[0]["http"]["paths"],
            [
                {
                    "path": "/",
                    "pathType": "Exact",
                    "backend": {"service": {"name": "webknossos-jh-auth", "port": {"number": 8080}}},
                }
            ],
        )

        bridge_env = _env_map(by_kn[("Deployment", "webknossos-jh-auth")])
        self.assertEqual(bridge_env["ROOT_LANDING_ENABLED"], "true")

    def test_root_landing_priority_validation_and_custom_override(self):
        # Custom higher priority works alongside an explicit base Ingress priority.
        docs = _helm_template(
            [
                *AUTH_ENABLED_ARGS,
                "--set",
                "jupyterhubAuth.rootLanding.enabled=true",
                "--set-string",
                "ingress.annotations.traefik\\.ingress\\.kubernetes\\.io/router\\.priority=1500",
                "--set",
                "jupyterhubAuth.rootLanding.ingressPriority=2000",
            ]
        )
        by_kn = _by_kind_name(docs)
        self.assertEqual(
            by_kn[("Ingress", "webknossos")]["metadata"]["annotations"][
                "traefik.ingress.kubernetes.io/router.priority"
            ],
            "1500",
        )
        self.assertEqual(
            by_kn[("Ingress", "webknossos-root-landing")]["metadata"]["annotations"][
                "traefik.ingress.kubernetes.io/router.priority"
            ],
            "2000",
        )

        # Fail closed if root priority is too low to beat max-length PathPrefix("/").
        low_proc = _run_helm_template(
            [
                *AUTH_ENABLED_ARGS,
                "--set",
                "jupyterhubAuth.rootLanding.enabled=true",
                "--set",
                "jupyterhubAuth.rootLanding.ingressPriority=50",
            ]
        )
        self.assertNotEqual(low_proc.returncode, 0)
        self.assertIn("must be >= 300", low_proc.stderr)

        # Fail closed if root priority does not strictly exceed base Ingress priority.
        tie_proc = _run_helm_template(
            [
                *AUTH_ENABLED_ARGS,
                "--set",
                "jupyterhubAuth.rootLanding.enabled=true",
                "--set-string",
                "ingress.annotations.traefik\\.ingress\\.kubernetes\\.io/router\\.priority=1000",
            ]
        )
        self.assertNotEqual(tie_proc.returncode, 0)
        self.assertIn("must be greater than", tie_proc.stderr)

        # Fail closed if rootLanding.enabled is not a boolean.
        non_bool_proc = _run_helm_template(
            [
                *AUTH_ENABLED_ARGS,
                "--set-string",
                "jupyterhubAuth.rootLanding.enabled=true",
            ]
        )
        self.assertNotEqual(non_bool_proc.returncode, 0)
        self.assertIn("must be a boolean", non_bool_proc.stderr)

    def test_pvcs_carry_argocd_prune_and_delete_protection(self):
        docs = _helm_template(
            [
                *BASE_ARGS,
                "--set",
                "postgresBackup.enabled=true",
            ]
        )
        pvcs = {
            doc["metadata"]["name"]: doc
            for doc in docs
            if doc["kind"] == "PersistentVolumeClaim"
        }
        self.assertEqual(
            set(pvcs.keys()),
            {
                "webknossos-binary-data",
                "webknossos-postgres-data",
                "webknossos-fossildb-data",
                "webknossos-fossildb-backup",
                "webknossos-postgres-backup",
            },
        )
        for name, pvc in pvcs.items():
            self.assertEqual(
                pvc["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-options"),
                "Prune=false,Delete=false",
                msg=f"PVC {name} missing ArgoCD Prune/Delete protection",
            )


if __name__ == "__main__":
    unittest.main()

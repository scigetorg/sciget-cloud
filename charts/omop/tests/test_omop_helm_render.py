"""Helm render validation tests for charts/omop and charts/apps OMOP VRE wiring."""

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
class OmopHelmRenderTest(unittest.TestCase):
    def test_ddl_only_job_keeps_its_pod_template_on_integrity_upgrade(self):
        args = ["omop", "charts/omop", "--set", "existingSecret=external",
                "--set", "cdmPostgres.seedJob.enabled=true,cdmPostgres.seedJob.dataset=ddl-only"]

        def template(extra):
            return next(d["spec"]["template"] for d in _helm_template(args + extra)
                        if d["kind"] == "Job" and d["metadata"]["name"] == "omop-cdm-seed-1")

        original = template([])
        self.assertEqual(original, template(["--set", "cdmPostgres.seedJob.integrity.policy=enforce"]))
        spec = original["spec"]
        for container in spec["initContainers"] + spec["containers"]:
            names = {item["name"] for item in container["env"]}
            self.assertTrue(names.isdisjoint({"DANGLING_VISIT_KEYS", "INTEGRITY_POLICY",
                                              "MIN_VISIT_LINK_PERCENT"}))

    def test_training_portal_is_separate_from_raw_cdm(self):
        args = ["omop", "charts/omop", "--set", "existingSecret=external",
                "--set", "cdmPostgres.enabled=true"]
        def manifests(extra):
            return {(doc["kind"], doc["metadata"]["name"]): doc
                    for doc in _helm_template(args + extra)}
        before = manifests([])
        after = manifests(["--set", "cdmPostgres.allowTrainingPortal=true"])
        policy = after.pop(("NetworkPolicy", "omop-training-portal"))
        self.assertEqual(before, after)
        rule, = policy["spec"]["ingress"]
        peer, = rule["from"]
        self.assertEqual(peer["podSelector"]["matchLabels"]["app"], "d2e-trex")
        self.assertEqual(peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
                         "data2evidence")
        self.assertEqual(rule["ports"], [{"protocol": "TCP", "port": 5432}])

    def test_private_bootstrap_enforces_isolation_roles_and_retention(self):
        docs = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set",
                "existingSecret=omop-secrets",
                "--set",
                "domain=omop.example.org",
                "--set",
                "email=ops@example.org",
                "--set",
                "ingress.enabled=false",
                "--set",
                "ares.ingress.enabled=false",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertNotIn(("Ingress", "omop"), by_kn)
        self.assertNotIn(("Ingress", "omop-ares"), by_kn)
        self.assertNotIn(("Ingress", "omop-jh-auth"), by_kn)
        self.assertNotIn(("Deployment", "omop-jh-auth"), by_kn)
        self.assertNotIn(("Secret", "omop-secrets"), by_kn)

        # Private bootstrap: namespace default-deny + no ACME solver policy without ingress.
        self.assertIn(("NetworkPolicy", "omop-default-deny"), by_kn)
        self.assertEqual(by_kn[("NetworkPolicy", "omop-default-deny")]["spec"]["podSelector"], {})
        self.assertEqual(
            by_kn[("NetworkPolicy", "omop-default-deny")]["spec"]["policyTypes"],
            ["Ingress", "Egress"],
        )
        self.assertNotIn(("NetworkPolicy", "omop-acme-http01-solver"), by_kn)

        # Private bootstrap: atlas3 and ares default-deny all cluster ingress.
        self.assertEqual(by_kn[("NetworkPolicy", "omop-atlas3")]["spec"]["ingress"], [])
        self.assertEqual(by_kn[("NetworkPolicy", "omop-ares")]["spec"]["ingress"], [])
        self.assertEqual(by_kn[("NetworkPolicy", "omop-ares")]["spec"]["egress"], [])

        # Two separate PostgreSQL Deployments with zero egress, Recreate strategy, and read-only rootfs.
        for pg in ("omop-webapi-postgres", "omop-cdm-postgres"):
            dep = by_kn[("Deployment", pg)]
            self.assertEqual(dep["spec"]["strategy"]["type"], "Recreate")
            pod_spec = dep["spec"]["template"]["spec"]
            self.assertFalse(pod_spec["automountServiceAccountToken"])
            self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
            self.assertTrue(pod_spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
            self.assertEqual(by_kn[("NetworkPolicy", pg)]["spec"]["egress"], [])

        # WebAPI fails closed on anonymous access & global read permissions.
        webapi = by_kn[("Deployment", "omop-webapi")]
        self.assertEqual(webapi["spec"]["strategy"]["type"], "Recreate")
        webapi_pod = webapi["spec"]["template"]["spec"]
        self.assertFalse(webapi_pod["automountServiceAccountToken"])
        self.assertTrue(webapi_pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(webapi_pod["securityContext"]["runAsUser"], 101)
        webapi_ctr = webapi_pod["containers"][0]
        self.assertTrue(webapi_ctr["securityContext"]["readOnlyRootFilesystem"])
        # WebAPI and Ares default to the published sciget-cloud GHCR images pinned by full 64-hex digest.
        webapi_img = webapi_ctr["image"]
        self.assertTrue(webapi_img.startswith("ghcr.io/scigetorg/sciget-cloud/webapi:"), webapi_img)
        self.assertRegex(webapi_img, r"@sha256:[a-f0-9]{64}$")
        ares_img = by_kn[("Deployment", "omop-ares")]["spec"]["template"]["spec"]["containers"][0]["image"]
        self.assertTrue(ares_img.startswith("ghcr.io/scigetorg/sciget-cloud/ares:"), ares_img)
        self.assertRegex(ares_img, r"@sha256:[a-f0-9]{64}$")
        env = {e["name"]: e for e in webapi_ctr["env"]}
        self.assertEqual(env["SECURITY_ALLOWANONYMOUSACCESS"]["value"], "false")
        self.assertEqual(env["SECURITY_DEFAULTGLOBALREADPERMISSIONS"]["value"], "false")
        self.assertEqual(
            env["SECURITY_JWT_SECRET"]["valueFrom"]["secretKeyRef"]["key"],
            "webapi-jwt-secret",
        )
        self.assertEqual(env["SERVER_FORWARD_HEADERS_STRATEGY"]["value"], "NATIVE")
        self.assertEqual(env["SERVER_SERVLET_SESSION_COOKIE_SAMESITE"]["value"], "lax")
        self.assertEqual(env["SERVER_SERVLET_SESSION_COOKIE_HTTPONLY"]["value"], "true")
        self.assertNotIn("SERVER_SERVLET_SESSION_COOKIE_SECURE", env)

        # ATLAS 3 runs non-root with admin off, auto_https off, catch-all 404, and hardened CSP.
        atlas = by_kn[("Deployment", "omop-atlas3")]
        atlas_pod = atlas["spec"]["template"]["spec"]
        self.assertTrue(atlas_pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(atlas_pod["securityContext"]["runAsUser"], 65532)
        self.assertTrue(atlas_pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
        atlas_cm = by_kn[("ConfigMap", "omop-atlas3-config")]["data"]
        self.assertIn("admin off", atlas_cm["Caddyfile"])
        self.assertIn("auto_https off", atlas_cm["Caddyfile"])
        self.assertIn("respond 404", atlas_cm["Caddyfile"])
        self.assertIn("handle_errors {", atlas_cm["Caddyfile"])
        self.assertIn('respond "{err.status_code}"', atlas_cm["Caddyfile"])
        self.assertIn("default-src 'self'; script-src 'self'", atlas_cm["Caddyfile"])
        self.assertIn("object-src 'none'; form-action 'self'", atlas_cm["Caddyfile"])
        self.assertNotIn("Content-Security-Policy-Report-Only", atlas_cm["Caddyfile"])
        cfg = json.loads(atlas_cm["config-local.json"])
        self.assertTrue(cfg["userAuthenticationEnabled"])
        self.assertFalse(cfg["enableSkipLogin"])
        self.assertNotIn("atlas-sso.js", atlas_cm)
        self.assertNotIn("atlas-sso.js", atlas_cm["Caddyfile"])

        # Both shells load the chart stylesheet alongside the pinned image's assets.
        for app, chart, directory in (
            ("atlas", "omop-atlas3", "/srv/atlas"),
            ("ares", "omop-ares", "/usr/share/nginx/html/ares"),
        ):
            data = by_kn[("ConfigMap", chart + "-config")]["data"]
            self.assertEqual(data["sciget-layout.css"],
                             (REPO_ROOT / f"charts/omop/files/{app}-layout.css").read_text())
            container = by_kn[("Deployment", chart)]["spec"]["template"]["spec"]["containers"][0]
            mount = next(m for m in container["volumeMounts"]
                         if m["mountPath"] == directory + "/sciget-layout.css")
            self.assertTrue(mount["readOnly"])
            self.assertEqual(mount["subPath"], "sciget-layout.css")
            config = data["Caddyfile" if app == "atlas" else "nginx.conf"]
            self.assertEqual(config.count(f"/{app}/sciget-layout.css"), 1)

        # All PVCs are prune/delete protected.
        for pvc_name in (
            "omop-cdm-postgres-data",
            "omop-webapi-postgres-data",
            "omop-webapi-cache",
            "omop-ares-data",
        ):
            pvc = by_kn[("PersistentVolumeClaim", pvc_name)]
            self.assertEqual(
                pvc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
                "Prune=false,Delete=false",
            )

        # CDM init script provisions distinct roles, revokes TEMP, and excludes results by default.
        cdm_init = by_kn[("ConfigMap", "omop-cdm-postgres-init")]["data"]["01-init-cdm.sh"]
        for role in ("omop_etl", "omop_webapi", "omop_reader"):
            self.assertIn(role, cdm_init)
        self.assertIn("REVOKE TEMP ON DATABASE omop_cdm FROM PUBLIC;", cdm_init)
        self.assertIn("REVOKE USAGE ON SCHEMA results FROM omop_reader;", cdm_init)
        self.assertIn("'target_cdm_version', '5.5'", cdm_init)

        # Ares Deployment uses Recreate strategy, JSON+CSV data allowlist, explicit MIME
        # types, asset 404s, shell no-cache, and repeated security headers.
        self.assertEqual(by_kn[("Deployment", "omop-ares")]["spec"]["strategy"]["type"], "Recreate")
        ares_nginx = by_kn[("ConfigMap", "omop-ares-config")]["data"]["nginx.conf"]
        self.assertIn("absolute_redirect off;", ares_nginx)
        self.assertIn("port_in_redirect off;", ares_nginx)
        self.assertIn("disable_symlinks on;", ares_nginx)
        self.assertIn('Cache-Control "private, no-store"', ares_nginx)
        self.assertIn('Cache-Control "no-cache"', ares_nginx)
        self.assertIn("location ~ ^/ares/data/(.+\\.(?:json|csv))$", ares_nginx)
        self.assertIn("application/json json;", ares_nginx)
        self.assertIn("text/csv csv;", ares_nginx)
        self.assertIn("location /ares/assets/", ares_nginx)
        self.assertIn("try_files $uri =404;", ares_nginx)
        self.assertIn("connect-src 'self'", ares_nginx)
        # Nginx drops inherited headers on any location with its own add_header.
        # Check each block so duplicates in one cannot mask omissions in another.
        server, *locations = ares_nginx.split("\n    location ")
        blocks = {"server": server}
        for location in locations:
            name, _, body = location.partition(" {")
            body = body.partition("\n    }")[0]
            if "add_header " in body:
                blocks[name] = body
        self.assertEqual(set(blocks), {
            "server", "/ares/", "/ares/assets/", "@empty_notes",
            r"~ ^/ares/data/((?:[A-Za-z0-9_-]+/)?notes\.json)$",
            r"~ ^/ares/data/(.+\.(?:json|csv))$",
        })
        for name, body in blocks.items():
            for header in (
                'X-Content-Type-Options "nosniff"',
                'X-Frame-Options "SAMEORIGIN"',
                'Referrer-Policy "strict-origin-when-cross-origin"',
                "Content-Security-Policy \"frame-ancestors 'self'; connect-src 'self'\"",
            ):
                self.assertEqual(body.count(f"add_header {header} always;"), 1, (name, header))

    def test_public_oidc_and_ares_forwardauth_render_cleanly(self):
        docs = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set",
                "existingSecret=omop-secrets",
                "--set",
                "domain=omop.example.org",
                "--set",
                "email=ops@example.org",
                "--set",
                "ingress.enabled=true",
                "--set",
                "ares.ingress.enabled=true",
                "--set",
                "jupyterhubAuth.enabled=true",
                "--set",
                "jupyterhubAuth.hubPublicUrl=https://omop-vre.example.org",
                "--set",
                "auth.adminLogins[0]=aaf:admin@uni.example.org",
                "--set",
                "auth.adminLogins[1]=github:example-admin",
                "--set",
                "cdmPostgres.allowJupyterNotebooks=true",
                "--set",
                "cdmPostgres.allowData2Evidence=true",
                "--set",
                "postgresBackup.enabled=true",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}

        # Three separate Ingresses avoid ForwardAuth redirect loops.
        jh_ing = by_kn[("Ingress", "omop-jh-auth")]
        jh_paths = [p["path"] for p in jh_ing["spec"]["rules"][0]["http"]["paths"]]
        self.assertEqual(
            jh_paths,
            ["/jh-auth/authorize", "/jh-auth/callback", "/jh-auth/ares-login"],
        )
        # /verify must NEVER be exposed on public Ingress.
        for ing_name in ("omop-jh-auth", "omop-webapi-auth", "omop", "omop-ares"):
            ing = by_kn[("Ingress", ing_name)]
            paths = [p["path"] for p in ing["spec"]["rules"][0]["http"]["paths"]]
            self.assertNotIn("/jh-auth/verify", paths)

        # Auth rate-limit middleware attaches to omop-jh-auth and omop-webapi-auth
        # (never to general /WebAPI data routes on omop).
        rl_mw = by_kn[("Middleware", "omop-auth-ratelimit")]
        self.assertEqual(rl_mw["spec"]["rateLimit"]["average"], 20)
        self.assertEqual(rl_mw["spec"]["rateLimit"]["burst"], 60)
        self.assertEqual(rl_mw["spec"]["rateLimit"]["period"], "1s")
        self.assertEqual(
            jh_ing["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"],
            "omop-omop-auth-ratelimit@kubernetescrd",
        )
        wa_auth_ing = by_kn[("Ingress", "omop-webapi-auth")]
        self.assertEqual(
            [p["path"] for p in wa_auth_ing["spec"]["rules"][0]["http"]["paths"]],
            ["/WebAPI/user/login", "/WebAPI/user/oauth"],
        )
        self.assertEqual(
            wa_auth_ing["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"],
            "omop-omop-auth-ratelimit@kubernetescrd",
        )
        self.assertNotIn(
            "traefik.ingress.kubernetes.io/router.middlewares",
            by_kn[("Ingress", "omop")]["metadata"].get("annotations") or {},
        )

        ares_ing = by_kn[("Ingress", "omop-ares")]
        self.assertEqual(
            ares_ing["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"],
            "omop-omop-ares-auth@kubernetescrd",
        )
        mw = by_kn[("Middleware", "omop-ares-auth")]
        self.assertEqual(
            mw["spec"]["forwardAuth"]["address"],
            "http://omop-jh-auth.omop.svc.cluster.local:8080/jh-auth/verify",
        )
        self.assertIs(mw["spec"]["forwardAuth"]["trustForwardHeader"], False)

        # WebAPI uses native split-horizon internalUrl and disables DB auth under OIDC.
        webapi_env = {
            e["name"]: e.get("value")
            for e in by_kn[("Deployment", "omop-webapi")]["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertEqual(webapi_env["SECURITY_AUTH_OIDC_ENABLED"], "true")
        self.assertEqual(webapi_env["SECURITY_AUTH_DB_ENABLED"], "false")
        self.assertEqual(webapi_env["SECURITY_AUTH_OIDC_URL"], "https://omop.example.org/jh-auth")
        self.assertEqual(
            webapi_env["SECURITY_AUTH_OIDC_INTERNALURL"],
            "http://omop-jh-auth:8080/jh-auth",
        )
        self.assertEqual(
            webapi_env["SECURITY_AUTH_OAUTH_CALLBACK_UI"],
            "https://omop.example.org/atlas/#/oauth/callback",
        )
        self.assertEqual(
            webapi_env["SECURITY_ADMIN_LOGIN"],
            "aaf:admin@uni.example.org,github:example-admin",
        )
        self.assertEqual(webapi_env["SERVER_SERVLET_SESSION_COOKIE_SAMESITE"], "lax")
        self.assertEqual(webapi_env["SERVER_SERVLET_SESSION_COOKIE_HTTPONLY"], "true")
        self.assertEqual(webapi_env["SERVER_SERVLET_SESSION_COOKIE_NAME"], "__Host-JSESSIONID")
        self.assertEqual(webapi_env["SERVER_SERVLET_SESSION_COOKIE_PATH"], "/")
        self.assertEqual(webapi_env["SERVER_SERVLET_SESSION_COOKIE_SECURE"], "true")

        # ACME HTTP-01 solver NetworkPolicy must render when ingress is enabled so
        # omop-default-deny cannot block cert-manager renewal.
        solver_np = by_kn[("NetworkPolicy", "omop-acme-http01-solver")]
        self.assertEqual(
            solver_np["spec"]["podSelector"]["matchLabels"],
            {"acme.cert-manager.io/http01-solver": "true"},
        )
        self.assertEqual(solver_np["spec"]["ingress"][0]["ports"][0]["port"], 8089)
        self.assertEqual(solver_np["spec"]["egress"], [])

        # Invariant: every Deployment, Job, and CronJob app label in the chart must be
        # explicitly selected by at least one NetworkPolicy or CiliumNetworkPolicy
        # other than omop-default-deny.
        selected_apps = set()
        for doc in docs:
            if doc["kind"] == "NetworkPolicy" and doc["metadata"]["name"] != "omop-default-deny":
                app = ((doc["spec"].get("podSelector") or {}).get("matchLabels") or {}).get("app")
                if app:
                    selected_apps.add(app)
            elif doc["kind"] == "CiliumNetworkPolicy":
                app = ((doc["spec"].get("endpointSelector") or {}).get("matchLabels") or {}).get("app")
                if app:
                    selected_apps.add(app)
        for doc in docs:
            if doc["kind"] == "Deployment":
                app = doc["spec"]["template"]["metadata"]["labels"].get("app")
                self.assertIn(app, selected_apps, f"Deployment {doc['metadata']['name']} stranded by omop-default-deny")
            elif doc["kind"] == "Job":
                app = doc["spec"]["template"]["metadata"]["labels"].get("app")
                self.assertIn(app, selected_apps, f"Job {doc['metadata']['name']} stranded by omop-default-deny")
            elif doc["kind"] == "CronJob":
                app = doc["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["labels"].get("app")
                self.assertIn(app, selected_apps, f"CronJob {doc['metadata']['name']} stranded by omop-default-deny")

        # CDM Postgres allows notebooks + D2E using combined namespaceSelector+podSelector in ONE peer;
        # WebAPI Postgres NEVER allows notebooks.
        cdm_from = by_kn[("NetworkPolicy", "omop-cdm-postgres")]["spec"]["ingress"][0]["from"]
        nb_peers = [
            p for p in cdm_from
            if (p.get("namespaceSelector") or {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "jupyter"
        ]
        self.assertEqual(len(nb_peers), 1)
        self.assertEqual(
            nb_peers[0]["podSelector"]["matchLabels"],
            {"app": "jupyterhub", "component": "singleuser-server"},
        )
        webapi_db_from = by_kn[("NetworkPolicy", "omop-webapi-postgres")]["spec"]["ingress"][0]["from"]
        self.assertFalse(any("namespaceSelector" in p for p in webapi_db_from))

        # Broker mounts signing key with 0440 and matching fsGroup.
        broker_pod = by_kn[("Deployment", "omop-jh-auth")]["spec"]["template"]["spec"]
        self.assertEqual(broker_pod["securityContext"]["fsGroup"], 65532)
        key_vol = next(v for v in broker_pod["volumes"] if v["name"] == "signing-key")
        self.assertEqual(key_vol["secret"]["defaultMode"], 0o440)

        self.assertIn(("CronJob", "omop-postgres-backup"), by_kn)

    def test_fail_closed_guards_and_secret_xor_validation(self):
        base = ["omop", "charts/omop", "-n", "omop", "--set", "domain=omop.example.org", "--set", "email=ops@example.org"]

        # 1. Neither existingSecret nor secrets.* -> must fail.
        with self.assertRaises(AssertionError):
            _helm_template(base)

        # 2. Both existingSecret and secrets.* -> must fail.
        with self.assertRaises(AssertionError):
            _helm_template(base + ["--set", "existingSecret=omop-secrets", "--set", "secrets.webapiJwtSecret=abc"])

        # 3. Public ATLAS ingress without SSO -> must fail.
        with self.assertRaises(AssertionError):
            _helm_template(base + ["--set", "existingSecret=omop-secrets", "--set", "ingress.enabled=true"])

        # 4. Public Ares ingress without SSO -> must fail.
        with self.assertRaises(AssertionError):
            _helm_template(base + ["--set", "existingSecret=omop-secrets", "--set", "ares.ingress.enabled=true"])

        # 5. Bare adminLogin (missing aaf:/github: prefix) -> must fail.
        with self.assertRaises(AssertionError):
            _helm_template(base + ["--set", "existingSecret=omop-secrets", "--set", "auth.adminLogins[0]=admin"])

        # 6. Ares ForwardAuth with non-Traefik ingressClass -> must fail.
        with self.assertRaises(AssertionError):
            _helm_template(
                base
                + [
                    "--set", "existingSecret=omop-secrets",
                    "--set", "ares.ingress.enabled=true",
                    "--set", "jupyterhubAuth.enabled=true",
                    "--set", "jupyterhubAuth.hubPublicUrl=https://hub.example.org",
                    "--set", "ingress.className=nginx",
                ]
            )

        # 7. Chart-managed SOPS secrets mode renders Secret + checksum annotation.
        docs = _helm_template(
            base
            + [
                "--set", "secrets.cdmPostgresAdminPassword=p1",
                "--set", "secrets.cdmEtlPassword=p2",
                "--set", "secrets.cdmWebapiPassword=p3",
                "--set", "secrets.cdmReaderPassword=p4",
                "--set", "secrets.webapiPostgresAdminPassword=p5",
                "--set", "secrets.webapiAdminPassword=p6",
                "--set", "secrets.webapiAppPassword=p7",
                "--set", "secrets.webapiJwtSecret=p8",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertIn(("Secret", "omop-secrets"), by_kn)
        self.assertIn(
            "checksum/secret",
            by_kn[("Deployment", "omop-webapi")]["spec"]["template"]["metadata"]["annotations"],
        )

    def test_apps_omop_and_d2e_feature_toggle_matrix(self):
        ex = REPO_ROOT / "examples" / "openstack-magnum"
        for omop_on, d2e_on in itertools.product((False, True), repeat=2):
            args = [
                "apps",
                "charts/apps",
                "-n",
                "argo",
                "-f", str(ex / "config.yaml"),
                "-f", str(ex / "org.yaml"),
                "-f", str(ex / "server.yaml"),
                "-f", str(ex / "alerts.yaml"),
                "--set", f"omop.enabled={'true' if omop_on else 'false'}",
                "--set", f"omop.ingress.enabled={'true' if omop_on else 'false'}",
                "--set", f"omop.ares.ingress.enabled={'true' if omop_on else 'false'}",
                "--set", f"omop.jupyterhubAuth.enabled={'true' if omop_on else 'false'}",
                "--set", f"omop.cdmPostgres.allowJupyterNotebooks={'true' if omop_on else 'false'}",
                "--set", f"data2evidence.enabled={'true' if d2e_on else 'false'}",
                "--set", f"data2evidence.ingress.enabled={'true' if d2e_on else 'false'}",
                "--set", f"data2evidence.jupyterhubAuth.enabled={'true' if d2e_on else 'false'}",
                "--set", f"data2evidence.experimental.acknowledgeBetaPublicIngress={'true' if d2e_on else 'false'}",
                "--set", "data2evidence.externalUrl=",
            ]
            docs = _helm_template(args)
            names = {d["metadata"]["name"] for d in docs}
            self.assertEqual("omop" in names, omop_on)
            self.assertEqual("data2evidence" in names, d2e_on)

            jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
            jup_vals = yaml.safe_load(
                next(s["helm"]["values"] for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
            )
            su_env = jup_vals["jupyterhub"]["singleuser"].get("extraEnv") or {}
            self.assertEqual("SCIDESKTOP_ATLAS_URL" in su_env, omop_on)
            if omop_on:
                self.assertEqual(
                    su_env["SCIDESKTOP_ATLAS_URL"],
                    "https://omop.example.org/WebAPI/user/login/openid",
                )
                self.assertEqual(
                    su_env["SCIDESKTOP_ARES_URL"],
                    "https://omop.example.org/ares/",
                )
            self.assertEqual("SCIDESKTOP_ARES_URL" in su_env, omop_on)
            self.assertEqual("WEBAPI_URL" in su_env, omop_on)
            self.assertNotIn("PGHOST", su_env)
            self.assertNotIn("PGPASSWORD", su_env)
            custom_cdm = (jup_vals["jupyterhub"].get("custom") or {}).get("omopCdmAccess") or {}
            self.assertEqual(bool(custom_cdm.get("enabled")), omop_on)
            self.assertEqual("SCIDESKTOP_DATA2EVIDENCE_URL" in su_env, d2e_on)
            hub_env = jup_vals["jupyterhub"]["hub"].get("extraEnv") or {}
            self.assertEqual("OMOP_OAUTH_CLIENT_SECRET" in hub_env, omop_on)

        # External Data2Evidence VM mode (enabled=false + externalUrl) injects SCIDESKTOP_DATA2EVIDENCE_URL cleanly.
        ext_docs = _helm_template([
            "apps", "charts/apps", "-n", "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
            "--set", "data2evidence.enabled=false",
            "--set", "data2evidence.externalUrl=https://d2e.example.org/",
        ])
        self.assertNotIn("data2evidence", {d["metadata"]["name"] for d in ext_docs})
        jup_ext = next(d for d in ext_docs if d["metadata"]["name"] == "jupyter")
        jup_ext_vals = yaml.safe_load(
            next(s["helm"]["values"] for s in jup_ext["spec"]["sources"] if s.get("path") == "charts/jupyter")
        )
        self.assertEqual(
            jup_ext_vals["jupyterhub"]["singleuser"]["extraEnv"]["SCIDESKTOP_DATA2EVIDENCE_URL"],
            "https://d2e.example.org/",
        )

        # Ambiguous enabled=true + externalUrl or non-HTTPS/credentialed externalUrl must fail closed.
        for bad_d2e in (
            ["--set", "data2evidence.enabled=true", "--set", "data2evidence.externalUrl=https://d2e.example.org/"],
            ["--set", "data2evidence.enabled=false", "--set", "data2evidence.externalUrl=http://d2e.example.org/"],
            ["--set", "data2evidence.enabled=false", "--set", "data2evidence.externalUrl=https://u:p@d2e.example.org/"],
        ):
            proc = subprocess.run(
                [
                    "helm", "template", "apps", "charts/apps", "-n", "argo",
                    "-f", str(ex / "config.yaml"),
                    "-f", str(ex / "org.yaml"),
                    "-f", str(ex / "server.yaml"),
                    "-f", str(ex / "alerts.yaml"),
                    *bad_d2e,
                ],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"Expected failure for {bad_d2e}")

        # Data2Evidence CDM Postgres NetworkPolicy targets strictly app=d2e-trex.
        omop_d2e_docs = _helm_template([
            "omop", "charts/omop", "-n", "omop",
            "--set", "existingSecret=omop-secrets",
            "--set", "cdmPostgres.allowData2Evidence=true",
        ])
        cdm_np = next(d for d in omop_d2e_docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "omop-cdm-postgres")
        d2e_peers = [
            p for p in cdm_np["spec"]["ingress"][0]["from"]
            if (p.get("namespaceSelector") or {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "data2evidence"
        ]
        self.assertEqual(len(d2e_peers), 1)
        self.assertEqual(d2e_peers[0]["podSelector"]["matchLabels"], {"app": "d2e-trex"})

    @unittest.skipUnless(shutil.which("node"), "Node.js required to exercise ATLAS browser script")
    def test_atlas_sso_browser_behavior(self):
        subprocess.run(["node", "charts/omop/tests/atlas-sso.test.cjs"], cwd=REPO_ROOT, check=True)

    @unittest.skipUnless(shutil.which("node"), "Node.js required to exercise ATLAS browser script")
    def test_atlas_source_loader_plugin(self):
        subprocess.run(["node", "charts/omop/tests/atlas-source-loader.test.cjs"], cwd=REPO_ROOT, check=True)

    def test_atlas_plugin_manifest_keeps_source_loading_enabled(self):
        # ATLAS 3.0.2 loads its CDM sources only if plugins.json lists a plugin.
        # Otherwise it queries the SYNPUF1K demo key and concept sets fail with 500.
        cases = {
            "stock": ([], False),
            "downloads": (["--set", "atlas.blockDownloads=true"], True),
            "sso": ([
                "--set", "domain=omop.example.org,email=ops@example.org,ingress.enabled=true",
                "--set", "jupyterhubAuth.enabled=true,jupyterhubAuth.hubPublicUrl=https://hub.example.org",
            ], True),
        }
        for name, (extra, overridden) in cases.items():
            with self.subTest(name):
                docs = _helm_template(["omop", "charts/omop", "--set", "existingSecret=omop-secrets", *extra])
                by_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}
                data = by_name["ConfigMap", "omop-atlas3-config"]["data"]
                pod = by_name["Deployment", "omop-atlas3"]["spec"]["template"]["spec"]
                mounts = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}
                self.assertNotIn('"plugins" (list) ', data["Caddyfile"])
                self.assertEqual('"plugins" (list (dict "id" "sciget-source-loader"' in data["Caddyfile"], overridden)
                self.assertEqual('"entryPoint" "/atlas/atlas-source-loader.js"' in data["Caddyfile"], overridden)
                self.assertEqual("atlas-source-loader.js" in data, overridden)
                self.assertEqual("/srv/atlas/atlas-source-loader.js" in mounts, overridden)
                self.assertIn("/atlas/sciget-layout.css", data["Caddyfile"])
                if overridden:
                    self.assertTrue(mounts["/srv/atlas/atlas-source-loader.js"]["readOnly"])
                    self.assertEqual(mounts["/srv/atlas/atlas-source-loader.js"]["subPath"], "atlas-source-loader.js")

    def test_atlas_sso_only_in_jupyterhub_mode(self):
        for oidc in (False, True):
            with self.subTest(oidc=oidc):
                docs = _helm_template([
                    "omop", "charts/omop", "--set", "existingSecret=omop-secrets",
                    "--set", "domain=omop.example.org,email=ops@example.org,ingress.enabled=true",
                    "--set", "jupyterhubAuth.hubPublicUrl=https://hub.example.org",
                    "--set", "jupyterhubAuth.enabled=true" if oidc else "auth.allowPublicDbAuth=true",
                ])
                by_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}
                data = by_name["ConfigMap", "omop-atlas3-config"]["data"]
                pod = by_name["Deployment", "omop-atlas3"]["spec"]["template"]["spec"]
                mounts = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}
                self.assertEqual("atlas-sso.js" in data, oidc)
                self.assertEqual("/srv/atlas/atlas-sso.js" in mounts, oidc)
                self.assertEqual("/atlas/atlas-sso.js" in data["Caddyfile"], oidc)
                if oidc:
                    mount = mounts["/srv/atlas/atlas-sso.js"]
                    self.assertTrue(mount["readOnly"])
                    self.assertEqual(mount["subPath"], "atlas-sso.js")
                    self.assertEqual(data["atlas-sso.js"], (REPO_ROOT / "charts/omop/files/atlas-sso.js").read_text())
                    self.assertIn("script-src 'self'", data["Caddyfile"])
                    self.assertIn("path /config/plugins.json", data["Caddyfile"])
                    self.assertIn("not file /plugins/", data["Caddyfile"])

    def test_shiny_requires_authenticated_ares_and_only_uses_read_only_reports(self):
        base = ["omop", "charts/omop", "--set", "existingSecret=example-secret,ares.shiny.enabled=true",
                "--set", "domain=omop.example.org,email=ops@example.org,ares.ingress.enabled=true",
                "--set", "jupyterhubAuth.enabled=true,jupyterhubAuth.hubPublicUrl=https://hub.example.org"]
        for override in ("ares.allowPublicReadOnly=true", "ares.ingress.enabled=false",
                         "jupyterhubAuth.enabled=false", "networkPolicy.enabled=false"):
            with self.assertRaises(AssertionError):
                _helm_template([*base, "--set", override])
        docs = _helm_template(base)
        by_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        pod = by_name["Deployment", "omop-ares"]["spec"]["template"]["spec"]
        shiny = next(c for c in pod["containers"] if c["name"] == "shiny")
        self.assertIn("@sha256:", shiny["image"])
        self.assertTrue(shiny["securityContext"]["readOnlyRootFilesystem"])
        self.assertTrue(next(m for m in shiny["volumeMounts"] if m["name"] == "ares-data")["readOnly"])
        cfg = by_name["ConfigMap", "omop-ares-config"]["data"]
        self.assertIn("listen 3838 127.0.0.1", cfg["shiny-server.conf"])
        self.assertIn("location ^~ /ares/shiny/", cfg["nginx.conf"])
        self.assertIn('proxy_set_header Cookie "";', cfg["nginx.conf"])
        self.assertIn('proxy_set_header Authorization "";', cfg["nginx.conf"])
        self.assertEqual([p["port"] for p in by_name["Service", "omop-ares"]["spec"]["ports"]], [8080])

    def test_download_controls_are_scoped_in_parent_and_child_charts(self):
        ex = REPO_ROOT / "examples" / "openstack-magnum"
        docs = _helm_template([
            "apps", "charts/apps", "-n", "argo",
            "-f", str(ex / "config.yaml"), "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"), "-f", str(ex / "alerts.yaml"),
            "--set", "omop.enabled=true,omop.atlas.blockDownloads=true",
            "--set", "omop.ares.ingress.enabled=true,omop.jupyterhubAuth.enabled=true,omop.ares.shiny.enabled=true",
            "--set", "jupyter.disableDownloadUI.enabled=true,jupyter.disableDownloadUI.blockFileRoutes=true",
            "--set", "jupyter.disableDownloadUI.onlyForImages[0]=registry.example.org/omop",
            "--set", "data2evidence.enabled=true,data2evidence.ingress.enabled=true",
            "--set", "data2evidence.experimental.acknowledgeBetaPublicIngress=true",
            "--set", "data2evidence.domain=d2e.example.org,data2evidence.jupyterhubAuth.enabled=true",
        ])
        def child_values(name):
            app = next(d for d in docs if d["metadata"]["name"] == name)
            return yaml.safe_load(next(s["helm"]["values"] for s in app["spec"]["sources"]
                                       if s.get("path") == "charts/" + name))

        self.assertTrue(child_values("omop")["atlas"]["blockDownloads"])
        self.assertTrue(child_values("omop")["ares"]["shiny"]["enabled"])
        hub = child_values("jupyter")["jupyterhub"]
        self.assertEqual(hub["singleuser"]["extraEnv"]["SCIDESKTOP_DATA2EVIDENCE_URL"],
                         "https://d2e.example.org/")
        self.assertTrue(hub["singleuser"]["extraEnv"]["SCIDESKTOP_SHINY_URL"].endswith("/ares/shiny/"))
        self.assertNotIn("SCIDESKTOP_DISABLE_DOWNLOADS", hub["singleuser"].get("extraEnv", {}))
        self.assertEqual(hub["custom"]["disableDownloadUI"], {
            "enabled": True, "onlyForImages": ["registry.example.org/omop"], "blockFileRoutes": True,
        })
        policy, = _helm_template([
            "jupyter", "charts/jupyter", "--show-only", "templates/disable-download-ui.yml",
            "--set", "disableDownloadUI.enabled=true,disableDownloadUI.blockFileRoutes=true",
        ])
        disabled = json.loads(policy["data"]["page_config.json"])["disabledExtensions"]
        for plugin in ("docmanager-extension:download", "filebrowser-extension:download",
                       "notebook-extension:export"):
            self.assertIs(disabled["@jupyterlab/" + plugin], True)
        handlers = policy["data"]["sciget_download_policy.py"]
        for route in ("files", "nbconvert"):
            self.assertIn(f'(r"/{route}/.*", ErrorHandler, {{"status_code": 403}})', handlers)
        for enabled in (True, False):
            docs = _helm_template([
                "omop", "charts/omop", "--set", "existingSecret=omop-secrets",
                "--set", f"atlas.blockDownloads={str(enabled).lower()}",
            ])
            config = next(d["data"]["Caddyfile"] for d in docs if d["metadata"]["name"] == "omop-atlas3-config")
            self.assertEqual("sandbox allow-scripts" in config, enabled)
            self.assertNotIn("allow-downloads", config)
            self.assertEqual(".chart-export-controls" in config, enabled)
            self.assertNotIn("atlas-sso.js", config)

        # Mutual exclusion: cannot enable both omop.ares.shiny and standalone omop.shiny ingress simultaneously.
        conflict = subprocess.run(
            [
                "helm", "template", "apps", "charts/apps", "-n", "argo",
                "-f", str(ex / "config.yaml"), "-f", str(ex / "org.yaml"),
                "-f", str(ex / "server.yaml"), "-f", str(ex / "alerts.yaml"),
                "--set", "omop.enabled=true,omop.ares.ingress.enabled=true,omop.jupyterhubAuth.enabled=true",
                "--set", "omop.ares.shiny.enabled=true,omop.shiny.enabled=true,omop.shiny.ingress.enabled=true",
            ],
            cwd=REPO_ROOT, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(conflict.returncode, 0)

        # Standalone charts/omop also rejects enabling both ares.shiny and shiny simultaneously.
        standalone_conflict = subprocess.run(
            [
                "helm", "template", "omop", "charts/omop", "-n", "omop",
                "--set", "existingSecret=omop-secrets,domain=omop.example.org,email=ops@example.org",
                "--set", "ares.ingress.enabled=true,jupyterhubAuth.enabled=true,jupyterhubAuth.hubPublicUrl=https://hub.example.org",
                "--set", "ares.shiny.enabled=true,shiny.enabled=true",
            ],
            cwd=REPO_ROOT, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(standalone_conflict.returncode, 0)

        # Data2Evidence roleName/roleGroups override omop.jupyterhubAuth on data2evidenceOAuth.
        d2e_roles_docs = _helm_template([
            "apps", "charts/apps", "-n", "argo",
            "-f", str(ex / "config.yaml"), "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"), "-f", str(ex / "alerts.yaml"),
            "--set", "omop.enabled=true,omop.jupyterhubAuth.enabled=true",
            "--set", "omop.jupyterhubAuth.roleName=omop-role,omop.jupyterhubAuth.roleGroups[0]=omop-group",
            "--set", "data2evidence.enabled=true,data2evidence.jupyterhubAuth.enabled=true",
            "--set", "data2evidence.jupyterhubAuth.roleName=d2e-role,data2evidence.jupyterhubAuth.roleGroups[0]=d2e-group",
        ])
        d2e_jup = next(d for d in d2e_roles_docs if d["metadata"]["name"] == "jupyter")
        d2e_jup_vals = yaml.safe_load(
            next(s["helm"]["values"] for s in d2e_jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
        )
        self.assertEqual(d2e_jup_vals["jupyterhub"]["custom"]["data2evidenceOAuth"]["roleName"], "d2e-role")
        self.assertEqual(d2e_jup_vals["jupyterhub"]["custom"]["data2evidenceOAuth"]["roleGroups"], ["d2e-group"])

    def test_jupyter_omop_mounts_hook_executes_cleanly_for_default_and_download_only_configs(self):
        import asyncio
        from types import SimpleNamespace

        jup_vals = yaml.safe_load((REPO_ROOT / "charts/jupyter/values.yaml").read_text())
        hook_src = jup_vals["jupyterhub"]["hub"]["extraConfig"]["omop-mounts"]

        def run_hook(cfg_map: dict):
            def _get_config(key, default=None):
                return cfg_map.get(key, default)

            c = SimpleNamespace(KubeSpawner=SimpleNamespace(modify_pod_hook=None))
            ns = {"c": c, "get_config": _get_config}
            exec(compile(hook_src, "omop-mounts", "exec"), ns)
            return c.KubeSpawner.modify_pod_hook

        # 1. Chart defaults / empty config (non-OMOP cluster) must NOT raise NameError.
        self.assertIsNone(run_hook({}))

        # 2. Only disableDownloadUI enabled (no OMOP storage/CDM/agents) installs hook and trims image names.
        hook = run_hook({
            "custom.disableDownloadUI": {
                "enabled": True,
                "onlyForImages": ["  ghcr.io/scigetorg/omopdesktop  "],
                "blockFileRoutes": True,
            }
        })
        self.assertIsNotNone(hook)

        def make_pod(image: str):
            ct = SimpleNamespace(name="notebook", image=image, env=[], volume_mounts=[])
            return SimpleNamespace(
                metadata=SimpleNamespace(labels={}),
                spec=SimpleNamespace(containers=[ct], init_containers=[], volumes=[]),
            )

        matched_pod = asyncio.run(hook(SimpleNamespace(), make_pod("ghcr.io/scigetorg/omopdesktop:v1")))
        matched_env = {e.name: e.value for e in matched_pod.spec.containers[0].env}
        self.assertEqual(matched_env["SCIDESKTOP_DISABLE_DOWNLOADS"], "true")
        self.assertEqual(matched_env["NEURODESKTOP_DISABLE_DOWNLOADS"], "true")

        other_pod = asyncio.run(hook(SimpleNamespace(), make_pod("ghcr.io/scigetorg/datadesktop:v1")))
        other_env = {e.name: e.value for e in other_pod.spec.containers[0].env}
        self.assertNotIn("SCIDESKTOP_DISABLE_DOWNLOADS", other_env)

    def test_apps_atlas_url_matches_auth_mode_and_atlas_provider(self):
        ex = REPO_ROOT / "examples" / "openstack-magnum"
        base = [
            "apps", "charts/apps", "-n", "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
            "--set", "omop.enabled=true",
        ]

        def render_su_env(extra: list[str]) -> dict:
            docs = _helm_template(base + extra)
            jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
            jup_vals = yaml.safe_load(
                next(s["helm"]["values"] for s in jup["spec"]["sources"] if s.get("path") == "charts/jupyter")
            )
            return jup_vals["jupyterhub"]["singleuser"].get("extraEnv") or {}

        # 1. Public ATLAS + JupyterHub SSO -> direct WebAPI OIDC login URL matching atlas3 config-local.json.
        oidc_env = render_su_env([
            "--set", "omop.ingress.enabled=true",
            "--set", "omop.jupyterhubAuth.enabled=true",
        ])
        self.assertEqual(
            oidc_env["SCIDESKTOP_ATLAS_URL"],
            "https://omop.example.org/WebAPI/user/login/openid",
        )
        omop_docs = _helm_template([
            "omop", "charts/omop", "-n", "omop",
            "--set", "existingSecret=omop-secrets",
            "--set", "domain=omop.example.org",
            "--set", "email=ops@example.org",
            "--set", "ingress.enabled=true",
            "--set", "jupyterhubAuth.enabled=true",
            "--set", "jupyterhubAuth.hubPublicUrl=https://hub.example.org",
        ])
        atlas_cm = next(
            d for d in omop_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "omop-atlas3-config"
        )
        atlas_cfg = json.loads(atlas_cm["data"]["config-local.json"])
        self.assertEqual(
            oidc_env["SCIDESKTOP_ATLAS_URL"],
            f"https://omop.example.org{atlas_cfg['api']['url']}/{atlas_cfg['authProviders'][0]['url']}",
        )

        # 2. Public ATLAS with DB auth (no JupyterHub SSO) -> plain /atlas/.
        db_env = render_su_env([
            "--set", "omop.ingress.enabled=true",
            "--set", "omop.jupyterhubAuth.enabled=false",
            "--set", "omop.auth.allowPublicDbAuth=true",
        ])
        self.assertEqual(db_env["SCIDESKTOP_ATLAS_URL"], "https://omop.example.org/atlas/")

        # 3. Public Ares only (ATLAS ingress off) -> no SCIDESKTOP_ATLAS_URL even with jupyterhubAuth=true.
        ares_only_env = render_su_env([
            "--set", "omop.ingress.enabled=false",
            "--set", "omop.ares.ingress.enabled=true",
            "--set", "omop.jupyterhubAuth.enabled=true",
        ])
        self.assertNotIn("SCIDESKTOP_ATLAS_URL", ares_only_env)
        self.assertEqual(ares_only_env["SCIDESKTOP_ARES_URL"], "https://omop.example.org/ares/")

    def test_full_feature_render_preserves_all_services_jobs_and_isolation(self):
        docs = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set", "existingSecret=omop-secrets",
                "--set", "domain=omop.example.org",
                "--set", "email=ops@example.org",
                "--set", "ingress.enabled=true",
                "--set", "ares.ingress.enabled=true",
                "--set", "jupyterhubAuth.enabled=true",
                "--set", "jupyterhubAuth.hubPublicUrl=https://omop-vre.example.org",
                "--set", "cdmPostgres.bootstrapJob.enabled=true",
                "--set", "atlas.sourceRegisterJob.enabled=true",
                "--set", "ares.indexerJob.enabled=true",
                "--set", "ares.indexerJob.image=ohdsi/broadsea-hades:1.19.0@sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "--set", "postgresBackup.enabled=true",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        for required_obj in (
            ("Service", "omop-ares"),
            ("Service", "omop-atlas3"),
            ("Service", "omop-webapi"),
            ("Service", "omop-webapi-postgres"),
            ("Service", "omop-cdm-postgres"),
            ("Service", "omop-jh-auth"),
            ("Job", "omop-cdm-bootstrap-1"),
            ("Job", "omop-webapi-source-register-1"),
            ("Job", "omop-ares-indexer-1"),
            ("CronJob", "omop-postgres-backup"),
            ("NetworkPolicy", "omop-ares-indexer"),
            ("NetworkPolicy", "omop-cdm-bootstrap"),
            ("NetworkPolicy", "omop-webapi-bootstrap"),
        ):
            self.assertIn(required_obj, by_kn, f"Missing {required_obj} in full-feature render")

        # Quoted boolean string "false" must be rejected by values.schema.json.
        with self.assertRaises(AssertionError):
            _helm_template(
                [
                    "omop", "charts/omop", "-n", "omop",
                    "--set", "existingSecret=omop-secrets",
                    "--set", "domain=omop.example.org",
                    "--set", "email=ops@example.org",
                    "--set-string", "ares.allowPublicReadOnly=false",
                ]
            )

        # omop-webapi-postgres must NOT admit omop-ares-indexer or omop-cdm-bootstrap.
        webapi_pg_apps = [
            (p.get("podSelector") or {}).get("matchLabels", {}).get("app")
            for p in by_kn[("NetworkPolicy", "omop-webapi-postgres")]["spec"]["ingress"][0]["from"]
        ]
        self.assertNotIn("omop-ares-indexer", webapi_pg_apps)
        self.assertNotIn("omop-cdm-bootstrap", webapi_pg_apps)
        self.assertIn("omop-webapi-bootstrap", webapi_pg_apps)

        # omop-ares-indexer runs with readOnlyRootFilesystem=true.
        idx_ctr = by_kn[("Job", "omop-ares-indexer-1")]["spec"]["template"]["spec"]["containers"][0]
        self.assertTrue(idx_ctr["securityContext"]["readOnlyRootFilesystem"])

        # Source registration uses WebAPI Hibernate sequences and reconciles existing source_daimon rows.
        reg_cmd = "\n".join(
            by_kn[("Job", "omop-webapi-source-register-1")]["spec"]["template"]["spec"]["containers"][0]["command"]
        )
        self.assertIn("nextval('webapi.source_sequence')", reg_cmd)
        self.assertIn("nextval('webapi.source_daimon_sequence')", reg_cmd)
        self.assertIn("UPDATE webapi.source_daimon sd", reg_cmd)
        self.assertNotIn("MAX(source_id)", reg_cmd)

        # Backup CronJob dumps as postgres superuser so non-omop_etl tables succeed.
        backup_cmd = "\n".join(
            by_kn[("CronJob", "omop-postgres-backup")]["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["command"]
        )
        self.assertIn('"omop-cdm" "omop-cdm-postgres" "postgres"', backup_cmd)
        self.assertIn('"omop-webapi" "omop-webapi-postgres" "postgres"', backup_cmd)

        # Ares indexer NetworkPolicy reaches ONLY DNS and omop-cdm-postgres (never omop-webapi-postgres).
        idx_egress = by_kn[("NetworkPolicy", "omop-ares-indexer")]["spec"]["egress"]
        targets = [
            (p.get("podSelector") or {}).get("matchLabels", {}).get("app")
            for r in idx_egress
            for p in r.get("to", [])
        ]
        self.assertIn("omop-cdm-postgres", targets)
        self.assertNotIn("omop-webapi-postgres", targets)

        # atlas.enabled=false with ingress.enabled=true must NOT deploy omop-jh-auth when ares.ingress=false.
        docs_no_atlas = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set", "existingSecret=omop-secrets",
                "--set", "domain=omop.example.org",
                "--set", "email=ops@example.org",
                "--set", "atlas.enabled=false",
                "--set", "ingress.enabled=true",
                "--set", "ares.ingress.enabled=false",
                "--set", "jupyterhubAuth.enabled=true",
                "--set", "jupyterhubAuth.hubPublicUrl=https://omop-vre.example.org",
            ]
        )
        no_atlas_kn = {(d["kind"], d["metadata"]["name"]) for d in docs_no_atlas}
        self.assertNotIn(("Deployment", "omop-jh-auth"), no_atlas_kn)

    def test_webapi_mounts_writable_logs_emptydir(self) -> None:
        docs = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set", "existingSecret=omop-secrets",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        webapi = by_kn[("Deployment", "omop-webapi")]
        container = webapi["spec"]["template"]["spec"]["containers"][0]
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        mounts = {m["mountPath"]: m["name"] for m in container["volumeMounts"]}
        self.assertIn("/var/lib/ohdsi/webapi/logs", mounts)
        vol_name = mounts["/var/lib/ohdsi/webapi/logs"]
        vols = {v["name"]: v for v in webapi["spec"]["template"]["spec"]["volumes"]}
        self.assertIn("emptyDir", vols[vol_name])

    def test_shared_nfs_renders_ro_ganesha_and_cilium_node_only_policy(self) -> None:
        docs = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set", "existingSecret=omop-secrets",
                "--set", "cni=cilium",
                "--set", "sharedNfs.enabled=true",
                "--set", "sharedNfs.clusterIP=172.24.20.50",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        pvc = by_kn[("PersistentVolumeClaim", "omop-shared-nfs-data")]
        self.assertEqual(
            pvc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
            "Prune=false,Delete=false",
        )
        svc = by_kn[("Service", "omop-shared-nfs")]
        self.assertEqual(svc["spec"]["clusterIP"], "172.24.20.50")

        cm = by_kn[("ConfigMap", "omop-shared-nfs-ganesha")]
        conf = cm["data"]["ganesha.conf"]
        self.assertIn("Only_Numeric_Owners = true;", conf)
        self.assertIn("Graceless = true;", conf)
        self.assertIn("Access_Type = RO;", conf)
        self.assertIn("Squash = Root_Squash;", conf)
        self.assertIn("Protocols = 4;", conf)

        dep = by_kn[("Deployment", "omop-shared-nfs")]
        self.assertEqual(dep["spec"]["strategy"]["type"], "Recreate")
        self.assertFalse(dep["spec"]["template"]["spec"]["automountServiceAccountToken"])
        self.assertEqual(
            dep["spec"]["template"]["metadata"]["annotations"]["cluster-autoscaler.kubernetes.io/safe-to-evict"],
            "false",
        )
        nfs_ct = dep["spec"]["template"]["spec"]["containers"][0]
        self.assertIs(nfs_ct["securityContext"]["privileged"], False)
        self.assertIs(nfs_ct["securityContext"]["allowPrivilegeEscalation"], False)
        self.assertEqual(nfs_ct["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertEqual(
            set(nfs_ct["securityContext"]["capabilities"]["add"]),
            {"DAC_READ_SEARCH", "DAC_OVERRIDE", "SETUID", "SETGID", "SYS_RESOURCE"},
        )
        export_mount = next(m for m in nfs_ct["volumeMounts"] if m["mountPath"] == "/export")
        self.assertTrue(export_mount["readOnly"])

        cnp = by_kn[("CiliumNetworkPolicy", "omop-shared-nfs-ingress")]
        self.assertEqual(cnp["spec"]["ingress"][0]["fromEntities"], ["host", "remote-node"])
        eg_np = by_kn[("NetworkPolicy", "omop-shared-nfs-egress")]
        self.assertEqual(eg_np["spec"]["policyTypes"], ["Egress"])
        self.assertEqual(eg_np["spec"]["egress"], [])

        # NetworkPolicy for sharedNfs must still render even when networkPolicy.enabled=false.
        docs_np_off = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set", "existingSecret=omop-secrets",
                "--set", "networkPolicy.enabled=false",
                "--set", "cni=cilium",
                "--set", "sharedNfs.enabled=true",
                "--set", "sharedNfs.clusterIP=172.24.20.50",
            ]
        )
        np_off_kn = {(d["kind"], d["metadata"]["name"]) for d in docs_np_off}
        self.assertIn(("CiliumNetworkPolicy", "omop-shared-nfs-ingress"), np_off_kn)
        self.assertIn(("NetworkPolicy", "omop-shared-nfs-egress"), np_off_kn)

    def test_shared_nfs_fails_closed_without_cluster_ip_or_cilium_allow_cidrs(self) -> None:
        for bad_args in (
            ["--set", "cni=cilium", "--set", "sharedNfs.enabled=true"],
            ["--set", "cni=cilium", "--set", "sharedNfs.enabled=true", "--set", "sharedNfs.clusterIP=999.1.1.1"],
            ["--set", "cni=cilium", "--set", "sharedNfs.enabled=true", "--set", "sharedNfs.clusterIP=dead"],
            ["--set", "cni=standard", "--set", "sharedNfs.enabled=true", "--set", "sharedNfs.clusterIP=172.24.20.50"],
            ["--set", "networkPolicy.enabled=false", "--set", "cni=standard", "--set", "sharedNfs.enabled=true", "--set", "sharedNfs.clusterIP=172.24.20.50"],
            ["--set-string", "sharedNfs.enabled=false"],
        ):
            proc = subprocess.run(
                [
                    "helm", "template", "omop", "charts/omop", "-n", "omop",
                    "--set", "existingSecret=omop-secrets",
                    *bad_args,
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"Expected failure for {bad_args}")

    def test_ares_indexer_job_bundled_script_and_least_privilege(self) -> None:
        hades_img = "ghcr.io/neurodesk/ohdsihades:1.23.0@sha256:" + "a" * 64
        docs = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set", "existingSecret=omop-secrets",
                "--set", "ares.indexerJob.enabled=true",
                "--set", f"ares.indexerJob.image={hades_img}",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertIn(("ConfigMap", "omop-ares-indexer-script"), by_kn)
        script_text = by_kn[("ConfigMap", "omop-ares-indexer-script")]["data"]["ares_index.R"]
        self.assertIn("AresIndexer::buildNetworkIndex", script_text)
        self.assertIn("ares_checks.R", by_kn[("ConfigMap", "omop-ares-indexer-script")]["data"])
        self.assertIn("set_person_total(", script_text)
        self.assertIn("validate_dqd(dqd$CheckResults", script_text)
        self.assertIn("cdmVersion = dqd_cdm_ver", script_text.split("executeDqChecks(", 1)[1])
        self.assertIn("^[a-z_][a-z0-9_]*$", script_text)

        job = by_kn[("Job", "omop-ares-indexer-1")]
        pod_spec = job["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["securityContext"]["runAsGroup"], 101)
        self.assertEqual(pod_spec["securityContext"]["fsGroup"], 101)
        ct = pod_spec["containers"][0]
        self.assertEqual(ct["command"], ["Rscript", "/scripts/ares_index.R"])
        env_map = {e["name"]: e for e in ct["env"]}
        self.assertEqual(env_map["PGUSER"]["value"], "omop_ares")
        self.assertEqual(env_map["PGPASSWORD"]["valueFrom"]["secretKeyRef"]["key"], "cdm-ares-password")
        self.assertEqual(env_map["ACHILLES_CDM_VERSION"]["value"], "auto")
        self.assertEqual(env_map["DQD_CDM_VERSION"]["value"], "auto")
        self.assertEqual(env_map["DQD_FAILURE_POLICY"]["value"], "fail")
        # Least privilege: ares.indexerJob NEVER receives cdm-etl-password or SEED_EUNOMIA.
        self.assertNotIn("SEED_EUNOMIA", env_map)
        self.assertNotIn("ETL_PASSWORD", env_map)

        # Legacy seedEunomia=true must fail closed; custom command override + warn policy still work.
        with self.assertRaises(AssertionError):
            _helm_template(
                [
                    "omop", "charts/omop", "-n", "omop",
                    "--set", "existingSecret=omop-secrets",
                    "--set", "ares.indexerJob.enabled=true",
                    "--set", f"ares.indexerJob.image={hades_img}",
                    "--set", "ares.indexerJob.seedEunomia=true",
                ]
            )

        docs_override = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set", "existingSecret=omop-secrets",
                "--set", "ares.indexerJob.enabled=true",
                "--set", f"ares.indexerJob.image={hades_img}",
                "--set", "ares.indexerJob.dqdFailurePolicy=warn",
                "--set", "ares.indexerJob.command[0]=/bin/true",
            ]
        )
        by_kn_ov = {(d["kind"], d["metadata"]["name"]): d for d in docs_override}
        ct_ov = by_kn_ov[("Job", "omop-ares-indexer-1")]["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(ct_ov["command"], ["/bin/true"])
        env_ov = {e["name"]: e for e in ct_ov["env"]}
        self.assertEqual(env_ov["DQD_FAILURE_POLICY"]["value"], "warn")
        self.assertNotIn("ETL_PASSWORD", env_ov)

    def test_operator_jobs_seed_usagi_and_ares_indexer_with_dedicated_role(self) -> None:
        docs = _helm_template(
            [
                "omop",
                "charts/omop",
                "-n",
                "omop",
                "--set", "cni=cilium",
                "--set", "sharedNfs.enabled=true",
                "--set", "sharedNfs.clusterIP=172.24.20.50",
                "--set", "secrets.cdmPostgresAdminPassword=p1",
                "--set", "secrets.cdmEtlPassword=p2",
                "--set", "secrets.cdmWebapiPassword=p3",
                "--set", "secrets.cdmReaderPassword=p4",
                "--set", "secrets.cdmAresPassword=p-ares",
                "--set", "secrets.webapiPostgresAdminPassword=p5",
                "--set", "secrets.webapiAdminPassword=p6",
                "--set", "secrets.webapiAppPassword=p7",
                "--set", "secrets.webapiJwtSecret=p8",
                "--set", "cdmPostgres.bootstrapJob.enabled=true",
                "--set", "cdmPostgres.seedJob.enabled=true",
                "--set", "cdmPostgres.seedJob.revision=2",
                "--set", "cdmPostgres.seedJob.dataset=vocab-from-shared-nfs",
                "--set", "usagiIndexJob.enabled=true",
                "--set", "usagiIndexJob.revision=3",
                "--set", "usagiIndexJob.useSharedNfs=true",
                "--set", "ares.indexerJob.enabled=true",
                "--set", "ares.indexerJob.revision=4",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}

        # Dedicated omop_ares role + pg_trgm extension in init script and Secret.
        sec = by_kn[("Secret", "omop-secrets")]
        self.assertEqual(sec["stringData"]["cdm-ares-password"], "p-ares")
        init_sh = by_kn[("ConfigMap", "omop-cdm-postgres-init")]["data"]["01-init-cdm.sh"]
        self.assertIn("CREATE EXTENSION IF NOT EXISTS pg_trgm;", init_sh)
        self.assertIn("CREATE ROLE omop_ares", init_sh)
        self.assertIn("GRANT SELECT ON ALL TABLES IN SCHEMA cdm, vocab TO omop_ares;", init_sh)
        self.assertIn("FOR ROLE omop_ares IN SCHEMA results, scratch", init_sh)
        self.assertIn("OWNER TO omop_ares", init_sh)
        self.assertIn("REVOKE SELECT ON TABLES FROM omop_reader;", init_sh)

        # CDM Postgres Deployment marks CDM_ARES_PASSWORD optional=true so enabling
        # allowAresReporter before rotating existingSecret never crashes the DB pod.
        cdm_dep_env = {
            e["name"]: e
            for e in by_kn[("Deployment", "omop-cdm-postgres")]["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertTrue(cdm_dep_env["CDM_ARES_PASSWORD"]["valueFrom"]["secretKeyRef"]["optional"])

        # Nginx blocks dot-directories (.staging-*, .prev-*) under /ares/data/.
        ares_nginx = by_kn[("ConfigMap", "omop-ares-config")]["data"]["nginx.conf"]
        self.assertIn("location ~ ^/ares/data/(?:.*/)?\\.", ares_nginx)

        # Bootstrap Job receives CDM_ARES_PASSWORD so it can reconcile existing PVCs.
        bs_env = {
            e["name"]: e
            for e in by_kn[("Job", "omop-cdm-bootstrap-1")]["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertEqual(bs_env["CDM_ARES_PASSWORD"]["valueFrom"]["secretKeyRef"]["key"], "cdm-ares-password")

        # Production ares.indexerJob uses pinned ohdsihades + omop_ares + atomic R entrypoint.
        ares_job = by_kn[("Job", "omop-ares-indexer-4")]
        ares_ct = ares_job["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("ohdsihades", ares_ct["image"])
        self.assertIn("@sha256:", ares_ct["image"])
        self.assertEqual(ares_ct["command"], ["Rscript", "/scripts/ares_index.R"])
        ares_env = {e["name"]: e for e in ares_ct["env"]}
        self.assertEqual(ares_env["PGUSER"]["value"], "omop_ares")
        self.assertEqual(ares_env["PGPASSWORD"]["valueFrom"]["secretKeyRef"]["key"], "cdm-ares-password")
        r_script = by_kn[("ConfigMap", "omop-ares-indexer-script")]["data"]["ares_index.R"]
        self.assertIn("Achilles::achilles", r_script)
        self.assertIn("Achilles::exportToAres", r_script)
        self.assertIn("DataQualityDashboard::executeDqChecks", r_script)
        self.assertIn("AresIndexer::buildNetworkIndex", r_script)
        self.assertIn('tempfile(pattern = ".staging-"', r_script)
        self.assertIn("main <- function()", r_script)

        # Seed scripts canonicalize all 13 CDM v5.5 vocab tables into vocab with cdm views,
        # use shQuote + psql \copy (no SqlRender DO $$ grant block), and enforce VOCAB_ALLOWLIST on CONCEPT.csv too.
        seed_cm = by_kn[("ConfigMap", "omop-cdm-seed-scripts")]["data"]
        self.assertIn("source_release_date", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("cdm_version_concept_id", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("pack_content", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("concept_metadata", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("concept_relationship_metadata", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("CREATE OR REPLACE VIEW", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("shQuote(full_path)", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("existing_unmarked", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("Refusing to truncate populated vocabulary table", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("DELETE FROM %s.sciget_vre_metadata WHERE key = 'vocab_completed';", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("load_dataset.sql", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("sciget.vocab_allowlist", seed_cm["run-ddl-and-seed.R"])
        self.assertNotIn("GRANT SELECT ON ALL TABLES", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("RSQLite::SQLite()", seed_cm["run-ddl-and-seed.R"])
        self.assertNotIn("s = schema_name", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("sql = ", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("errorReportFileLocation = tempdir()", seed_cm["run-ddl-and-seed.R"])
        self.assertIn("idx_concept_concept_id", seed_cm["load-vocab-and-index.sh"])
        self.assertIn("idx_concept_name_trgm", seed_cm["load-vocab-and-index.sh"])
        self.assertIn("VOCAB_ALLOWLIST", seed_cm["load-vocab-and-index.sh"])
        self.assertIn('check_tsv_allowlist "$VOCAB_DIR/CONCEPT.csv" 4', seed_cm["load-vocab-and-index.sh"])
        self.assertIn("loaded_vocabularies", seed_cm["load-vocab-and-index.sh"])

        # Idempotent cdmPostgres.seedJob runs as omop_etl, co-located for sharedNfs vocab.
        seed_job = by_kn[("Job", "omop-cdm-seed-2")]
        seed_spec = seed_job["spec"]["template"]["spec"]
        self.assertFalse(seed_spec["automountServiceAccountToken"])
        self.assertEqual(
            seed_spec["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][0]
            ["labelSelector"]["matchLabels"],
            {"app": "omop-shared-nfs"},
        )
        seed_init = seed_spec["initContainers"][0]
        seed_init_env = {e["name"]: e for e in seed_init["env"]}
        self.assertEqual(seed_init_env["PGUSER"]["value"], "omop_etl")
        self.assertEqual(seed_init_env["PGPASSWORD"]["valueFrom"]["secretKeyRef"]["key"], "cdm-etl-password")
        seed_np = by_kn[("NetworkPolicy", "omop-cdm-seed")]
        # Default allowExternalDownload=false -> DNS + omop-cdm-postgres only (no ipBlock).
        self.assertFalse(any("ipBlock" in peer for rule in seed_np["spec"]["egress"] for peer in rule["to"]))

        # CDM Postgres allows ingress from omop-cdm-seed and omop-ares-indexer.
        cdm_from = by_kn[("NetworkPolicy", "omop-cdm-postgres")]["spec"]["ingress"][0]["from"]
        allowed_apps = {p.get("podSelector", {}).get("matchLabels", {}).get("app") for p in cdm_from}
        self.assertIn("omop-cdm-seed", allowed_apps)
        self.assertIn("omop-ares-indexer", allowed_apps)

        # Repeatable usagiIndexJob is air-gapped (ingress=[], egress=[]).
        usagi_job = by_kn[("Job", "omop-usagi-index-3")]
        usagi_ct = usagi_job["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("usagi", usagi_ct["image"])
        self.assertIn("@sha256:", usagi_ct["image"])
        self.assertNotIn("$$", usagi_ct["command"][3])
        usagi_np = by_kn[("NetworkPolicy", "omop-usagi-indexer")]
        self.assertEqual(usagi_np["spec"]["ingress"], [])
        self.assertEqual(usagi_np["spec"]["egress"], [])

        # sharedNfs init-dirs creates agent-assets and sciget-catalog subdirectories.
        nfs_init_cmd = by_kn[("Deployment", "omop-shared-nfs")]["spec"]["template"]["spec"]["initContainers"][0]["command"][2]
        self.assertIn("agent-assets", nfs_init_cmd)
        self.assertIn("sciget-catalog", nfs_init_cmd)

    def test_operator_jobs_fail_closed_guards(self) -> None:
        base = [
            "helm", "template", "omop", "charts/omop", "-n", "omop",
            "--set", "existingSecret=omop-secrets",
        ]
        for bad_args in (
            # vocab-from-shared-nfs without sharedNfs.enabled
            ["--set", "cdmPostgres.seedJob.enabled=true", "--set", "cdmPostgres.seedJob.dataset=vocab-from-shared-nfs"],
            # vocab-from-pvc without vocabPvcName
            ["--set", "cdmPostgres.seedJob.enabled=true", "--set", "cdmPostgres.seedJob.dataset=vocab-from-pvc"],
            # usagiIndexJob with useSharedNfs=true without sharedNfs.enabled
            ["--set", "usagiIndexJob.enabled=true", "--set", "usagiIndexJob.useSharedNfs=true"],
            # usagiIndexJob with invalid heap string
            ["--set", "usagiIndexJob.enabled=true", "--set", "usagiIndexJob.useSharedNfs=false", "--set", "usagiIndexJob.heap=2g;rm -rf /"],
            # ares.indexerJob with unpinned image override
            ["--set", "ares.indexerJob.enabled=true", "--set", "ares.indexerJob.image=ohdsi/hades:latest"],
            # cdm-csv-from-pvc without dataPvcName
            ["--set", "cdmPostgres.seedJob.enabled=true", "--set", "cdmPostgres.seedJob.dataset=cdm-csv-from-pvc"],
            # cdm-csv-from-pvc with traversal in dataSubPath
            ["--set", "cdmPostgres.seedJob.enabled=true", "--set", "cdmPostgres.seedJob.dataset=cdm-csv-from-pvc", "--set", "cdmPostgres.seedJob.dataPvcName=pvc1", "--set", "cdmPostgres.seedJob.dataSubPath=../etc"],
            # shiny public ingress without jupyterhubAuth
            ["--set", "domain=omop.example.org", "--set", "shiny.enabled=true", "--set", "shiny.ingress.enabled=true"],
            # etlAssetsJob with useSharedNfs=true without sharedNfs.enabled
            ["--set", "etlAssetsJob.enabled=true", "--set", "etlAssetsJob.useSharedNfs=true"],
            # etlAssetsJob with traversal/invalid outputFilename
            ["--set", "etlAssetsJob.enabled=true", "--set", "etlAssetsJob.useSharedNfs=false", "--set", "etlAssetsJob.outputFilename=../evil.duckdb"],
            # etlAssetsJob with unpinned image override
            ["--set", "etlAssetsJob.enabled=true", "--set", "etlAssetsJob.useSharedNfs=false", "--set", "etlAssetsJob.image=ohdsi/hades:latest"],
            # agentAssetsJob with useSharedNfs=true without sharedNfs.enabled
            ["--set", "agentAssetsJob.enabled=true", "--set", "agentAssetsJob.useSharedNfs=true"],
            # agentAssetsJob with traversal/invalid configFilename
            ["--set", "agentAssetsJob.enabled=true", "--set", "agentAssetsJob.useSharedNfs=false", "--set", "agentAssetsJob.configFilename=../evil.toml"],
            # agentAssetsJob with unpinned image override
            ["--set", "agentAssetsJob.enabled=true", "--set", "agentAssetsJob.useSharedNfs=false", "--set", "agentAssetsJob.image=postgres:16"],
        ):
            proc = subprocess.run(
                base + bad_args, cwd=REPO_ROOT, capture_output=True, text=True, check=False
            )
            self.assertNotEqual(proc.returncode, 0, f"Expected failure for {bad_args}")

    def test_agent_assets_oa_config_and_offline_sciget_catalog_wiring(self) -> None:
        ex = REPO_ROOT / "examples" / "openstack-magnum"
        # 1. Valid wiring through charts/apps -> charts/mounts + charts/jupyter.
        apps_docs = _helm_template(
            [
                "apps", "charts/apps", "-n", "argo",
                "-f", str(ex / "config.yaml"),
                "-f", str(ex / "org.yaml"),
                "-f", str(ex / "server.yaml"),
                "-f", str(ex / "alerts.yaml"),
                "--set", "omop.enabled=true",
                "--set", "omopStorage.onlyForImages[0]=ghcr.io/scigetorg/omopdesktop",
                "--set", "omopStorage.agentAssets.enabled=true",
                "--set", "omopStorage.agentAssets.nfs.server=172.24.20.50",
                "--set", "omopStorage.agentAssets.nfs.path=/agent-assets",
                "--set", "omopStorage.agentAssets.oaConfigPath=/omop/agent-assets/omop-config.toml",
                "--set", "omopStorage.scigetCatalog.enabled=true",
                "--set", "omopStorage.scigetCatalog.nfs.server=172.24.20.50",
                "--set", "omopStorage.scigetCatalog.nfs.path=/sciget-catalog",
                "--set", "omop.agents.enabled=true",
                "--set", "omop.agents.groundworkersTransport=stdio",
                "--set", "omop.agents.groundworkersVersion=0.19.1",
                "--set", "jupyter.offlineScigetCatalog.enabled=true",
                "--set", "jupyter.offlineScigetCatalog.existingClaim=omop-sciget-catalog",
            ]
        )
        mounts_app = next(d for d in apps_docs if d["metadata"]["name"] == "mounts")
        mounts_vals = mounts_app["spec"]["source"]["helm"]["values"]
        jup_app = next(d for d in apps_docs if d["metadata"]["name"] == "jupyter")
        jup_vals_str = next(s["helm"]["values"] for s in jup_app["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals = yaml.safe_load(jup_vals_str)

        # Agent opt-in is scoped under custom.omopAgents (never leaked into global singleuser.extraEnv).
        su_env = jup_vals["jupyterhub"]["singleuser"].get("extraEnv") or {}
        self.assertNotIn("OMOP_AGENTS_ENABLE", su_env)
        self.assertNotIn("OA_CONFIG_PATH", su_env)
        custom = jup_vals["jupyterhub"]["custom"]
        self.assertTrue(custom["omopStorage"]["agentAssets"]["enabled"])
        self.assertEqual(custom["omopStorage"]["agentAssets"]["oaConfigPath"], "/omop/agent-assets/omop-config.toml")
        self.assertTrue(custom["omopAgents"]["enabled"])
        self.assertEqual(custom["omopAgents"]["groundworkersTransport"], "stdio")
        self.assertEqual(custom["omopAgents"]["groundworkersVersion"], "0.19.1")
        self.assertEqual(custom["omopAgents"]["onlyForImages"], ["ghcr.io/scigetorg/omopdesktop"])
        self.assertTrue(custom["offlineScigetCatalog"]["enabled"])
        self.assertEqual(custom["offlineScigetCatalog"]["existingClaim"], "omop-sciget-catalog")

        # Render charts/mounts and verify omop-agent-assets & omop-sciget-catalog ROX PVs/PVCs.
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as mf:
            mf.write(mounts_vals)
            mf.flush()
            m_docs = _helm_template(["mounts", "charts/mounts", "-n", "jupyter", "-f", mf.name])
        m_kn = {(d["kind"], d["metadata"]["name"]): d for d in m_docs}
        for name, expected_path in (("omop-agent-assets", "/agent-assets"), ("omop-sciget-catalog", "/sciget-catalog")):
            pv = m_kn[("PersistentVolume", name)]
            self.assertEqual(pv["spec"]["nfs"]["path"], expected_path)
            self.assertTrue(pv["spec"]["nfs"]["readOnly"])
            self.assertIn(("PersistentVolumeClaim", name), m_kn)

        # Render charts/jupyter offline-sciget-catalog ConfigMap.
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as jf:
            jf.write(jup_vals_str)
            jf.flush()
            j_docs = _helm_template(["jupyter", "charts/jupyter", "-n", "jupyter", "-f", jf.name])
        cm = next(d for d in j_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "jupyter-offline-sciget-catalogs")
        cats = json.loads(cm["data"]["catalogs.json"])
        self.assertEqual([c["name"] for c in cats], ["omop", "datascience"])
        self.assertEqual(cats[0]["url"], "/etc/sciget/offline-catalog/domains.json")

        # 2. Fail-closed checks: stdio without agentAssets, OA_CONFIG_PATH escaping dir, offlineCatalog missing source.
        for bad_args in (
            ["--set", "omop.enabled=true", "--set", "omop.agents.enabled=true", "--set", "omop.agents.groundworkersTransport=stdio"],
            [
                "--set", "omop.enabled=true",
                "--set", "omopStorage.agentAssets.enabled=true",
                "--set", "omopStorage.agentAssets.nfs.server=172.24.20.50",
                "--set", "omopStorage.agentAssets.nfs.path=/agent-assets",
                "--set", "omopStorage.agentAssets.oaConfigPath=/tmp/evil.toml",
            ],
            ["--set", "omop.enabled=true", "--set", "omop.agents.enabled=true", "--set", "omop.agents.groundworkersTransport=http"],
        ):
            proc = subprocess.run(
                [
                    "helm", "template", "apps", "charts/apps", "-n", "argo",
                    "-f", str(ex / "config.yaml"),
                    "-f", str(ex / "org.yaml"),
                    "-f", str(ex / "server.yaml"),
                    "-f", str(ex / "alerts.yaml"),
                    *bad_args,
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"Expected failure for {bad_args}")

        for bad_jup in (
            ["--set", "offlineScigetCatalog.enabled=true"],
            [
                "--set", "offlineScigetCatalog.enabled=true",
                "--set", "offlineScigetCatalog.existingClaim=a",
                "--set", "offlineScigetCatalog.existingConfigMap=b",
            ],
            [
                "--set", "offlineScigetCatalog.enabled=true",
                "--set", "offlineScigetCatalog.existingClaim=a",
                "--set", "offlineScigetCatalog.mountPath=/etc/sciget",
            ],
        ):
            proc = subprocess.run(
                ["helm", "template", "jupyter", "charts/jupyter", "-n", "jupyter", *bad_jup],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"Expected failure for {bad_jup}")

    def test_seed_csv_mode_and_vocab_allowlist_render_cleanly(self) -> None:
        docs = _helm_template(
            [
                "omop", "charts/omop", "-n", "omop",
                "--set", "existingSecret=omop-secrets",
                "--set", "cdmPostgres.seedJob.enabled=true",
                "--set", "cdmPostgres.seedJob.dataset=cdm-csv-from-pvc",
                "--set", "cdmPostgres.seedJob.dataPvcName=omop-mimic-demo",
                "--set", "cdmPostgres.seedJob.dataSubPath=mimic-v55",
                "--set", "cdmPostgres.seedJob.vocabularyAllowlist[0]=None",
                "--set", "cdmPostgres.seedJob.vocabularyAllowlist[1]=SNOMED",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        seed_job = by_kn[("Job", "omop-cdm-seed-1")]
        seed_init = seed_job["spec"]["template"]["spec"]["initContainers"][0]
        seed_init_env = {e["name"]: e["value"] for e in seed_init["env"] if "value" in e}
        self.assertEqual(seed_init_env["SEED_DATASET"], "cdm-csv-from-pvc")
        self.assertEqual(seed_init_env["SEED_DATA_DIR"], "/seed-data/mimic-v55")
        data_mount = next(m for m in seed_init["volumeMounts"] if m["name"] == "data-source")
        self.assertTrue(data_mount["readOnly"])
        vocab_ct = seed_job["spec"]["template"]["spec"]["containers"][0]
        vocab_env = {e["name"]: e["value"] for e in vocab_ct["env"] if "value" in e}
        self.assertEqual(vocab_env["VOCAB_ALLOWLIST"], "None,SNOMED")
        vocab_data_mount = next(m for m in vocab_ct["volumeMounts"] if m["name"] == "data-source")
        self.assertTrue(vocab_data_mount["readOnly"])

    def test_opt_in_shiny_viewer_forwardauth_tls_and_middlewares(self) -> None:
        docs = _helm_template(
            [
                "omop", "charts/omop", "-n", "omop",
                "--set", "existingSecret=omop-secrets",
                "--set", "domain=omop.example.org",
                "--set", "email=ops@example.org",
                "--set", "jupyterhubAuth.enabled=true",
                "--set", "jupyterhubAuth.hubPublicUrl=https://hub.example.org",
                "--set", "ares.ingress.enabled=true",
                "--set", "shiny.enabled=true",
                "--set", "shiny.resultsPvcName=omop-shiny-results",
                "--set", "shiny.connectResultsDb=true",
                "--set", "shiny.ingress.enabled=true",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}

        # Shared Shiny viewer reuses pinned ohdsihades, runs hardened non-root, rolls on script changes, and is behind ForwardAuth.
        shiny_dep = by_kn[("Deployment", "omop-shiny")]
        self.assertIn("checksum/script", shiny_dep["spec"]["template"]["metadata"]["annotations"])
        shiny_ct = shiny_dep["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("ohdsihades", shiny_ct["image"])
        self.assertTrue(shiny_ct["securityContext"]["readOnlyRootFilesystem"])
        shiny_env = {e["name"]: e for e in shiny_ct["env"]}
        self.assertEqual(shiny_env["PGUSER"]["value"], "omop_shiny")
        self.assertEqual(shiny_env["PGPASSWORD"]["valueFrom"]["secretKeyRef"]["key"], "cdm-shiny-password")
        res_mount = next(m for m in shiny_ct["volumeMounts"] if m["name"] == "results")
        self.assertTrue(res_mount["readOnly"])

        # ForwardAuth bridge receives both /ares and /shiny allowlisted prefixes.
        jh_env = {
            e["name"]: e.get("value")
            for e in by_kn[("Deployment", "omop-jh-auth")]["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertEqual(jh_env["ARES_FORWARDAUTH_ENABLED"], "true")
        self.assertEqual(jh_env["FORWARDAUTH_ALLOWED_PREFIXES"], "/ares,/shiny")

        # Ingress chains ForwardAuth -> trailing-slash redirect -> StripPrefix -> security headers on /shiny.
        shiny_ing = by_kn[("Ingress", "omop-shiny")]
        mw = shiny_ing["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"]
        self.assertEqual(
            mw,
            "omop-omop-ares-auth@kubernetescrd,omop-omop-shiny-redirect@kubernetescrd,omop-omop-shiny-stripprefix@kubernetescrd,omop-omop-shiny-headers@kubernetescrd",
        )
        self.assertIn(("Middleware", "omop-shiny-redirect"), by_kn)
        self.assertIn(("Middleware", "omop-shiny-stripprefix"), by_kn)
        self.assertIn(("Middleware", "omop-shiny-headers"), by_kn)

        # CDM Postgres NetworkPolicy allows omop-shiny when connectResultsDb=true.
        cdm_from = by_kn[("NetworkPolicy", "omop-cdm-postgres")]["spec"]["ingress"][0]["from"]
        allowed_apps = {p.get("podSelector", {}).get("matchLabels", {}).get("app") for p in cdm_from}
        self.assertIn("omop-shiny", allowed_apps)

        # Shiny as the ONLY public ingress still renders cert-manager Issuer, Certificate, and ACME NetworkPolicy.
        docs_shiny_only = _helm_template(
            [
                "omop", "charts/omop", "-n", "omop",
                "--set", "existingSecret=omop-secrets",
                "--set", "domain=omop.example.org",
                "--set", "email=ops@example.org",
                "--set", "atlas.enabled=false",
                "--set", "ares.enabled=false",
                "--set", "jupyterhubAuth.enabled=true",
                "--set", "jupyterhubAuth.hubPublicUrl=https://hub.example.org",
                "--set", "shiny.enabled=true",
                "--set", "shiny.ingress.enabled=true",
            ]
        )
        shiny_only_kn = {(d["kind"], d["metadata"]["name"]) for d in docs_shiny_only}
        self.assertIn(("Issuer", "letsencrypt"), shiny_only_kn)
        self.assertIn(("Certificate", "omop-tls"), shiny_only_kn)
        self.assertIn(("NetworkPolicy", "omop-acme-http01-solver"), shiny_only_kn)

    def test_etl_assets_job_airgapped_duckdb_builder(self) -> None:
        docs = _helm_template(
            [
                "omop", "charts/omop", "-n", "omop",
                "--set", "cni=cilium",
                "--set", "sharedNfs.enabled=true",
                "--set", "sharedNfs.clusterIP=172.24.20.50",
                "--set", "existingSecret=omop-secrets",
                "--set", "etlAssetsJob.enabled=true",
                "--set", "etlAssetsJob.revision=2",
                "--set", "etlAssetsJob.useSharedNfs=true",
                "--set", "etlAssetsJob.vocabularyAllowlist[0]=None",
                "--set", "etlAssetsJob.vocabularyAllowlist[1]=SNOMED",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        job = by_kn[("Job", "omop-etl-assets-2")]
        pod_spec = job["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        self.assertIn("checksum/script", job["spec"]["template"]["metadata"]["annotations"])
        self.assertEqual(
            pod_spec["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][0]
            ["labelSelector"]["matchLabels"],
            {"app": "omop-shared-nfs"},
        )
        ct = pod_spec["containers"][0]
        self.assertIn("ohdsihades", ct["image"])
        self.assertIn("@sha256:", ct["image"])
        self.assertTrue(ct["securityContext"]["readOnlyRootFilesystem"])
        env_map = {e["name"]: e["value"] for e in ct["env"] if "value" in e}
        self.assertEqual(env_map["OUTPUT_FILENAME"], "vocab.duckdb")
        self.assertEqual(env_map["VOCAB_ALLOWLIST"], "None,SNOMED")
        self.assertEqual(env_map["VOCAB_DIR"], "/export/vocabularies")
        self.assertEqual(env_map["TARGET_ETL_DIR"], "/export/etl-source")
        np = by_kn[("NetworkPolicy", "omop-etl-assets")]
        self.assertEqual(np["spec"]["ingress"], [])
        self.assertEqual(np["spec"]["egress"], [])
        script = by_kn[("ConfigMap", "omop-etl-assets-script")]["data"]["build_vocab_duckdb.R"]
        self.assertIn("read_only = TRUE", script)
        self.assertIn("CHECKPOINT;", script)
        self.assertIn("dateformat = '%%Y%%m%%d'", script)
        self.assertIn("'concept_code': 'VARCHAR'", script)
        self.assertIn("'amount_value': 'DOUBLE'", script)
        self.assertIn("'valid_start_date': 'DATE'", script)
        self.assertIn("source_vocabulary_id", script)
        # Parquet export, validation, 0444 mode, and inode-preserving atomic publish.
        self.assertIn("FORMAT PARQUET, COMPRESSION ZSTD", script)
        self.assertIn("read_parquet(", script)
        self.assertIn("concept.parquet", script)
        self.assertIn("concept_relationship.parquet", script)
        self.assertIn("pq_concepts != n_concepts", script)
        self.assertIn('final_parquet_dir <- file.path(target_dir, "vocab-parquet")', script)
        self.assertIn("if (!dir.exists(final_parquet_dir))", script)
        self.assertIn('checked_chmod(src_pq, "0444")', script)
        self.assertIn("file.rename(src_pq, dst_pq)", script)
        self.assertIn("unlink(path, recursive = recursive, force = TRUE, expand = FALSE)", script)
        self.assertIn("rollback_publish <- function", script)
        self.assertIn("Post-publish verification failed", script)

    def test_agent_assets_job_and_governed_llm_egress(self) -> None:
        # 1. Air-gapped agentAssetsJob renders oa-configurator StackConfig omop-config.toml + zero-egress NetworkPolicy.
        docs = _helm_template(
            [
                "omop", "charts/omop", "-n", "omop",
                "--set", "cni=cilium",
                "--set", "sharedNfs.enabled=true",
                "--set", "sharedNfs.clusterIP=172.24.20.50",
                "--set", "existingSecret=omop-secrets",
                "--set", "agentAssetsJob.enabled=true",
                "--set", "agentAssetsJob.revision=2",
                "--set", "agentAssetsJob.useSharedNfs=true",
            ]
        )
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        job = by_kn[("Job", "omop-agent-assets-2")]
        self.assertFalse(job["spec"]["template"]["spec"]["automountServiceAccountToken"])
        cm = by_kn[("ConfigMap", "omop-agent-assets-config")]["data"]["omop-config.toml"]
        import tomllib
        parsed_toml = tomllib.loads(cm)
        self.assertEqual(set(parsed_toml.keys()), {"connections", "databases", "tools"})
        self.assertEqual(parsed_toml["connections"]["omop_cdm"]["dialect"], "postgresql+psycopg")
        self.assertEqual(parsed_toml["connections"]["omop_cdm"]["user"], "omop_reader")
        self.assertNotIn("password", parsed_toml["connections"]["omop_cdm"])
        self.assertEqual(parsed_toml["databases"]["cdm_db"]["kind"], "cdm")
        self.assertEqual(parsed_toml["databases"]["cdm_db"]["cdm_schema"], "cdm")
        self.assertEqual(parsed_toml["databases"]["cdm_db"]["vocab_schema"], "vocab")
        self.assertEqual(parsed_toml["tools"]["groundworkers"]["mcp_transport"], "stdio")
        np = by_kn[("NetworkPolicy", "omop-agent-assets")]
        self.assertEqual(np["spec"]["ingress"], [])
        self.assertEqual(np["spec"]["egress"], [])

        # 2. Governed LLM egress requires acknowledgeGovernanceReview=true, narrow CIDRs, integer ports, and pod scoping.
        base_jup = [
            "helm", "template", "jupyter", "charts/jupyter", "-n", "jupyter",
            "--set", "cni=cilium",
            "--set", "egressLockdown.enabled=true",
            "--set", "jupyterhub.singleuser.networkPolicy.enabled=true",
            "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.nonPrivateIPs=false",
            "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.privateIPs=false",
            "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.cloudMetadataServer=false",
            "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.dnsPortsCloudMetadataServer=false",
            "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.dnsPortsPrivateIPs=false",
        ]
        j_docs = _helm_template(
            base_jup[2:]
            + [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=198.51.100.42/32",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ]
        )
        llm_np = next(d for d in j_docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "singleuser-llm-egress")
        self.assertEqual(llm_np["spec"]["podSelector"]["matchLabels"]["omop-access"], "true")
        self.assertEqual(llm_np["spec"]["egress"][0]["to"][0]["ipBlock"]["cidr"], "198.51.100.42/32")
        self.assertEqual(llm_np["spec"]["egress"][0]["ports"], [{"protocol": "TCP", "port": 443}])

        for bad_llm in (
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=198.51.100.42/32",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=198.51.100.42/32",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=10.0.0.0/8",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=999.1.1.1/32",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=169.254.169.254/32",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=100.100.0.0/16",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=fd00:0ec2::254/128",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=0:0:0:0:0:ffff:a9fe:a9fe/128",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=::2/32",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=1:2:3/64",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=198.51.100.42/32",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
                "--set-string", "egressLockdown.llmEgress.ports[0]=0x50",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=198.51.100.42/32",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
                "--set", "egressLockdown.llmEgress.ports[0]=true",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=198.51.100.42/32",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.omop-access=true",
                "--set", "egressLockdown.llmEgress.ports[0]=443.9",
            ],
            [
                "--set", "egressLockdown.llmEgress.enabled=true",
                "--set", "egressLockdown.llmEgress.acknowledgeGovernanceReview=true",
                "--set", "egressLockdown.llmEgress.allowedCidrs[0]=198.51.100.42/32",
                "--set", "egressLockdown.llmEgress.requiredPodLabels.component=spoof",
            ],
        ):
            proc = subprocess.run(
                base_jup + bad_llm, cwd=REPO_ROOT, capture_output=True, text=True, check=False
            )
            self.assertNotEqual(proc.returncode, 0, f"Expected failure for {bad_llm}")

    def test_shiny_managed_pvc_and_strategus_results_job(self) -> None:
        base = [
            "omop", "charts/omop", "-n", "omop",
            "--set", "existingSecret=omop-secrets",
            "--set", "domain=omop.example.org",
            "--set", "email=ops@example.org",
            "--set", "jupyterhubAuth.enabled=true",
            "--set", "jupyterhubAuth.hubPublicUrl=https://hub.example.org",
            "--set", "ares.ingress.enabled=true",
            "--set", "shiny.enabled=true",
            "--set", "shiny.ingress.enabled=true",
            "--set", "shiny.persistence.enabled=true",
            "--set", "shiny.resultsJob.enabled=true",
            "--set", "shiny.resultsJob.revision=1",
        ]
        docs = _helm_template(base)
        by_kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}

        # Prune-protected managed PVC for Strategus results.
        pvc = by_kn[("PersistentVolumeClaim", "omop-shiny-results")]
        self.assertEqual(
            pvc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
            "Prune=false,Delete=false",
        )
        self.assertEqual(pvc["spec"]["resources"]["requests"]["storage"], "5Gi")

        # Live viewer mounts PVC strictly read-only, has zero DB credentials, zero egress,
        # bounded /tmp emptyDir, HTTP startup/readiness + TCP liveness probes, and custom app disabled.
        shiny_pod = by_kn[("Deployment", "omop-shiny")]["spec"]["template"]["spec"]
        shiny_ct = shiny_pod["containers"][0]
        shiny_env = {e["name"]: e for e in shiny_ct["env"]}
        self.assertNotIn("PGPASSWORD", shiny_env)
        self.assertEqual(shiny_env["SHINY_ALLOW_CUSTOM_APP"]["value"], "false")
        self.assertTrue(next(m for m in shiny_ct["volumeMounts"] if m["name"] == "results")["readOnly"])
        self.assertEqual(
            next(v for v in shiny_pod["volumes"] if v["name"] == "results")["persistentVolumeClaim"]["claimName"],
            "omop-shiny-results",
        )
        self.assertEqual(
            next(v for v in shiny_pod["volumes"] if v["name"] == "tmp")["emptyDir"],
            {"sizeLimit": "1Gi"},
        )
        self.assertEqual(shiny_ct["startupProbe"]["httpGet"], {"path": "/", "port": "http"})
        self.assertEqual(shiny_ct["readinessProbe"]["httpGet"], {"path": "/", "port": "http"})
        self.assertEqual(shiny_ct["livenessProbe"]["tcpSocket"], {"port": "http"})
        self.assertEqual(by_kn[("NetworkPolicy", "omop-shiny")]["spec"]["egress"], [])

        # Traefik strips Cookie, Authorization, and X-Forwarded-User, disables caching, and tightens CSP.
        hdrs = by_kn[("Middleware", "omop-shiny-headers")]["spec"]["headers"]
        self.assertEqual(
            hdrs["customRequestHeaders"],
            {"Cookie": "", "Authorization": "", "X-Forwarded-User": ""},
        )
        self.assertEqual(hdrs["customResponseHeaders"]["Cache-Control"], "private, no-store")
        self.assertEqual(
            hdrs["customResponseHeaders"]["Content-Security-Policy"],
            "frame-ancestors 'self'; base-uri 'self'; object-src 'none'; form-action 'self'; connect-src 'self' wss://omop.example.org",
        )

        # Strategus builder Job co-locates with omop-shiny, runs hardened non-root as omop_ares,
        # and keeps its immutable pod template free of script checksum annotations and default
        # emptyDir.sizeLimit changes so script edits never break ArgoCD syncs against an existing Job.
        job = by_kn[("Job", "omop-shiny-results-1")]
        self.assertNotIn("annotations", job["spec"]["template"]["metadata"])
        job_pod = job["spec"]["template"]["spec"]
        self.assertFalse(job_pod["automountServiceAccountToken"])
        self.assertEqual(
            next(v for v in job_pod["volumes"] if v["name"] == "tmp")["emptyDir"],
            {},
        )
        self.assertEqual(
            job_pod["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][0]
            ["labelSelector"]["matchLabels"],
            {"app": "omop-shiny"},
        )
        job_ct = job_pod["containers"][0]
        self.assertIn("ohdsihades", job_ct["image"])
        self.assertIn("@sha256:", job_ct["image"])
        self.assertTrue(job_ct["securityContext"]["readOnlyRootFilesystem"])
        job_env = {e["name"]: e for e in job_ct["env"]}
        self.assertEqual(job_env["PGUSER"]["value"], "omop_ares")
        self.assertEqual(job_env["PGPASSWORD"]["valueFrom"]["secretKeyRef"]["key"], "cdm-ares-password")
        self.assertEqual(job_env["STUDY_PRESET"]["value"], "gibleed-strategus")
        self.assertEqual(job_env["SMALL_CELL_COUNT"]["value"], "5")
        # Default protocolLink stays in shiny_strategus.R so existing Job revisions keep an immutable pod template.
        self.assertNotIn("PROTOCOL_LINK", job_env)
        self.assertFalse(next(m for m in job_ct["volumeMounts"] if m["name"] == "results").get("readOnly", False))

        # Optional resultsJob.tmpSizeLimit sets emptyDir.sizeLimit on new revisions when requested.
        sized_docs = _helm_template([*base, "--set", "shiny.resultsJob.tmpSizeLimit=10Gi"])
        sized_job = next(d for d in sized_docs if d["kind"] == "Job" and d["metadata"]["name"] == "omop-shiny-results-1")
        self.assertEqual(
            next(v for v in sized_job["spec"]["template"]["spec"]["volumes"] if v["name"] == "tmp")["emptyDir"],
            {"sizeLimit": "10Gi"},
        )

        # ConfigMap scripts match repository sources, share shiny_bundle_check.R, keep a
        # non-clipping header title and validated HTTPS protocolLink in run_shiny.R,
        # sanitize Shiny errors, and never write PVC app.R.
        bundle_check_src = (REPO_ROOT / "charts/omop/files/shiny_bundle_check.R").read_text()
        cm = by_kn[("ConfigMap", "omop-shiny-results-script")]
        strategus_r = cm["data"]["shiny_strategus.R"]
        self.assertEqual(strategus_r, (REPO_ROOT / "charts/omop/files/shiny_strategus.R").read_text())
        self.assertEqual(cm["data"]["shiny_bundle_check.R"], bundle_check_src)
        self.assertIn("errorReportFileLocation = tempdir()", strategus_r)
        self.assertNotIn("render_shiny_app_r", strategus_r)
        self.assertIn("tableowner = current_user", strategus_r)
        self.assertIn("pg_try_advisory_lock", strategus_r)
        self.assertIn("publish_versioned_bundle", strategus_r)
        self.assertIn("validate_strategus_sqlite", strategus_r)
        self.assertIn('req_env("PROTOCOL_LINK", DEFAULT_PROTOCOL_LINK)', strategus_r)
        omop_defaults = yaml.safe_load((REPO_ROOT / "charts/omop/values.yaml").read_text())
        self.assertEqual(
            omop_defaults["shiny"]["resultsJob"]["protocolLink"],
            "https://ohdsi.github.io/Strategus/",
        )
        shiny_cm = by_kn[("ConfigMap", "omop-shiny-script")]["data"]
        run_shiny = shiny_cm["run_shiny.R"]
        self.assertEqual(run_shiny, (REPO_ROOT / "charts/omop/files/run_shiny.R").read_text())
        self.assertEqual(shiny_cm["shiny_bundle_check.R"], bundle_check_src)
        self.assertEqual(shiny_cm["shiny-navigation.html"],
                         (REPO_ROOT / "charts/omop/files/shiny-navigation.html").read_text())
        self.assertIn('app_title <- "OHDSI Strategus Results"', run_shiny)
        self.assertNotIn("OHDSI Strategus Results — %s", run_shiny)
        self.assertIn("protocolLink = link_check$value", run_shiny)
        self.assertIn("errorReportFileLocation = tempdir()", run_shiny)
        self.assertIn("shiny.sanitize.errors = TRUE", run_shiny)
        self.assertIn("htmltools::htmlEscape", run_shiny)
        self.assertIn("validate_strategus_sqlite", run_shiny)
        self.assertIn("simplifyVector = FALSE", run_shiny)

        # Custom HTTPS protocolLink propagates into the Strategus Job environment.
        custom_link = "https://study.example.org/gibleed/protocol?v=1#methods"
        custom_docs = _helm_template([*base, "--set", f"shiny.resultsJob.protocolLink={custom_link}"])
        custom_job = next(
            d for d in custom_docs if d["kind"] == "Job" and d["metadata"]["name"] == "omop-shiny-results-1"
        )
        custom_env = {e["name"]: e for e in custom_job["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(custom_env["PROTOCOL_LINK"]["value"], custom_link)

        # NetworkPolicies isolate omop-shiny-results strictly to kube-dns and omop-cdm-postgres:5432.
        job_np = by_kn[("NetworkPolicy", "omop-shiny-results")]
        self.assertEqual(job_np["spec"]["ingress"], [])
        egress_apps = {
            peer.get("podSelector", {}).get("matchLabels", {}).get("app")
            for rule in job_np["spec"]["egress"]
            for peer in rule.get("to", [])
        }
        self.assertIn("omop-cdm-postgres", egress_apps)
        cdm_from = by_kn[("NetworkPolicy", "omop-cdm-postgres")]["spec"]["ingress"][0]["from"]
        allowed_apps = {p.get("podSelector", {}).get("matchLabels", {}).get("app") for p in cdm_from}
        self.assertIn("omop-shiny-results", allowed_apps)

        # omop_ares is provisioned in cdm-postgres init even when ares.indexerJob is disabled.
        init_sh = by_kn[("ConfigMap", "omop-cdm-postgres-init")]["data"]["01-init-cdm.sh"]
        self.assertIn("CREATE ROLE omop_ares", init_sh)

        # Fail-closed guards for invalid combinations and non-https protocolLink values.
        for bad_args in (
            ["--set", "shiny.resultsPvcName=custom-pvc"],
            ["--set", "shiny.persistence.enabled=false"],
            ["--set", "cdmPostgres.enabled=false"],
            ["--set", "shiny.resultsJob.studyPreset=unknown"],
            ["--set", "shiny.resultsJob.smallCellCount=0"],
            ["--set", "shiny.resultsJob.protocolLink=http://ohdsi.org"],
            ["--set", "shiny.resultsJob.protocolLink=http://example.org/protocol"],
            ["--set", "shiny.resultsJob.protocolLink=javascript:alert(1)"],
            ["--set", "shiny.resultsJob.protocolLink=data:text/html,hello"],
            ["--set", "shiny.resultsJob.protocolLink=//evil.example.org/protocol"],
            ["--set-string", "shiny.resultsJob.protocolLink="],
            ["--set", "shiny.resultsJob.protocolLink=https://"],
            ["--set", "shiny.resultsJob.protocolLink=https://user:pass@example.org/protocol"],
            ["--set", "shiny.resultsJob.protocolLink=https://example.org/has space"],
            ["--set", 'shiny.resultsJob.protocolLink=https://example.org/"onclick="x'],
            ["--set", "shiny.allowCustomApp=true"],
            ["--set", "domain=omop.example.org; evil"],
        ):
            proc = subprocess.run(
                ["helm", "template", *base, *bad_args],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"Expected helm failure for {bad_args}")

        # Custom app opt-in succeeds when resultsJob is disabled.
        custom_docs = _helm_template([
            "omop", "charts/omop", "-n", "omop",
            "--set", "existingSecret=omop-secrets",
            "--set", "domain=omop.example.org",
            "--set", "email=ops@example.org",
            "--set", "jupyterhubAuth.enabled=true",
            "--set", "jupyterhubAuth.hubPublicUrl=https://hub.example.org",
            "--set", "shiny.enabled=true",
            "--set", "shiny.resultsPvcName=operator-shiny-apps",
            "--set", "shiny.allowCustomApp=true",
        ])
        custom_dep = next(d for d in custom_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "omop-shiny")
        custom_env = {e["name"]: e.get("value") for e in custom_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(custom_env["SHINY_ALLOW_CUSTOM_APP"], "true")

        # Parent charts/apps forwards persistence, resultsJob (including protocolLink),
        # tmpSizeLimit, and allowCustomApp, and wires SCIDESKTOP_SHINY_URL to /shiny/.
        ex = REPO_ROOT / "examples" / "openstack-magnum"
        app_docs = _helm_template([
            "apps", "charts/apps", "-n", "argo",
            "-f", str(ex / "config.yaml"), "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"), "-f", str(ex / "alerts.yaml"),
            "--set", "omop.enabled=true,omop.jupyterhubAuth.enabled=true",
            "--set", "omop.shiny.enabled=true,omop.shiny.ingress.enabled=true",
            "--set", "omop.shiny.tmpSizeLimit=2Gi",
            "--set", "omop.shiny.persistence.enabled=true,omop.shiny.resultsJob.enabled=true",
            "--set", f"omop.shiny.resultsJob.protocolLink={custom_link}",
        ])
        omop_app = next(d for d in app_docs if d["metadata"]["name"] == "omop")
        omop_vals = yaml.safe_load(
            next(s["helm"]["values"] for s in omop_app["spec"]["sources"] if s.get("path") == "charts/omop")
        )
        self.assertTrue(omop_vals["shiny"]["persistence"]["enabled"])
        self.assertTrue(omop_vals["shiny"]["resultsJob"]["enabled"])
        self.assertEqual(omop_vals["shiny"]["resultsJob"]["protocolLink"], custom_link)
        self.assertEqual(omop_vals["shiny"]["tmpSizeLimit"], "2Gi")
        jup_app = next(d for d in app_docs if d["metadata"]["name"] == "jupyter")
        jup_vals = yaml.safe_load(
            next(s["helm"]["values"] for s in jup_app["spec"]["sources"] if s.get("path") == "charts/jupyter")
        )
        self.assertTrue(
            jup_vals["jupyterhub"]["singleuser"]["extraEnv"]["SCIDESKTOP_SHINY_URL"].endswith("/shiny/")
        )

    @unittest.skipUnless(shutil.which("Rscript"), "Rscript not available on PATH")
    def test_shiny_strategus_r_app_rendering_and_url_validation(self) -> None:
        r_check = r"""
source("charts/omop/files/shiny_bundle_check.R")
stopifnot(
  is.function(validate_https_url_value),
  identical(DEFAULT_PROTOCOL_LINK, "https://ohdsi.github.io/Strategus/")
)

# Verify validate_https_url_value accepts valid HTTPS URLs and rejects non-HTTPS or unsafe values.
stopifnot(isTRUE(validate_https_url_value("https://ohdsi.github.io/Strategus/")$ok))
stopifnot(isTRUE(validate_https_url_value("https://study.example.org:8443/protocol?v=1#methods")$ok))
bad_urls <- list(
  "http://ohdsi.org",
  "javascript:alert(1)",
  "data:text/html,hi",
  "//evil.example.org/protocol",
  "",
  "https://",
  "https://user:pass@example.org/protocol",
  "https://example.org/has space",
  'https://example.org/"onclick="x',
  "https://example.org/a\nb",
  list("https://ohdsi.github.io/Strategus/")
)
for (u in bad_urls) {
  if (isTRUE(validate_https_url_value(u)$ok)) {
    stop(sprintf("Expected validate_https_url_value to reject %s", paste(deparse(u), collapse = "")))
  }
}
"""
        proc = subprocess.run(
            ["Rscript", "-e", r_check],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()

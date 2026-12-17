"""Security and open-source hardening regression tests for SciGet Cloud."""
import pathlib
import subprocess
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent


def helm_template(release, chart, *extra_args):
    cmd = ["helm", "template", release, str(ROOT / chart), *extra_args]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise AssertionError(f"{' '.join(cmd)} failed:\n{res.stderr}")
    return res.stdout


class SecurityHardeningTests(unittest.TestCase):
    def test_squid_acl_denies_connect_and_localnet_before_allow_clients(self):
        rendered = helm_template(
            "mounts",
            "charts/mounts",
            "--set",
            "squid.enabled=true",
            "--set",
            "squid.clientCidrs[0]=172.16.0.0/13",
        )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "cvmfs-squid-config")
        conf = cm["data"]["squid.conf"]
        lines = [line.strip() for line in conf.splitlines() if line.strip().startswith("http_access ")]
        deny_connect = lines.index("http_access deny CONNECT")
        deny_localnet = lines.index("http_access deny to_localnet")
        allow_clients = lines.index("http_access allow Clients cvmfs_path")
        deny_all = lines.index("http_access deny all")
        self.assertLess(deny_connect, allow_clients)
        self.assertLess(deny_localnet, allow_clients)
        self.assertLess(allow_clients, deny_all)
        self.assertIn("169.254.0.0/16", conf)
        # NetworkPolicy must also be rendered when squid is enabled
        netpols = [d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cvmfs-squid-ingress"]
        self.assertEqual(len(netpols), 1)

    def test_jupyter_defaults_fail_closed_and_no_hardcoded_aaf(self):
        vals = yaml.safe_load((ROOT / "charts/jupyter/values.yaml").read_text())
        auth = vals["jupyterhub"]["hub"]["config"]["Authenticator"]
        self.assertIs(auth["allow_all"], False)
        self.assertIs(auth["allow_existing_users"], True)
        self.assertNotIn("GenericOAuthenticator", vals["jupyterhub"]["hub"]["config"])
        self.assertEqual(vals["jupyterhub"]["singleuser"]["nodeSelector"], {})

    def test_argo_defaults_fail_closed(self):
        vals = yaml.safe_load((ROOT / "charts/argo/values.yaml").read_text())
        self.assertIs(vals["legacySopsKeySecret"], False)
        self.assertIs(vals["legacyRepoSecret"], False)
        self.assertIs(vals["argo-cd"]["configs"]["cm"]["admin.enabled"], False)
        self.assertIs(vals["argo-cd"]["server"]["ingress"]["enabled"], False)
        self.assertIs(vals["argo-cd"]["global"]["networkPolicy"]["create"], True)

    def test_sops_guards_reject_undecrypted_values(self):
        for chart in ("charts/argo", "charts/jupyter", "charts/monitoring"):
            res = subprocess.run(
                ["helm", "template", "guard-test", str(ROOT / chart), "--set", "sops.version=3.13.3"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, f"{chart} must fail when undecrypted sops key is present")
            self.assertIn("not decrypted", res.stderr)

    def test_home_nfs_non_cilium_fails_closed_without_allow_cidrs(self):
        res = subprocess.run(
            [
                "helm",
                "template",
                "home-nfs",
                str(ROOT / "charts/home-nfs"),
                "--set",
                "cni=standard",
                "--set",
                "clusterIP=10.43.0.49",
                "--set",
                "imageDriver.image=example/csi:1",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("allowCidrs", res.stderr)

    def test_privileged_daemonsets_pin_image_digests(self):
        for rel in (
            "charts/security/templates/glycin-sandbox.yml",
            "charts/security/templates/cuda-unix-sockets.yml",
            "charts/security/templates/matlab-unix-sockets.yml",
            "charts/jupyter/templates/node-sysctl.yml",
        ):
            text = (ROOT / rel).read_text()
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("image:"):
                    self.assertIn("@sha256:", stripped, f"Unpinned image in {rel}: {stripped}")

    def test_examples_render_without_secrets_in_apps(self):
        for example in ("examples/openstack-magnum", "examples/k3s-generic"):
            ex = ROOT / example
            rendered = helm_template(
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
            )
            docs = [d for d in yaml.safe_load_all(rendered) if d]
            names = {d["metadata"]["name"] for d in docs}
            self.assertIn("jupyter", names)
            self.assertIn("argo", names)
            self.assertIn("apps", names)
            for d in docs:
                spec = dict(d["spec"])
                spec.pop("ignoreDifferences", None)
                blob = yaml.safe_dump(spec)
                for forbidden in ("client_secret", "smtp_password", "cookie_secret", "auth_token", "ENC[AES256_GCM"):
                    self.assertNotIn(forbidden, blob, f"Secret key {forbidden} leaked in {example} app {d['metadata']['name']}")

    def test_home_image_csi_quota_and_pool_bounds(self):
        sys.path.insert(0, str(ROOT / "images/home-image-csi"))
        import driver

        class FakeProc:
            def __init__(self, rc=0, stdout="", stderr=""):
                self.returncode = rc
                self.stdout = stdout
                self.stderr = stderr

        calls = []

        def fake_run(argv, check=True):
            calls.append(argv)
            if argv[:4] == ["findmnt", "-n", "-o", "FSTYPE,SOURCE"]:
                if argv[-1] == "/var/lib/home-image/pool":
                    return FakeProc(0, "nfs4 192.0.2.99:/\n")
                return FakeProc(1, "")
            return FakeProc(0, "")

        m = driver.ImageMounter(
            fake_run,
            node="n1",
            server="10.43.0.49",
            pool_dir="/var/lib/home-image/pool",
            pool_options="nfsvers=4.2",
            namespace="jupyter",
            kubelet_dir="/var/lib/kubelet",
            owner="1000:100",
            max_quota_gib=100,
        )
        with self.assertRaises(driver.PublishError) as ctx:
            m.publish("/var/lib/kubelet/pods/p1/volumes/v1/mount", {"name": "alice", "sizeGiB": "101", "csi.storage.k8s.io/pod.namespace": "jupyter"})
        self.assertEqual(ctx.exception.code, "INVALID_ARGUMENT")

        with self.assertRaises(driver.PublishError) as ctx2:
            m.ensure_pool()
        self.assertEqual(ctx2.exception.code, "INTERNAL")

    def test_explicit_false_flags_actually_disable_components(self):
        ex = ROOT / "examples/k3s-generic"
        rendered = helm_template(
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
            "apps.selfManage=false",
            "--set",
            "jupyter.enabled=false",
        )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        names = {d["metadata"]["name"] for d in docs}
        self.assertNotIn("traefik", names)
        self.assertNotIn("apps", names)
        self.assertNotIn("jupyter", names)
        # monitoring has useSecretsFile=false in k3s-generic -> must NOT reference secrets/monitoring.yaml
        mon = next(d for d in docs if d["metadata"]["name"] == "monitoring")
        self.assertNotIn("secrets/monitoring.yaml", yaml.safe_dump(mon))

    def test_singleuser_security_context_preserves_nonroot_and_no_priv_esc(self):
        ex = ROOT / "examples/openstack-magnum"
        rendered = helm_template(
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
        )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        jh = next(d for d in docs if d["metadata"]["name"] == "jupyter")
        vals = next(s["helm"]["values"] for s in jh["spec"]["sources"] if s.get("path") == "charts/jupyter")
        self.assertIn("allowPrivilegeEscalation: false", vals)
        self.assertIn("runAsUser: 1000", vals)
        self.assertIn("runAsGroup: 100", vals)
        self.assertIn("drop: [ ALL ]", vals)

    def test_monitoring_grafana_renders_deterministically_without_random_admin_secret(self):
        first = helm_template("monitor", "charts/monitoring", "-n", "monitoring")
        second = helm_template("monitor", "charts/monitoring", "-n", "monitoring")

        def extract_grafana(rendered):
            docs = [d for d in yaml.safe_load_all(rendered) if d]
            secrets = [
                d["metadata"]["name"]
                for d in docs
                if d["kind"] == "Secret" and d["metadata"]["name"] == "monitor-grafana"
            ]
            deploy = next(
                d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "monitor-grafana"
            )
            return secrets, deploy

        secrets1, deploy1 = extract_grafana(first)
        secrets2, deploy2 = extract_grafana(second)
        self.assertEqual(secrets1, [], "Grafana should not render an unused random admin-password Secret")
        self.assertEqual(secrets2, [])
        self.assertEqual(deploy1, deploy2, "Grafana Deployment must be deterministic across Helm renders")

        annotations = deploy1["spec"]["template"]["metadata"].get("annotations", {})
        self.assertNotIn("checksum/secret", annotations)

        containers = {c["name"]: c for c in deploy1["spec"]["template"]["spec"]["containers"]}
        grafana_env = {e["name"]: e for e in containers["grafana"].get("env", [])}
        self.assertEqual(grafana_env["GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION"]["value"], "true")
        self.assertEqual(
            grafana_env["GF_AUTH_GITHUB_CLIENT_SECRET"]["valueFrom"]["secretKeyRef"],
            {"name": "grafana-github-oauth", "key": "client-secret"},
        )
        self.assertNotIn("GF_SECURITY_ADMIN_PASSWORD", grafana_env)

        sidecar_env = {e["name"] for e in containers["grafana-sc-dashboard"].get("env", [])}
        for key in ("REQ_USERNAME", "REQ_PASSWORD", "REQ_URL"):
            self.assertNotIn(key, sidecar_env)


if __name__ == "__main__":
    unittest.main()

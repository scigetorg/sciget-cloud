"""Security and open-source hardening regression tests for SciGet Cloud."""
import ipaddress
import json
import pathlib
import re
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
        for chart in ("charts/argo", "charts/jupyter", "charts/monitoring", "charts/omop", "charts/data2evidence", "charts/tre"):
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
        for example in ("examples/openstack-magnum", "examples/k3s-generic", "examples/omop-vre"):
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
            if example == "examples/omop-vre":
                self.assertIn("omop", names)
            for d in docs:
                spec = dict(d["spec"])
                spec.pop("ignoreDifferences", None)
                blob = yaml.safe_dump(spec)
                for forbidden in (
                    "client_secret",
                    "smtp_password",
                    "cookie_secret",
                    "auth_token",
                    "SECURITY_JWT_SECRET",
                    "ENC[AES256_GCM",
                ):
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

    def test_cryptonetpol_excludes_private_and_metadata_cidrs_and_allows_traefik(self):
        doc = yaml.safe_load((ROOT / "charts/security/assets/cryptonetpol/NetworkPolicy.yml").read_text())
        egress = doc["jupyterhub"]["singleuser"]["networkPolicy"]["egress"]
        except_list = egress[0]["to"][0]["ipBlock"]["except"]
        required_private = {
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
        }
        self.assertTrue(required_private.issubset(set(except_list)))
        private_nets = [ipaddress.ip_network(c) for c in required_private]
        for cidr in except_list:
            if cidr in required_private:
                continue
            net = ipaddress.ip_network(cidr)
            self.assertFalse(
                any(net.subnet_of(p) for p in private_nets),
                f"Redundant private CIDR subset {cidr} in NetworkPolicy.yml except list",
            )
        traefik_rules = [
            rule for rule in egress
            if any(
                (t.get("namespaceSelector") or {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "traefik"
                for t in rule.get("to", [])
            )
        ]
        self.assertEqual(len(traefik_rules), 1)

    def test_dns_filter_regex_is_single_token_and_matches_trailing_dot(self):
        doc = yaml.safe_load((ROOT / "charts/security/assets/cryptonetpol/DNS.yml").read_text())
        pattern = doc["dnsFilter"]
        self.assertNotRegex(pattern, r"\s", "DNSFilter regex must not contain whitespace (CoreDNS token boundary)")
        compiled = re.compile(pattern)
        self.assertIsNotNone(compiled.match("pool.minexmr.com."))
        self.assertIsNotNone(compiled.match("minergate.com"))
        self.assertIsNone(compiled.match("github.com."))

    def test_argo_disables_remote_values_file_schemes(self):
        vals = yaml.safe_load((ROOT / "charts/argo/values.yaml").read_text())
        self.assertEqual(vals["argo-cd"]["configs"]["cm"]["helm.valuesFileSchemes"], "")

    def test_singleuser_has_no_root_logger_sidecar(self):
        jh_vals = yaml.safe_load((ROOT / "charts/jupyter/values.yaml").read_text())
        vol_names = {v["name"] for v in jh_vals["jupyterhub"]["singleuser"]["storage"]["extraVolumes"]}
        self.assertNotIn("logger-conf", vol_names)
        self.assertIn("logs", vol_names)
        self.assertFalse((ROOT / "charts/jupyter/templates/fluent-bit.yml").exists())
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
        self.assertNotIn("fluent/fluent-bit", vals)
        self.assertNotIn("runAsUser: 0", vals)

    def test_grafana_sets_secure_cookies_and_supports_dedicated_host(self):
        mon_vals = yaml.safe_load((ROOT / "charts/monitoring/values.yaml").read_text())
        sec = mon_vals["kube-prometheus-stack"]["grafana"]["grafana.ini"]["security"]
        self.assertIs(sec["cookie_secure"], True)
        self.assertEqual(sec["cookie_samesite"], "lax")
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
            "--set",
            "monitoring.grafanaDomain=grafana.example.org",
            "--set",
            "monitoring.strictRoleMapping=true",
        )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        mon = next(d for d in docs if d["metadata"]["name"] == "monitoring")
        vals = next(s["helm"]["values"] for s in mon["spec"]["sources"] if s.get("path") == "charts/monitoring")
        self.assertIn("grafana.example.org", vals)
        self.assertIn("serve_from_sub_path: false", vals)
        self.assertIn("role_attribute_strict: true", vals)

    def test_squid_blocks_methods_traversal_and_extended_localnet(self):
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
        self.assertIn("acl Safe_methods method GET HEAD", conf)
        self.assertIn("http_access deny !Safe_methods", conf)
        self.assertIn("http_access deny bad_path", conf)
        self.assertIn("0.0.0.0/8", conf)
        self.assertIn("::ffff:0:0/96", conf)

    def test_webknossos_enforces_egress_policies_and_hardened_app_security_context(self):
        rendered = helm_template(
            "webknossos",
            "charts/webknossos",
            "--set",
            "domain=wk.example.org",
            "--set",
            "existingSecret=wk-secrets",
        )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        netpols = {d["metadata"]["name"]: d["spec"] for d in docs if d["kind"] == "NetworkPolicy"}
        for name in ("webknossos-app-ingress", "webknossos-postgres-ingress", "webknossos-redis-ingress", "webknossos-fossildb-ingress"):
            self.assertIn("Egress", netpols[name]["policyTypes"], f"{name} must enforce Egress")
        for db_np in ("webknossos-postgres-ingress", "webknossos-redis-ingress", "webknossos-fossildb-ingress"):
            self.assertEqual(netpols[db_np]["egress"], [])
        app_deploy = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "webknossos")
        app_sc = app_deploy["spec"]["template"]["spec"]["containers"][0]["securityContext"]
        self.assertIs(app_sc["runAsNonRoot"], True)
        self.assertIs(app_sc["allowPrivilegeEscalation"], False)
        self.assertEqual(app_sc["capabilities"]["drop"], ["ALL"])
        self.assertEqual(app_sc["seccompProfile"]["type"], "RuntimeDefault")

    def test_supply_chain_pins_spo_cryptnono_dockerfiles_and_workflows(self):
        sec_tpl = (ROOT / "charts/apps/templates/security.yml").read_text()
        self.assertIn("digest: sha256:", sec_tpl)
        self.assertRegex(sec_tpl, r"targetRevision:\s+[0-9a-f]{40}")
        cryptnono_tpl = (ROOT / "charts/apps/templates/cryptnono.yml").read_text()
        self.assertNotIn("~0.3", cryptnono_tpl)
        for df in ("images/lxcfs/Dockerfile", "images/ai-ready/Dockerfile", "images/ares/Dockerfile"):
            for line in (ROOT / df).read_text().splitlines():
                if line.strip().startswith("FROM "):
                    self.assertIn("@sha256:", line, f"Unpinned base image in {df}: {line}")
        for wf in (
            ".github/workflows/argo-image.yml",
            ".github/workflows/ai-ready-image.yml",
            ".github/workflows/home-image-csi-image.yml",
            ".github/workflows/lxcfs-image.yml",
            ".github/workflows/ares-image.yml",
        ):
            text = (ROOT / wf).read_text()
            self.assertIn("persist-credentials: false", text, f"Missing persist-credentials: false in {wf}")
            self.assertIn("github.ref == 'refs/heads/main'", text, f"Missing main-only publish guard in {wf}")
        self.assertNotIn("!secrets.yaml", (ROOT / ".gitignore").read_text())

    def test_alloy_runs_unprivileged_with_dac_read_search_and_tmp_emptydir(self):
        rendered = helm_template("monitor", "charts/monitoring", "-n", "monitoring")
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        ds = next(d for d in docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "monitor-alloy")
        pod_spec = ds["spec"]["template"]["spec"]
        alloy_c = next(c for c in pod_spec["containers"] if c["name"] == "alloy")
        sc = alloy_c["securityContext"]
        self.assertIs(sc["privileged"], False)
        self.assertIs(sc["allowPrivilegeEscalation"], False)
        self.assertIs(sc["readOnlyRootFilesystem"], True)
        self.assertEqual(sc["capabilities"]["drop"], ["ALL"])
        self.assertEqual(sc["capabilities"]["add"], ["DAC_READ_SEARCH"])
        self.assertEqual(sc["seccompProfile"]["type"], "RuntimeDefault")
        mount_paths = {m["mountPath"]: m["name"] for m in alloy_c["volumeMounts"]}
        self.assertEqual(mount_paths.get("/tmp"), "alloy-tmp")
        vol_names = {v["name"] for v in pod_spec["volumes"]}
        self.assertIn("alloy-tmp", vol_names)

    def test_monitoring_networkpolicies_cover_alloy_grafana_memcached_ksm_and_alertmanager(self):
        rendered = helm_template("monitor", "charts/monitoring", "-n", "monitoring")
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        netpols = {d["metadata"]["name"]: d["spec"] for d in docs if d["kind"] == "NetworkPolicy"}
        for name in (
            "monitoring-prometheus-ingress",
            "monitoring-alertmanager-ingress",
            "monitoring-loki-ingress",
            "monitoring-loki-memcached-ingress",
            "monitoring-alloy-ingress",
            "monitoring-grafana-ingress",
            "monitoring-kube-state-metrics-ingress",
        ):
            self.assertIn(name, netpols, f"Missing monitoring NetworkPolicy {name}")
        # Loki single-binary selector must not swallow memcached pods
        self.assertEqual(
            netpols["monitoring-loki-ingress"]["podSelector"]["matchLabels"].get("app.kubernetes.io/component"),
            "single-binary",
        )
        mc_ports = {p["port"] for r in netpols["monitoring-loki-memcached-ingress"]["ingress"] for p in r["ports"]}
        self.assertTrue({11211, 9150}.issubset(mc_ports))
        am_ports = {p["port"] for r in netpols["monitoring-alertmanager-ingress"]["ingress"] for p in r["ports"]}
        self.assertIn(8080, am_ports)

    def test_squid_enforces_egress_policy_and_runs_nonroot(self):
        rendered = helm_template(
            "mounts",
            "charts/mounts",
            "--set",
            "squid.enabled=true",
            "--set",
            "squid.clientCidrs[0]=172.16.0.0/13",
            "--set",
            "squid.usageStats.enabled=true",
            "--set",
            "cvmfs-csi.server=http://cvmfs-sydney.neurodesk.org/cvmfs/@fqrn@",
        )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        np = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cvmfs-squid-ingress")
        self.assertEqual(np["spec"]["policyTypes"], ["Ingress", "Egress"])
        egress = np["spec"]["egress"]
        ip_blocks = [t["ipBlock"] for r in egress for t in r.get("to", []) if "ipBlock" in t]
        self.assertEqual(len(ip_blocks), 1)
        self.assertIn("169.254.0.0/16", ip_blocks[0]["except"])
        self.assertIn("10.0.0.0/8", ip_blocks[0]["except"])
        deploy = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cvmfs-squid")
        pod_sc = deploy["spec"]["template"]["spec"]["securityContext"]
        self.assertIs(pod_sc["runAsNonRoot"], True)
        self.assertEqual(pod_sc["runAsUser"], 13)
        self.assertEqual(pod_sc["runAsGroup"], 13)
        for c in deploy["spec"]["template"]["spec"]["initContainers"] + deploy["spec"]["template"]["spec"]["containers"]:
            sc = c["securityContext"]
            self.assertIs(sc["allowPrivilegeEscalation"], False)
            self.assertEqual(sc["capabilities"]["drop"], ["ALL"])
        cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "cvmfs-squid-config")
        self.assertIn("pinger_enable off", cm["data"]["squid.conf"])

    def test_user_cull_uses_delete_users_instead_of_admin_users(self):
        jh_vals = yaml.safe_load((ROOT / "charts/jupyter/values.yaml").read_text())
        scopes = jh_vals["jupyterhub"]["hub"]["loadRoles"]["user-cull"]["scopes"]
        self.assertIn("delete:users", scopes)
        self.assertNotIn("admin:users", scopes)

    def test_charts_pin_exact_dependency_versions_with_lockfiles_and_ci_dep_build(self):
        for chart in ("charts/argo", "charts/jupyter", "charts/monitoring", "charts/mounts", "charts/tre", "charts/tre-storage"):
            chart_yaml = yaml.safe_load((ROOT / chart / "Chart.yaml").read_text())
            for dep in chart_yaml.get("dependencies", []):
                ver = str(dep["version"])
                self.assertFalse(
                    ver.startswith(("~", "^", ">", "<", "*")),
                    f"Non-exact dependency version {ver} for {dep['name']} in {chart}/Chart.yaml",
                )
            self.assertTrue((ROOT / chart / "Chart.lock").is_file(), f"Missing {chart}/Chart.lock")
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("helm dep build", ci)
        self.assertNotIn("helm dep up", ci)

    def test_webknossos_allows_traefik_egress_and_hardens_db_containers(self):
        rendered = helm_template(
            "webknossos",
            "charts/webknossos",
            "--set",
            "domain=wk.example.org",
            "--set",
            "existingSecret=wk-secrets",
        )
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        app_np = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "webknossos-app-ingress")
        traefik_egress = [
            r for r in app_np["spec"]["egress"]
            if any(
                (t.get("namespaceSelector") or {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "traefik"
                and (t.get("podSelector") or {}).get("matchLabels", {}).get("app.kubernetes.io/name") == "traefik"
                for t in r.get("to", [])
            )
        ]
        self.assertEqual(len(traefik_egress), 1)
        ports = {p["port"] for p in traefik_egress[0]["ports"]}
        self.assertTrue({80, 443, 8000, 8443}.issubset(ports))
        for dep_name in ("postgres", "redis", "fossildb"):
            dep = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == dep_name)
            pod_sc = dep["spec"]["template"]["spec"]["securityContext"]
            self.assertEqual(pod_sc["seccompProfile"]["type"], "RuntimeDefault")
            c_sc = dep["spec"]["template"]["spec"]["containers"][0]["securityContext"]
            self.assertIs(c_sc["allowPrivilegeEscalation"], False)
            if dep_name in ("postgres", "redis"):
                self.assertEqual(c_sc["capabilities"]["drop"], ["ALL"])

    def test_alloy_redaction_runs_after_stage_output_and_pins_digests(self):
        rendered = helm_template("monitor", "charts/monitoring", "-n", "monitoring")
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "monitor-alloy")
        cfg = cm["data"]["config.alloy"]
        out_pos = cfg.index('stage.output { source = "msg" }')
        bearer_pos = cfg.index("Authorization:")
        query_pos = cfg.index("client_secret)=")
        json_pos = cfg.index("refresh_token")
        self.assertGreater(bearer_pos, out_pos, "Bearer redaction must run after stage.output")
        self.assertGreater(query_pos, out_pos, "Query secret redaction must run after stage.output")
        self.assertGreater(json_pos, out_pos, "JSON secret redaction must run after stage.output")
        ds = next(d for d in docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "monitor-alloy")
        containers = {c["name"]: c for c in ds["spec"]["template"]["spec"]["containers"]}
        self.assertIn("@sha256:", containers["alloy"]["image"])
        self.assertIn("@sha256:", containers["config-reloader"]["image"])
        rc_sc = containers["config-reloader"]["securityContext"]
        self.assertIs(rc_sc["runAsNonRoot"], True)
        self.assertIs(rc_sc["allowPrivilegeEscalation"], False)
        self.assertIs(rc_sc["readOnlyRootFilesystem"], True)
        self.assertEqual(rc_sc["capabilities"]["drop"], ["ALL"])

    def test_grafana_egress_policy_and_cilium_apiserver_rule_on_cilium(self):
        rendered = helm_template("monitor", "charts/monitoring", "-n", "monitoring", "--set", "cni=cilium")
        docs = [d for d in yaml.safe_load_all(rendered) if d]
        egress_np = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "monitoring-grafana-egress")
        self.assertEqual(egress_np["spec"]["policyTypes"], ["Egress"])
        cnp = next(d for d in docs if d["kind"] == "CiliumNetworkPolicy" and d["metadata"]["name"] == "monitoring-grafana-apiserver-egress")
        self.assertEqual(cnp["spec"]["egress"][0]["toEntities"], ["kube-apiserver"])

    def test_cvmfs_probe_home_nfs_backup_and_traefik_hardening(self):
        mounts_rendered = helm_template("mounts", "charts/mounts", "-n", "mounts")
        mounts_docs = [d for d in yaml.safe_load_all(mounts_rendered) if d]
        probe_ds = next(d for d in mounts_docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "cvmfs-probe")
        self.assertIs(probe_ds["spec"]["template"]["spec"]["automountServiceAccountToken"], False)
        self.assertIs(probe_ds["spec"]["template"]["spec"]["securityContext"]["runAsNonRoot"], True)
        probe_sc = probe_ds["spec"]["template"]["spec"]["containers"][0]["securityContext"]
        self.assertIs(probe_sc["allowPrivilegeEscalation"], False)
        self.assertIs(probe_sc["readOnlyRootFilesystem"], True)
        self.assertEqual(probe_sc["capabilities"]["drop"], ["ALL"])

        hnfs_rendered = helm_template(
            "home-nfs",
            "charts/home-nfs",
            "--set",
            "cni=cilium",
            "--set",
            "clusterIP=10.43.0.49",
            "--set",
            "imageDriver.image=example/csi:1@sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "--set",
            "backup.enabled=true",
            "--set",
            "storageClass.name=custom-xfs",
            "--set",
            "userQuotaGiB.alice=120",
            "--set",
            "userQuotaGiB.bob=20",
        )
        hnfs_docs = [d for d in yaml.safe_load_all(hnfs_rendered) if d]
        cj = next(d for d in hnfs_docs if d["kind"] == "CronJob" and d["metadata"]["name"] == "home-nfs-backup")
        cj_pod = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        self.assertIs(cj_pod["automountServiceAccountToken"], False)
        self.assertEqual(cj_pod["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
        self.assertIs(cj_pod["containers"][0]["securityContext"]["allowPrivilegeEscalation"], False)
        self.assertIn("--keep-weekly=4", cj_pod["containers"][0]["command"])
        self.assertIn("--keep-monthly=3", cj_pod["containers"][0]["command"])
        dep = next(d for d in hnfs_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "home-nfs")
        self.assertNotIn("checksum/quota-config", dep["spec"]["template"]["metadata"]["annotations"])
        for pvc_name in ("home-nfs-data", "home-nfs-backup"):
            pvc = next(d for d in hnfs_docs if d["kind"] == "PersistentVolumeClaim" and d["metadata"]["name"] == pvc_name)
            self.assertEqual(pvc["spec"]["storageClassName"], "custom-xfs")
        quota_secret = next(d for d in hnfs_docs if d["kind"] == "Secret" and d["metadata"]["name"] == "home-nfs-quota-enforcer")
        quota_cfg = yaml.safe_load(quota_secret["stringData"]["chart-config.yaml"])
        self.assertEqual(quota_cfg["config"]["QuotaManager"]["quota_overrides"]["alice"], 121)
        # userQuotaGiB below default quotaGiB (50) must never lower XFS quota below 51.
        self.assertEqual(quota_cfg["config"]["QuotaManager"]["quota_overrides"]["bob"], 51)
        for bad_set in ("userQuotaGiB.alice=150Gi", "userQuotaGiB.alice=900"):
            bad = subprocess.run(
                [
                    "helm",
                    "template",
                    "home-nfs",
                    str(ROOT / "charts/home-nfs"),
                    "--set",
                    "cni=cilium",
                    "--set",
                    "clusterIP=10.43.0.49",
                    "--set",
                    "imageDriver.image=example/csi:1@sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    "--set",
                    "imageDriver.maxQuotaGiB=200",
                    "--set",
                    bad_set,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0, f"expected helm template to fail for {bad_set}")

        ex = ROOT / "examples/openstack-magnum"
        apps_rendered = helm_template(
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
        apps_docs = [d for d in yaml.safe_load_all(apps_rendered) if d]
        traefik_app = next(d for d in apps_docs if d["metadata"]["name"] == "traefik")
        tvals = yaml.safe_load(traefik_app["spec"]["source"]["helm"]["values"])
        self.assertTrue(tvals["image"]["digest"].startswith("sha256:"))
        self.assertIn("traefik-hsts@kubernetescrd", tvals["ports"]["websecure"]["http"]["middlewares"])
        extra_kinds = {(o["kind"], o["metadata"]["name"]) for o in tvals["extraObjects"]}
        self.assertIn(("Middleware", "hsts"), extra_kinds)
        self.assertIn(("NetworkPolicy", "traefik-ingress"), extra_kinds)

        # Cryptonetpol Traefik rule must scope to Traefik pods specifically
        cnp_doc = yaml.safe_load((ROOT / "charts/security/assets/cryptonetpol/NetworkPolicy.yml").read_text())
        traefik_rule = next(
            r for r in cnp_doc["jupyterhub"]["singleuser"]["networkPolicy"]["egress"]
            if any((t.get("namespaceSelector") or {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "traefik" for t in r.get("to", []))
        )
        self.assertEqual(traefik_rule["to"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/name"], "traefik")

        # Argo redis and cert-manager images pinned by digest
        argo_vals = yaml.safe_load((ROOT / "charts/argo/values.yaml").read_text())
        self.assertIn("@sha256:", argo_vals["argo-cd"]["redis"]["image"]["tag"])
        self.assertTrue(argo_vals["cert-manager"]["image"]["digest"].startswith("sha256:"))
        self.assertTrue(argo_vals["cert-manager"]["webhook"]["image"]["digest"].startswith("sha256:"))
        self.assertTrue(argo_vals["cert-manager"]["cainjector"]["image"]["digest"].startswith("sha256:"))

        # HSTS ramped to 1 year without includeSubDomains/preload
        hsts_mw = next(o for o in tvals["extraObjects"] if o["kind"] == "Middleware" and o["metadata"]["name"] == "hsts")
        self.assertEqual(hsts_mw["spec"]["headers"]["stsSeconds"], 31536000)
        self.assertIs(hsts_mw["spec"]["headers"]["stsIncludeSubdomains"], False)
        self.assertIs(hsts_mw["spec"]["headers"]["stsPreload"], False)

    def test_grafana_tls_cert_loki_14d_retention_and_public_ghcr_pins(self):
        # 1. Dedicated Grafana domain auto-wires grafanaTls in apps and renders cert-manager Issuer + Certificate
        ex = ROOT / "examples/openstack-magnum"
        apps_rendered = helm_template(
            "apps",
            "charts/apps",
            "-n",
            "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
            "--set", "monitoring.grafanaDomain=grafana.example.org",
            "--set", "monitoring.strictRoleMapping=true",
        )
        apps_docs = [d for d in yaml.safe_load_all(apps_rendered) if d]
        mon_app = next(d for d in apps_docs if d["metadata"]["name"] == "monitoring")
        mon_vals_str = next(s["helm"]["values"] for s in mon_app["spec"]["sources"] if s.get("path") == "charts/monitoring")
        mon_vals = yaml.safe_load(mon_vals_str)
        self.assertIs(mon_vals["grafanaTls"]["enabled"], True)
        self.assertEqual(mon_vals["grafanaTls"]["domain"], "grafana.example.org")
        self.assertEqual(mon_vals["grafanaTls"]["secretName"], "grafana-tls")
        self.assertEqual(
            mon_vals["kube-prometheus-stack"]["grafana"]["ingress"]["tls"][0]["secretName"],
            "grafana-tls",
        )

        mon_rendered = helm_template(
            "monitor",
            "charts/monitoring",
            "-n",
            "monitoring",
            "--set", "grafanaTls.enabled=true",
            "--set", "grafanaTls.domain=grafana.example.org",
            "--set", "grafanaTls.email=ops@example.org",
        )
        mon_docs = [d for d in yaml.safe_load_all(mon_rendered) if d]
        issuer = next(d for d in mon_docs if d["kind"] == "Issuer" and d["metadata"]["name"] == "letsencrypt")
        cert = next(d for d in mon_docs if d["kind"] == "Certificate" and d["metadata"]["name"] == "grafana-tls")
        self.assertEqual(issuer["spec"]["acme"]["email"], "ops@example.org")
        self.assertEqual(cert["spec"]["dnsNames"], ["grafana.example.org"])
        self.assertEqual(cert["spec"]["secretName"], "grafana-tls")

        # 2. Loki 14-day retention
        mon_defaults = yaml.safe_load((ROOT / "charts/monitoring/values.yaml").read_text())
        self.assertEqual(mon_defaults["loki"]["loki"]["limits_config"]["retention_period"], "336h")
        self.assertIs(mon_defaults["loki"]["loki"]["compactor"]["retention_enabled"], True)

        # 3. Public sciget-cloud GHCR digest pins for lxcfs and ai-ready
        mounts_defaults = yaml.safe_load((ROOT / "charts/mounts/values.yaml").read_text())
        self.assertTrue(mounts_defaults["lxcfs"]["image"].startswith("ghcr.io/scigetorg/sciget-cloud/lxcfs:"))
        self.assertIn("@sha256:", mounts_defaults["lxcfs"]["image"])
        srv_ex = yaml.safe_load((ROOT / "examples/openstack-magnum/server.yaml").read_text())
        ai_img = srv_ex["notebookImages"]["ai-ready"]["kubespawnerOverride"]["image"]
        self.assertTrue(ai_img.startswith("ghcr.io/scigetorg/sciget-cloud/ai-ready:"))
        self.assertIn("@sha256:", ai_img)

    def test_omop_vre_phase1_egress_lockdown_blocks_all_internet_egress(self):
        import tempfile

        ex = ROOT / "examples/omop-vre"
        apps_rendered = helm_template(
            "apps",
            "charts/apps",
            "-n",
            "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
        )
        apps_docs = [d for d in yaml.safe_load_all(apps_rendered) if d]
        jup_app = next(d for d in apps_docs if d["metadata"]["name"] == "jupyter")
        jup_src = next(s for s in jup_app["spec"]["sources"] if s.get("path") == "charts/jupyter")
        # Must NOT include internet-allowing NetworkPolicy.yml under egressLockdown.
        self.assertNotIn(
            "$platform/charts/security/assets/cryptonetpol/NetworkPolicy.yml",
            jup_src["helm"].get("valueFiles", []),
        )

        # Render the full charts/jupyter (including upstream z2jh subchart) with the emitted values.
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
            tf.write(jup_src["helm"]["values"])
            tf.flush()
            jup_rendered = helm_template("jupyter", "charts/jupyter", "-n", "jupyter", "-f", tf.name)

        jup_docs = [d for d in yaml.safe_load_all(jup_rendered) if d]
        singleuser_nps = [
            d for d in jup_docs
            if d.get("kind") == "NetworkPolicy"
            and (d.get("spec", {}).get("podSelector", {}).get("matchLabels") or {}).get("component") == "singleuser-server"
        ]
        self.assertGreaterEqual(len(singleuser_nps), 2)
        for np in singleuser_nps:
            for rule in np["spec"].get("egress", []):
                # Every egress rule must specify explicit `to` peers (no empty `{}` or port-only catch-all).
                peers = rule.get("to")
                self.assertTrue(peers, f"NetworkPolicy {np['metadata']['name']} has unrestricted egress rule {rule}")
                for peer in peers:
                    cidr = (peer.get("ipBlock") or {}).get("cidr", "")
                    self.assertNotIn(
                        cidr,
                        ("0.0.0.0/0", "::/0"),
                        f"NetworkPolicy {np['metadata']['name']} leaks unrestricted internet egress {cidr}",
                    )

        # Guard must reject egressLockdown combined with internet-allowing NetworkPolicy.yml.
        res_bad = subprocess.run(
            [
                "helm", "template", "jupyter", str(ROOT / "charts/jupyter"), "-n", "jupyter",
                "-f", str(ROOT / "charts/security/assets/cryptonetpol/NetworkPolicy.yml"),
                "--set", "cni=cilium",
                "--set", "egressLockdown.enabled=true",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("egress to be empty", res_bad.stderr)

        # Guard must reject empty `{}` catch-all egress rules, missing nonPrivateIPs, and metadata CIDRs.
        for bad_args in (
            [
                "--set", "cni=cilium",
                "--set", "egressLockdown.enabled=true",
                "--set", "jupyterhub.singleuser.networkPolicy.enabled=true",
                "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.nonPrivateIPs=false",
                "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.privateIPs=false",
                "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.cloudMetadataServer=false",
                "--set-json", "jupyterhub.singleuser.networkPolicy.egress=[{}]",
            ],
            [
                "--set", "cni=cilium",
                "--set", "egressLockdown.enabled=true",
                "--set", "jupyterhub.singleuser.networkPolicy.enabled=true",
            ],
            [
                "--set", "cni=cilium",
                "--set", "egressLockdown.enabled=true",
                "--set", "jupyterhub.singleuser.networkPolicy.enabled=true",
                "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.nonPrivateIPs=false",
                "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.privateIPs=false",
                "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.cloudMetadataServer=false",
                "--set", "egressLockdown.allowedMirrorCidrs[0]=169.254.169.254/32",
            ],
        ):
            res_x = subprocess.run(
                ["helm", "template", "jupyter", str(ROOT / "charts/jupyter"), "-n", "jupyter", *bad_args],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_x.returncode, 0, f"Expected failure for {bad_args}")

        # Guard must reject egressLockdown on unverified/standard CNI without explicit override.
        res_cni = subprocess.run(
            [
                "helm", "template", "jupyter", str(ROOT / "charts/jupyter"), "-n", "jupyter",
                "--set", "cni=standard",
                "--set", "egressLockdown.enabled=true",
                "--set", "jupyterhub.singleuser.networkPolicy.enabled=true",
                "--set", "jupyterhub.singleuser.networkPolicy.egressAllowRules.nonPrivateIPs=false",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_cni.returncode, 0)
        self.assertIn("NetworkPolicy-enforcing CNI", res_cni.stderr)

    def test_tre_images_are_digest_pinned(self):
        vals = yaml.safe_load((ROOT / "charts/tre/values.yaml").read_text())
        hub = vals["jupyterhub"]["hub"]["image"]
        proxy = vals["jupyterhub"]["proxy"]["chp"]["image"]
        for img in (vals["postgres"]["image"], hub["tag"], proxy["tag"]):
            self.assertRegex(img, r"@sha256:[a-f0-9]{64}$")
        # No default session image: an operator names the digest they approved.
        self.assertEqual(vals["image"], "")
        self.assertEqual(vals["allowedUsers"], [])

    def test_omop_and_data2evidence_images_are_digest_pinned(self):
        for rel in ("charts/omop/values.yaml", "charts/data2evidence/values.yaml"):
            vals = yaml.safe_load((ROOT / rel).read_text())
            for name, img in (vals.get("images") or {}).items():
                self.assertIn("@sha256:", img, f"Unpinned image {name} in {rel}: {img}")
            jh_img = (vals.get("jupyterhubAuth") or {}).get("image")
            if jh_img:
                self.assertIn("@sha256:", jh_img, f"Unpinned jupyterhubAuth.image in {rel}: {jh_img}")
        jup_vals = yaml.safe_load((ROOT / "charts/jupyter/values.yaml").read_text())
        pgpass_img = (jup_vals.get("omopCdmAccess") or {}).get("pgpassInitImage", "")
        self.assertIn("@sha256:", pgpass_img, f"Unpinned omopCdmAccess.pgpassInitImage: {pgpass_img}")
        # Verify the hook's embedded default matches top-level omopCdmAccess.pgpassInitImage.
        hook_code = jup_vals["jupyterhub"]["hub"]["extraConfig"]["omop-mounts"]
        self.assertIn(pgpass_img, hook_code)

    def test_omop_apps_wiring_uses_scoped_pgpass_and_omop_runtime_contract(self):
        ex = ROOT / "examples" / "omop-vre"
        # Default example must be safe private bootstrap (ingress disabled) with real omopdesktop & offline catalog.
        ex_cfg = yaml.safe_load((ex / "config.yaml").read_text())
        ex_srv = yaml.safe_load((ex / "server.yaml").read_text())
        self.assertEqual(ex_cfg["image"]["name"], "ghcr.io/scigetorg/omopdesktop")
        self.assertIn("@sha256:", ex_cfg["image"]["tag"])
        self.assertTrue(ex_srv["notebookImages"]["omopdesktop"]["kubespawnerOverride"]["image"].startswith("ghcr.io/scigetorg/omopdesktop:"))
        self.assertIs(ex_srv["omop"]["ingress"]["enabled"], False)
        self.assertIs(ex_srv["omop"]["ares"]["ingress"]["enabled"], False)
        self.assertIs(ex_srv["jupyter"]["offlineScigetCatalog"]["enabled"], True)

        apps_rendered = helm_template(
            "apps",
            "charts/apps",
            "-n",
            "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
            "--set", "omop.ingress.enabled=true",
            "--set", "omop.ares.ingress.enabled=true",
            "--set", "omop.hecateUrl=https://hecate.example.org/",
            "--set", "omop.shinyUrl=https://shiny.example.org/",
            "--set", "omop.cdmPostgres.onlyForImages[0]=ghcr.io/scigetorg/omopdesktop",
            "--set-string", "omop.cdmPostgres.jupyterPodLabels.omop-access=true",
            "--set", "omopStorage.vocabularies.enabled=true",
            "--set", "omopStorage.vocabularies.nfs=",
            "--set", "omopStorage.vocabularies.s3.bucketName=example-omop-vocab",
        )
        apps_docs = [d for d in yaml.safe_load_all(apps_rendered) if d]
        jup_app = next(d for d in apps_docs if d["metadata"]["name"] == "jupyter")
        jup_src = next(s for s in jup_app["spec"]["sources"] if s.get("path") == "charts/jupyter")
        jup_vals = yaml.safe_load(jup_src["helm"]["values"])

        extra_env = jup_vals["jupyterhub"]["singleuser"]["extraEnv"]
        self.assertEqual(extra_env["WEBAPI_URL"], "https://omop.example.org/WebAPI")
        self.assertEqual(extra_env["OMOP_CDM_VERSION"], "5.5")
        self.assertEqual(extra_env["SCIDESKTOP_HECATE_URL"], "https://hecate.example.org/")
        self.assertEqual(extra_env["SCIDESKTOP_SHINY_URL"], "https://shiny.example.org/")
        # PGPASSWORD and unscoped PG*/mount env vars must NOT leak into global singleuser.extraEnv.
        for forbidden in ("PGPASSWORD", "PGHOST", "OMOP_VOCAB_DIR", "USAGI_INDEX_DIR", "OMOP_ETL_DATA_DIR", "WHITERABBIT_EXTRA_JDBC_DIR"):
            self.assertNotIn(forbidden, extra_env)

        cdm_custom = jup_vals["jupyterhub"]["custom"]["omopCdmAccess"]
        self.assertTrue(cdm_custom["enabled"])
        self.assertEqual(cdm_custom["credentialsSecretName"], "omop-cdm-reader-secret")
        self.assertEqual(cdm_custom["onlyForImages"], ["ghcr.io/scigetorg/omopdesktop"])
        self.assertEqual(cdm_custom["requiredPodLabels"], {"omop-access": "true"})

        storage_custom = jup_vals["jupyterhub"]["custom"]["omopStorage"]
        self.assertTrue(storage_custom["vocabularies"]["enabled"])
        self.assertEqual(storage_custom["vocabularies"]["mountPath"], "/omop/vocabularies")

        # S3-backed omopStorage automatically enables aws-mountpoint-s3-csi-driver in charts/mounts.
        mounts_app = next(d for d in apps_docs if d["metadata"]["name"] == "mounts")
        mounts_vals = yaml.safe_load(mounts_app["spec"]["source"]["helm"]["values"])
        self.assertTrue(mounts_vals["omopStorage"]["s3CsiEnabled"])

        # In-cluster public Shiny viewer automatically derives SCIDESKTOP_SHINY_URL.
        apps_shiny = helm_template(
            "apps",
            "charts/apps",
            "-n",
            "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
            "--set", "omop.shiny.enabled=true",
            "--set", "omop.shiny.ingress.enabled=true",
        )
        jup_shiny = next(d for d in yaml.safe_load_all(apps_shiny) if d and d["metadata"]["name"] == "jupyter")
        jup_shiny_vals = yaml.safe_load(
            next(s["helm"]["values"] for s in jup_shiny["spec"]["sources"] if s.get("path") == "charts/jupyter")
        )
        self.assertEqual(
            jup_shiny_vals["jupyterhub"]["singleuser"]["extraEnv"]["SCIDESKTOP_SHINY_URL"],
            "https://omop.example.org/shiny/",
        )

        # OpenNeuro enabled alongside non-S3 omopStorage must keep s3CsiEnabled=true.
        apps_on = helm_template(
            "apps",
            "charts/apps",
            "-n",
            "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
            "--set", "openneuro.enabled=true",
            "--set", "omopStorage.vocabularies.enabled=true",
            "--set", "omopStorage.vocabularies.nfs.server=198.51.100.10",
            "--set", "omopStorage.vocabularies.nfs.path=/exports/vocab",
        )
        apps_on_docs = [d for d in yaml.safe_load_all(apps_on) if d]
        mounts_on = next(d for d in apps_on_docs if d["metadata"]["name"] == "mounts")
        mounts_on_vals = yaml.safe_load(mounts_on["spec"]["source"]["helm"]["values"])
        self.assertTrue(mounts_on_vals["omopStorage"]["s3CsiEnabled"])

        # Fail-closed guards: reserved jupyterPodLabels, non-https hecateUrl, writerPvc without omop.enabled,
        # egressLockdown without offlineScigetCatalog, non-boolean allowOnlineCatalog, and ambiguous shinyUrl + in-cluster shiny.ingress.
        for bad_args in (
            ["--set", "omop.cdmPostgres.jupyterPodLabels.component=spoof"],
            ["--set", "omop.hecateUrl=http://insecure.example.org/"],
            ["--set", "jupyter.offlineScigetCatalog.enabled=false"],
            ["--set", "jupyter.offlineScigetCatalog.enabled=false", "--set-string", "jupyter.egressLockdown.allowOnlineCatalog=false"],
            [
                "--set", "omop.shinyUrl=https://shiny.example.org/",
                "--set", "omop.shiny.enabled=true",
                "--set", "omop.shiny.ingress.enabled=true",
            ],
            [
                "--set", "omop.enabled=false",
                "--set", "omopStorage.vocabularies.enabled=true",
                "--set", "omopStorage.vocabularies.nfs.server=198.51.100.10",
                "--set", "omopStorage.vocabularies.nfs.path=/exports/vocab",
                "--set", "omopStorage.vocabularies.writerPvc.enabled=true",
            ],
        ):
            res = subprocess.run(
                [
                    "helm", "template", "apps", str(ROOT / "charts/apps"), "-n", "argo",
                    "-f", str(ex / "config.yaml"),
                    "-f", str(ex / "org.yaml"),
                    "-f", str(ex / "server.yaml"),
                    "-f", str(ex / "alerts.yaml"),
                    *bad_args,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, f"Expected failure for {bad_args}")

    def test_notebook_releases_require_digest_pins_and_public_fields(self):
        ex = ROOT / "examples/openstack-magnum"
        args = [arg for name in ("config", "org", "server", "alerts") for arg in ("-f", str(ex / f"{name}.yaml"))]
        path = "notebookImages.scidesktop.githubReleases"
        releases = {"repo": "example/desk", "digests": {"v2.1": "sha256:" + "d" * 64}}
        for config in (releases, {"repo": "example/desk", "manualTag": "admins"}):
            rendered = helm_template("apps", "charts/apps", *args, "--set-json", path + "=" + json.dumps(config))
            app = next(d for d in yaml.safe_load_all(rendered) if d and d["metadata"]["name"] == "jupyter")
            source = next(s for s in app["spec"]["sources"] if s.get("path") == "charts/jupyter")
            custom = yaml.safe_load(source["helm"]["values"])["jupyterhub"]["custom"]
            self.assertEqual(custom["imageReleases"]["scidesktop"], config)
        for invalid, extra in (
            ({"digests": {"v2": "sha256:unreviewed"}}, []),
            ({"digests": {"v2": {"key": "SYNTHETIC-PRIVATE-VALUE"}}}, []),
            ({"digests": {"invalid tag": "sha256:" + "a" * 64}}, []),
            ({"token": "SYNTHETIC-PRIVATE-VALUE"}, []),
            ({"includePrereleases": "false"}, []),
            ({"limit": 101}, []),
            ({"repo": "invalid"}, []),
            ({}, ["--set-string", "notebookImages.scidesktop.kubespawnerOverride.image=example/desk:v1"]),
        ):
            with self.subTest(fields=list(invalid), extra=extra):
                proc = subprocess.run(
                    ["helm", "template", "apps", str(ROOT / "charts/apps"), *args,
                     "--set-json", path + "=" + json.dumps({**releases, **invalid}), *extra],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(path, proc.stderr)
                self.assertNotIn("SYNTHETIC-PRIVATE-VALUE", proc.stdout + proc.stderr)

    def test_oauth_public_fields_preserve_admission_rules_and_rollout_checksum(self):
        ex = ROOT / "examples/k3s-generic"
        args = [arg for name in ("config", "org", "server", "alerts") for arg in ("-f", str(ex / f"{name}.yaml"))]
        oauth = {
            "client_id": "example-client",
            "authorize_url": "https://login.example.org/authorize",
            "token_url": "https://login.example.org:8443/token",
            "userdata_url": "https://login.example.org/userinfo",
            "username_claim": "email",
            "login_service": "Example SSO",
            "scope": ["openid", "email", "profile"],
            "allow_all": False,
            "allow_existing_users": True,
            "manage_groups": True,
            "auth_state_groups_key": "oauth_user.groups",
            "allowed_groups": ["scientists", "students"],
            "validate_server_cert": True,
            "auth_refresh_age": 300,
        }
        github = {
            "client_id": "example-github",
            "allowed_users": ["example-user"],
            "allowed_organizations": ["example-org:team", "another-org"],
            "scope": ["read:org"],
            "populate_teams_in_auth_state": True,
        }

        def render_checksum(generic, gh, *overrides):
            rendered = helm_template(
                "apps", "charts/apps", *args,
                "--set-json", "OAuth=" + json.dumps(generic),
                "--set-json", "GitHubOAuth=" + json.dumps(gh),
                *overrides,
            )
            self.assertNotIn("SYNTHETIC-PRIVATE-VALUE", rendered)
            app = next(d for d in yaml.safe_load_all(rendered) if d and d["metadata"]["name"] == "jupyter")
            source = next(s for s in app["spec"]["sources"] if s.get("path") == "charts/jupyter")
            self.assertNotIn("client_secret", source["helm"]["values"])
            hub = yaml.safe_load(source["helm"]["values"])["jupyterhub"]["hub"]
            for section, fields, callback in (
                ("GenericOAuthenticator", generic, "/hub/oauth_callback"),
                ("GitHubOAuthenticator", gh, "/hub/github/oauth_callback"),
            ):
                config = hub["config"][section].copy()
                self.assertTrue(config.pop("oauth_callback_url").endswith(callback))
                self.assertEqual(config, fields)
            checksum = hub["annotations"]["neurocloud.neurodesk.org/oauth-config-checksum"]
            self.assertRegex(checksum, r"^[0-9a-f]{64}$")
            return checksum

        # Check the rollout behavior of each provider independently.
        baseline = render_checksum(oauth, github)
        for provider in ("OAuth", "GitHubOAuth"):
            with self.subTest(provider=provider):
                override = f"{provider}.client_secret=SYNTHETIC-PRIVATE-VALUE"
                self.assertEqual(render_checksum(oauth, github, "--set-string", override), baseline)
        self.assertNotEqual(render_checksum({**oauth, "allowed_groups": ["students"]}, github), baseline)
        self.assertNotEqual(render_checksum(oauth, {**github, "allowed_organizations": ["another-org"]}), baseline)

    def test_oauth_public_fields_reject_ambiguous_or_private_config_without_echo(self):
        ex = ROOT / "examples/k3s-generic"
        args = [arg for name in ("config", "org", "server", "alerts") for arg in ("-f", str(ex / f"{name}.yaml"))]
        marker = "SYNTHETIC-PRIVATE-VALUE"
        for provider, value, field in (
            ("OAuth", False, "OAuth must be a map"),
            ("OAuth", {"unknown_key": marker}, "OAuth.unknown_key"),
            ("GitHubOAuth", {"token_params": {"token": marker}}, "GitHubOAuth.token_params"),
            ("OAuth", {"http_request_kwargs": {"headers": {"Authorization": marker}}}, "OAuth.http_request_kwargs"),
            ("GitHubOAuth", {"client_id": {"nested": marker}}, "GitHubOAuth.client_id"),
            ("OAuth", {"scope": [{"nested": marker}]}, "OAuth.scope"),
            ("OAuth", {"allow_all": "false"}, "OAuth.allow_all"),
            ("GitHubOAuth", {"allowed_organizations": marker}, "GitHubOAuth.allowed_organizations"),
            ("OAuth", {"allowed_organizations": [marker]}, "OAuth.allowed_organizations"),
            ("OAuth", {"token_url": f"https://name:{marker}@example.org/"}, "OAuth.token_url"),
            ("GitHubOAuth", {"github_api": f"https://api.example.org/?key={marker}"}, "GitHubOAuth.github_api"),
            ("OAuth", {"authorize_url": "http://login.example.org/"}, "OAuth.authorize_url"),
            ("OAuth", {"validate_server_cert": False}, "OAuth.validate_server_cert"),
            ("OAuth", {"tls_verify": False}, "OAuth.tls_verify"),
            ("GitHubOAuth", {"validate_server_cert": False}, "GitHubOAuth.validate_server_cert"),
            ("OAuth", {"userdata_token_method": "url"}, "OAuth.userdata_token_method"),
            ("OAuth", {"auth_refresh_age": 1.5}, "OAuth.auth_refresh_age"),
            ("ORCIDOAuth", {"authorize_url": f"https://name:{marker}@example.org/"}, "ORCIDOAuth.authorize_url"),
            ("ORCIDOAuth", {"token_url": f"https://example.org/token?key={marker}"}, "ORCIDOAuth.token_url"),
        ):
            with self.subTest(field=field):
                proc = subprocess.run(
                    ["helm", "template", "apps", str(ROOT / "charts/apps"), *args,
                     "--set-json", provider + "=" + json.dumps(value)],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(field, proc.stderr)
                self.assertNotIn(marker, proc.stdout + proc.stderr)

    def test_orcid_oauth_apps_template_strict_allowlist_no_secret_leak_and_checksum(self):
        ex = ROOT / "examples/k3s-generic"
        base_args = [
            "-n", "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
        ]

        def render_jupyter_app(*extra_args):
            rendered = helm_template("apps", "charts/apps", *base_args, *extra_args)
            docs = [d for d in yaml.safe_load_all(rendered) if d]
            jup = next(d for d in docs if d["metadata"]["name"] == "jupyter")
            raw_vals = next(
                s["helm"]["values"]
                for s in jup["spec"]["sources"]
                if s.get("path") == "charts/jupyter"
            )
            return jup, raw_vals, yaml.safe_load(raw_vals)

        # Disabled by default (fail-closed).
        _, _, default_vals = render_jupyter_app()
        self.assertNotIn("ORCIDOAuthenticator", default_vals["jupyterhub"]["hub"]["config"])
        self.assertNotIn("orcidOAuth", default_vals["jupyterhub"]["custom"])
        default_checksum = default_vals["jupyterhub"]["hub"]["annotations"][
            "neurocloud.neurodesk.org/oauth-config-checksum"
        ]

        # Even if client_id is set without enabled=true, stays disabled (fail-closed).
        _, _, disabled_vals = render_jupyter_app(
            "--set", "ORCIDOAuth.client_id=APP-DISABLED",
            "--set", "ORCIDOAuth.client_secret=MUST-NEVER-APPEAR",
        )
        self.assertNotIn("ORCIDOAuthenticator", disabled_vals["jupyterhub"]["hub"]["config"])
        self.assertNotIn("MUST-NEVER-APPEAR", yaml.safe_dump(disabled_vals))

        # Enabled (requires userApproval.enabled=true): emits validated scalar keys only,
        # never client_secret or arbitrary keys, includes orcidOAuth in oauth-config-checksum,
        # and normalizes/checksum-validates orcidAdmins.
        jup_app, raw_vals, enabled_vals = render_jupyter_app(
            "--set", "userApproval.enabled=true",
            "--set", "ORCIDOAuth.enabled=true",
            "--set", "ORCIDOAuth.client_id=APP-ORCID-PUBLIC",
            "--set", "ORCIDOAuth.client_secret=SUPER-SECRET-ORCID-VALUE",
            "--set", "ORCIDOAuth.unexpected_secret=SHOULD-BE-STRIPPED",
            "--set", "ORCIDOAuth.extra.nested_secret=SHOULD-ALSO-BE-STRIPPED",
            "--set", "ORCIDOAuth.scope[0]=openid",
            "--set", "orcidAdmins[0]=orcid_0000-0002-1694-233X",
            "--set", "orcidAdmins[1]=orcid_0000-0002-1825-0097",
        )
        app_blob = yaml.safe_dump(jup_app)
        self.assertNotIn("SUPER-SECRET-ORCID-VALUE", app_blob)
        self.assertNotIn("client_secret", raw_vals)
        self.assertNotIn("SHOULD-BE-STRIPPED", app_blob)
        self.assertNotIn("SHOULD-ALSO-BE-STRIPPED", app_blob)
        self.assertNotIn("unexpected_secret", app_blob)

        self.assertTrue(enabled_vals["jupyterhub"]["custom"]["orcidOAuth"]["enabled"])
        orcid_cfg = enabled_vals["jupyterhub"]["hub"]["config"]["ORCIDOAuthenticator"]
        self.assertEqual(orcid_cfg["client_id"], "APP-ORCID-PUBLIC")
        self.assertEqual(orcid_cfg["scope"], ["openid"])
        self.assertTrue(orcid_cfg["oauth_callback_url"].endswith("/hub/orcid/oauth_callback"))
        self.assertNotIn("enabled", orcid_cfg)
        self.assertNotIn("client_secret", orcid_cfg)

        admin_users = enabled_vals["jupyterhub"]["hub"]["config"]["Authenticator"]["admin_users"]
        self.assertIn("orcid_0000-0002-1694-233x", admin_users)
        self.assertIn("orcid_0000-0002-1825-0097", admin_users)

        enabled_checksum = enabled_vals["jupyterhub"]["hub"]["annotations"][
            "neurocloud.neurodesk.org/oauth-config-checksum"
        ]
        self.assertNotEqual(enabled_checksum, default_checksum)

        # Changing client_secret or unknown keys must NOT change oauth-config-checksum;
        # changing validated client_id MUST.
        _, _, same_public_vals = render_jupyter_app(
            "--set", "userApproval.enabled=true",
            "--set", "ORCIDOAuth.enabled=true",
            "--set", "ORCIDOAuth.client_id=APP-ORCID-PUBLIC",
            "--set", "ORCIDOAuth.client_secret=DIFFERENT-SECRET",
            "--set", "ORCIDOAuth.extra.nested_secret=DIFFERENT-NESTED",
            "--set", "ORCIDOAuth.scope[0]=openid",
            "--set", "orcidAdmins[0]=orcid_0000-0002-1694-233X",
        )
        self.assertEqual(
            same_public_vals["jupyterhub"]["hub"]["annotations"][
                "neurocloud.neurodesk.org/oauth-config-checksum"
            ],
            enabled_checksum,
        )
        _, _, changed_id_vals = render_jupyter_app(
            "--set", "userApproval.enabled=true",
            "--set", "ORCIDOAuth.enabled=true",
            "--set", "ORCIDOAuth.client_id=APP-ORCID-PUBLIC-V2",
            "--set", "ORCIDOAuth.scope[0]=openid",
        )
        self.assertNotEqual(
            changed_id_vals["jupyterhub"]["hub"]["annotations"][
                "neurocloud.neurodesk.org/oauth-config-checksum"
            ],
            enabled_checksum,
        )

        # P1-1: charts/jupyter itself fails closed unless the Hub's EFFECTIVE
        # jupyterhub.custom.userApproval.enabled is strict boolean true.
        for bad_jup_args, expected_msg in (
            (["--set", "jupyterhub.custom.orcidOAuth.enabled=true"], "userApproval.enabled=true"),
            (
                # Top-level userApproval.enabled=true alone does NOT enable Hub approval.
                [
                    "--set", "userApproval.enabled=true",
                    "--set", "jupyterhub.custom.orcidOAuth.enabled=true",
                ],
                "jupyterhub.custom.userApproval.enabled=true",
            ),
            (
                [
                    "--set", "userApproval.enabled=true",
                    "--set", "jupyterhub.custom.userApproval.enabled=false",
                    "--set", "jupyterhub.custom.orcidOAuth.enabled=true",
                ],
                "jupyterhub.custom.userApproval.enabled=true",
            ),
            (
                ["--set-string", "userApproval.enabled=false"],
                "userApproval.enabled must be a boolean",
            ),
            (
                ["--set-string", "jupyterhub.custom.userApproval.enabled=false"],
                "jupyterhub.custom.userApproval.enabled must be a boolean",
            ),
            (
                ["--set-string", "jupyterhub.custom.orcidOAuth.enabled=false"],
                "jupyterhub.custom.orcidOAuth.enabled must be a boolean",
            ),
        ):
            jup_res = subprocess.run(
                ["helm", "template", "jupyter", str(ROOT / "charts/jupyter"), *bad_jup_args],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(jup_res.returncode, 0, f"Expected failure for charts/jupyter {bad_jup_args}")
            self.assertIn(expected_msg, jup_res.stderr)

        # charts/jupyter succeeds when BOTH effective Hub flags are strict boolean true.
        jup_ok = subprocess.run(
            [
                "helm", "template", "jupyter", str(ROOT / "charts/jupyter"),
                "--set", "jupyterhub.custom.userApproval.enabled=true",
                "--set", "jupyterhub.custom.orcidOAuth.enabled=true",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(jup_ok.returncode, 0, jup_ok.stderr)

        # Fail-closed validation guards in charts/apps:
        # - P1-1: ORCID enabled without strict-boolean userApproval.enabled=true
        # - P1-3: Nested secret maps in scalar fields (enabled or disabled)
        # - P3-9: Invalid ISO 7064 MOD 11-2 checksums and Unicode digits in orcidAdmins
        for bad_args in (
            [  # P1-1: missing userApproval.enabled=true
                "--set", "ORCIDOAuth.enabled=true",
                "--set", "ORCIDOAuth.client_id=APP-1",
            ],
            [  # P1-1: string "false" must be rejected, never treated as truthy
                "--set-string", "userApproval.enabled=false",
                "--set", "ORCIDOAuth.enabled=true",
                "--set", "ORCIDOAuth.client_id=APP-1",
            ],
            [  # P1-1: string "false" for ORCIDOAuth.enabled rejected
                "--set-string", "ORCIDOAuth.enabled=false",
            ],
            [  # missing client_id
                "--set", "userApproval.enabled=true",
                "--set", "ORCIDOAuth.enabled=true",
            ],
            ["--set", "ORCIDOAuth.enabled=yes"],  # non-bool enabled
            [  # P1-3: nested secret map inside client_id (enabled)
                "--set", "userApproval.enabled=true",
                "--set", "ORCIDOAuth.enabled=true",
                "--set", "ORCIDOAuth.client_id.client_secret=LEAKED-NESTED",
            ],
            [  # P1-3: nested secret map inside client_id (even when disabled)
                "--set", "ORCIDOAuth.client_id.client_secret=LEAKED-NESTED",
            ],
            [  # P1-3: nested map inside token_url
                "--set", "userApproval.enabled=true",
                "--set", "ORCIDOAuth.enabled=true",
                "--set", "ORCIDOAuth.client_id=APP-1",
                "--set", "ORCIDOAuth.token_url.secret=LEAKED",
            ],
            [  # P1-3: nested map inside scope list
                "--set", "userApproval.enabled=true",
                "--set", "ORCIDOAuth.enabled=true",
                "--set", "ORCIDOAuth.client_id=APP-1",
                "--set", "ORCIDOAuth.scope[0].secret=LEAKED",
            ],
            [
                "--set", "userApproval.enabled=true",
                "--set", "ORCIDOAuth.enabled=true",
                "--set", "ORCIDOAuth.client_id=APP-1",
                "--set", "ORCIDOAuth.token_url=http://orcid.org/oauth/token",
            ],
            [
                "--set", "userApproval.enabled=true",
                "--set", "ORCIDOAuth.enabled=true",
                "--set", "ORCIDOAuth.client_id=APP-1",
                "--set", "ORCIDOAuth.scope[0]=/read-limited",
            ],
            ["--set", "orcidAdmins[0]=not-an-orcid"],
            ["--set", "orcidAdmins[0]=alice@example.edu"],
            ["--set", "orcidAdmins[0]=orcid_0000-0002-1825-009X"],  # invalid checksum (expected 7)
            ["--set", "orcidAdmins[0]=orcid_0000-0002-1825-0098"],  # invalid checksum (expected 7)
            ["--set", "orcidAdmins[0]=orcid_００００-０００２-１８２５-００９７"],  # Unicode digits
        ):
            res = subprocess.run(
                ["helm", "template", "apps", str(ROOT / "charts/apps"), *base_args, *bad_args],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, f"Expected failure for {bad_args}")
            self.assertNotIn("LEAKED-NESTED", res.stdout)


if __name__ == "__main__":
    unittest.main()

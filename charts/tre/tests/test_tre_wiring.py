"""How the platform charts connect the TRE: apps, jupyter, argo and monitoring."""
import copy
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml
from tre_render import SECRETS, render

ROOT = pathlib.Path(__file__).resolve().parents[3]
EXAMPLE = ROOT / "examples/omop-vre"
CLUSTER = [EXAMPLE / f"{name}.yaml" for name in ("config", "org", "server", "alerts")]


def helm(chart, *files, namespace="argo", values=None, check=True, directory=ROOT / "charts"):
    args = ["helm", "template", chart, str(directory / chart), "-n", namespace]
    for file in files:
        args += ["-f", str(file)]
    result = subprocess.run(
        [*args, "-f", "-"], input=yaml.safe_dump(values or {}), text=True, capture_output=True, check=False
    )
    if not check:
        return result
    if result.returncode:
        raise AssertionError(result.stderr)
    return [m for m in yaml.safe_load_all(result.stdout) if m]


def helm_apps_with_only(template, values):
    """The Application of one template. The others write the shared settings too, and Helm parses them all."""
    with tempfile.TemporaryDirectory() as scratch:
        chart = pathlib.Path(scratch) / "apps"
        (chart / "templates").mkdir(parents=True)
        for name in ("Chart.yaml", "templates/_app.tpl", f"templates/{template}"):
            shutil.copy(ROOT / "charts/apps" / name, chart / name)
        manifests = helm("apps", *CLUSTER, EXAMPLE / "tre.yaml", values=values, directory=pathlib.Path(scratch))
    [app] = [m for m in manifests if m["kind"] == "Application"]
    return app


def application(manifests, name):
    return next((m for m in manifests if m["kind"] == "Application" and m["metadata"]["name"] == name), None)


def chart_source(app):
    return next(s for s in app["spec"]["sources"] if s.get("path"))


class AppsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.off = helm("apps", *CLUSTER)
        cls.on = helm("apps", *CLUSTER, EXAMPLE / "tre.yaml")
        cls.tre = yaml.safe_load((EXAMPLE / "tre.yaml").read_text())

    def test_off_by_default(self):
        self.assertIsNone(application(self.off, "tre"))
        self.assertNotIn("treOAuth", chart_source(application(self.off, "jupyter"))["helm"]["values"])

    def test_the_tre_changes_no_other_application(self):
        def others(manifests):
            return [m for m in manifests if m["metadata"]["name"] not in ("tre", "jupyter", "apps")]

        self.assertEqual(others(self.on), others(self.off))

    def test_application(self):
        app = application(self.on, "tre")
        self.assertEqual(app["metadata"]["annotations"]["argocd.argoproj.io/sync-options"], "Prune=false")
        self.assertEqual(app["spec"]["project"], "workloads")
        self.assertEqual(app["spec"]["destination"]["namespace"], "tre")
        # The chart has both Namespaces, with their labels and protection.
        self.assertEqual(
            app["spec"]["syncPolicy"]["syncOptions"],
            ["PruneLast=true", "ApplyOutOfSyncOnly=true", "ServerSideApply=true"],
        )
        self.assertIn("CreateNamespace=true", application(self.on, "jupyter")["spec"]["syncPolicy"]["syncOptions"])
        source = chart_source(app)
        self.assertEqual(source["path"], "charts/tre")
        self.assertRegex(source["helm"]["valueFiles"][0], r"^\$config/.+/secrets/tre\.yaml$")

    def test_the_forwarded_values_render_the_chart(self):
        values = yaml.safe_load(chart_source(application(self.on, "tre"))["helm"]["values"])
        self.assertNotIn("secrets", values)
        manifests = render(values | {"secrets": SECRETS})
        ingress = next(m for m in manifests if m["kind"] == "Ingress")
        self.assertEqual(ingress["spec"]["rules"][0]["host"], "tre.example.org")
        claims = [m for m in manifests if m["kind"] == "PersistentVolumeClaim"]
        self.assertEqual({c["spec"]["storageClassName"] for c in claims}, {"encrypted"})
        config = next(m for m in manifests if m["kind"] == "ConfigMap" and m["metadata"]["name"] == "tre-hub")
        self.assertEqual(
            json.loads(config["data"]["config.json"])["identityProvider"]["authorizeUrl"],
            "https://omop-vre.example.org/hub/api/oauth2/authorize",
        )

    def test_every_operator_setting_reaches_the_chart(self):
        values = copy.deepcopy(self.tre)
        values["tre"] |= {
            "nodeSelector": {"pool": "tre"},
            "session": {"workspaceSize": "7Gi"},
            "hub": {"storage": "3Gi", "resources": {"requests": {"cpu": "250m"}}},
            "proxy": {"resources": {"requests": {"cpu": "125m"}}},
            "cull": {"timeout": 1800, "maxAge": 7200},
            "ingress": {"controllerNamespace": "edge"},
        }
        forwarded = yaml.safe_load(chart_source(application(helm("apps", *CLUSTER, values=values), "tre"))["helm"]["values"])
        manifests = render(forwarded | {"secrets": SECRETS})
        for name in ("hub", "proxy", "tre-gate", "tre-postgres"):
            workload = next(m for m in manifests if m["kind"] in ("Deployment", "StatefulSet") and m["metadata"]["name"] == name)
            self.assertEqual(workload["spec"]["template"]["spec"]["nodeSelector"], {"pool": "tre"}, name)
        text = yaml.safe_dump_all(manifests)
        for expected in ("7Gi", "3Gi", "250m", "125m", "namespace: edge"):
            self.assertIn(expected, text)

    def test_a_line_break_stays_inside_its_value(self):
        """charts/tre refuses it; here it must not become a value of its own."""
        text = "x\nuseExistingSecrets: true"
        changes = {
            "domain": text, "image": text, "storageClassName": text, "dataClassification": text, "allowedUsers": [text],
            "nodeSelector": {"pool": text}, "hub": {"storage": text}, "postgres": {"dataSize": text},
            "ingress": {"className": text, "controllerNamespace": text}, "tls": {"acmeServer": text},
            "identityProvider": {"loginService": text}, "session": {"workspaceSize": text},
        }  # fmt: skip
        manifests = helm("apps", *CLUSTER, values={"tre": self.tre["tre"] | changes})
        forwarded = yaml.safe_load(chart_source(application(manifests, "tre"))["helm"]["values"])
        self.assertIs(forwarded["useExistingSecrets"], False)
        self.assertEqual(forwarded["hubStorageSize"], text)
        for name in set(changes) - {"hub", "identityProvider"}:
            self.assertEqual(forwarded[name], changes[name], name)
        self.assertEqual(forwarded["identityProvider"]["loginService"], text)

    def test_no_other_line_break_of_yaml_leaves_the_values(self):
        """YAML 1.1 also ends a line at these. The comment hides what follows in the same line."""
        for character in "\x85\u2028\u2029":
            text = f"x{character}      valuesObject: #"
            changes = {
                "domain": text, "allowedUsers": [text], "nodeSelector": {"pool": text}, "cull": {"timeout": text},
                "hub": {"storage": text}, "postgres": {"dataSize": text}, "identityProvider": {"loginService": text},
                "session": {"workspaceSize": text}, "tls": {"acmeServer": text}, "ingress": {"className": text},
            }  # fmt: skip
            for name, value in changes.items():
                with self.subTest(character=character, name=name):
                    manifests = helm("apps", *CLUSTER, values={"tre": self.tre["tre"] | {name: value}})
                    source = chart_source(application(manifests, "tre"))["helm"]
                    self.assertEqual(set(source), {"valueFiles", "values"})

    def test_a_line_break_adds_no_field_to_the_application(self):
        """In the shared settings, each with a field that Argo CD would obey."""
        url, field = "https://git.example.org/x", "\n  name: extra"
        for changes in (
            {"configRepo": {"url": url + field}},
            {"configRepo": {"revision": "main" + field}},
            {"configRepo": {"clusterPath": "x" + field}},
            {"platform": {"repo": url + field}},
            {"platform": {"revision": "main" + field}},
            {"appProjects": {"tre": "workloads\n  revisionHistoryLimit: 9"}},
        ):
            with self.subTest(changes=changes):
                app = helm_apps_with_only("tre.yml", changes)
                [(section, setting)] = changes.items()
                [(key, value)] = setting.items()
                self.assertEqual(set(app["spec"]), {"project", "destination", "sources", "syncPolicy"})
                config, chart = app["spec"]["sources"]
                self.assertEqual(set(config), {"repoURL", "targetRevision", "ref"})
                self.assertEqual(set(chart), {"repoURL", "targetRevision", "path", "helm"})
                self.assertEqual(set(chart["helm"]), {"valueFiles", "values"})
                self.assertEqual(value, {
                    ("configRepo", "url"): config["repoURL"],
                    ("configRepo", "revision"): config["targetRevision"],
                    ("configRepo", "clusterPath"): chart["helm"]["valueFiles"][0][len("$config/"):-len("/secrets/tre.yaml")],
                    ("platform", "repo"): chart["repoURL"],
                    ("platform", "revision"): chart["targetRevision"],
                    ("appProjects", "tre"): app["spec"]["project"],
                }[section, key])  # fmt: skip

    def test_the_shared_template_writes_each_setting_on_one_line(self):
        """home-nfs has its source from _app.tpl itself."""
        text = "x\n    name: extra"
        app = helm_apps_with_only(
            "home-nfs.yml", {"platform": {"repo": text, "revision": text}, "appProjects": {"home-nfs": text}}
        )
        self.assertEqual(app["spec"]["project"], text)
        source = app["spec"]["source"]
        self.assertEqual((source["repoURL"], source["targetRevision"]), (text, text))
        self.assertNotIn("name", source)

    def test_the_two_flags_are_booleans(self):
        """Two different texts would pass as "exactly one", and carry lines into the Application."""
        for change, flag in (
            ({"useSecretsFile": "true", "useExistingSecrets": "false\n  secrets: {oauthClientId: x}"}, "useSecretsFile"),
            ({"useExistingSecrets": "false\n  secrets: {oauthClientId: x}"}, "useExistingSecrets"),
            ({"useExistingSecrets": "false\nreleaseName: x\nvaluesObject:"}, "useExistingSecrets"),
            ({"useSecretsFile": "false", "useExistingSecrets": "true\n  allowedUsers: [eve]"}, "useSecretsFile"),
            ({"useSecretsFile": "false", "useExistingSecrets": True}, "useSecretsFile"),
            ({"useExistingSecrets": 0}, "useExistingSecrets"),
        ):
            with self.subTest(change=change):
                result = helm("apps", *CLUSTER, values={"tre": self.tre["tre"] | change}, check=False)
                self.assertNotEqual(result.returncode, 0, "the Application rendered")
                self.assertIn(f"tre.{flag} must be true or false", result.stderr)

    def test_no_secret_in_an_application(self):
        self.assertNotRegex(yaml.safe_dump(application(self.on, "tre")), r"(?i)password|clientSecret|token:|cookie")
        for change, message in (
            ({"secrets": {"oauthClientSecret": "x"}}, "secrets do not belong"),
            ({"useExistingSecrets": True}, "exactly one of"),
            ({"useSecretsFile": False}, "exactly one of"),
        ):
            result = helm("apps", *CLUSTER, values={"tre": self.tre["tre"] | change}, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(message, result.stderr)

    def test_the_existing_hub_registers_the_client_with_consent(self):
        jupyter = yaml.safe_load(chart_source(application(self.on, "jupyter"))["helm"]["values"])
        self.assertEqual(jupyter["treOAuth"], {"enabled": True})
        self.assertEqual(
            jupyter["jupyterhub"]["custom"]["treOAuth"],
            {
                "enabled": True, "serviceName": "tre", "clientId": "service-tre", "oauthNoConfirm": False,
                "redirectUri": "https://tre.example.org/hub/oauth_callback",
            },
        )  # fmt: skip
        hub = jupyter["jupyterhub"]["hub"]
        self.assertEqual(
            hub["extraEnv"]["TRE_OAUTH_CLIENT_SECRET"],
            {"valueFrom": {"secretKeyRef": {"name": "tre-oauth-secret", "key": "client-secret", "optional": True}}},
        )

    def test_the_existing_hub_starts_with_and_without_the_secret(self):
        """Runs the snippet with charts/jupyter's own omop_oauth.py."""
        values = yaml.safe_load(chart_source(application(self.on, "jupyter"))["helm"]["values"])["jupyterhub"]
        script = f"""
import json, sys, types
sys.path.insert(0, {str(ROOT / "charts/jupyter/files")!r})
c = types.SimpleNamespace(JupyterHub=types.SimpleNamespace(services=[], load_roles=[]))
settings = {{"custom.treOAuth": {values["custom"]["treOAuth"]!r}}}
get_config = lambda key, default=None: settings.get(key, default)
exec({values["hub"]["extraConfig"]["tre-oauth"]!r})
print(json.dumps([service["oauth_client_id"] for service in c.JupyterHub.services]))
"""
        for secret, services in ((None, []), ("", []), (" \n", []), ("short", []), ("s" * 64, ["service-tre"])):
            environment = {} if secret is None else {"TRE_OAUTH_CLIENT_SECRET": secret}
            with self.subTest(secret=secret):
                result = subprocess.run(
                    [sys.executable, "-B", "-c", script], env=environment, text=True, capture_output=True, check=False
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), services)
                self.assertEqual("login to the TRE hub is OFF" in result.stderr, not services)

    def test_another_identity_provider_leaves_the_existing_hub_alone(self):
        values = copy.deepcopy(self.tre)
        del values["tre"]["jupyterhubAuth"]
        values["tre"]["identityProvider"] = {"authorizeUrl": "https://idp.example.org/authorize"}
        manifests = helm("apps", *CLUSTER, values=values)
        self.assertEqual(application(manifests, "jupyter"), application(self.off, "jupyter"))


class HubTest(unittest.TestCase):
    NAME = "hub-tre-oauth-ingress"

    def test_policy_admits_the_tre_hub_only(self):
        policies = {
            m["metadata"]["name"]: m
            for m in helm("jupyter", namespace="jupyter", values={"treOAuth": {"enabled": True}})
            if m["kind"] == "NetworkPolicy"
        }
        spec = policies[self.NAME]["spec"]
        self.assertEqual(spec["podSelector"]["matchLabels"]["component"], "hub")
        self.assertEqual(
            spec["ingress"],
            [{
                "from": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "tre"}},
                    "podSelector": {"matchLabels": {"app": "jupyterhub", "component": "hub"}},
                }],
                "ports": [{"protocol": "TCP", "port": 8081}],
            }],
        )  # fmt: skip

    def test_nothing_renders_by_default(self):
        text = yaml.safe_dump_all(helm("jupyter", namespace="jupyter"))
        self.assertIn("kind: NetworkPolicy", text)
        self.assertNotIn(self.NAME, text)
        self.assertNotIn("treOAuth", text)


class ArgoAndMonitoringTest(unittest.TestCase):
    def test_the_project_allows_both_namespaces(self):
        text = (ROOT / "charts/argo/templates/projects.yml").read_text()
        workloads = text[text.index("name: workloads"):]
        for namespace in ("tre", "tre-data"):
            self.assertIn(f"  - namespace: {namespace}\n    name: in-cluster\n", workloads)

    def test_alloy_drops_sessions_and_the_database(self):
        manifests = helm("monitoring", namespace="monitoring")
        config = next(m["data"]["config.alloy"] for m in manifests if "config.alloy" in m.get("data", {}))
        block = config[config.index('discovery.relabel "pods"'):]
        rule = block[block.index("rule {"):block.index("}")]
        self.assertIn('action = "drop"', rule)
        self.assertIn('["__meta_kubernetes_namespace", "__meta_kubernetes_pod_label_component"]', rule)
        expression = re.search(r'regex = "([^"]+)"', rule)[1]
        for labels, dropped in {
            "tre-data;": True, "tre-data;anything": True, "tre;singleuser-server": True,
            "tre;hub": False, "tre;": False, "jupyter;singleuser-server": False, "tre-database;": False,
        }.items():  # fmt: skip
            # Alloy anchors the expression at both ends.
            self.assertEqual(bool(re.fullmatch(expression, labels)), dropped, labels)
        # Every pod log goes through that block.
        for source in re.findall(r'loki\.source\.kubernetes "[^"]+" {(.*?)}', config, re.S):
            self.assertIn("discovery.relabel.pods.output", source)


if __name__ == "__main__":
    unittest.main()

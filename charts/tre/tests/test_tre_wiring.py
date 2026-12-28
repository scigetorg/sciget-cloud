"""How the platform charts connect the TRE: apps, jupyter, argo and monitoring."""
import copy
import itertools
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

import yaml
from tre_render import AIRLOCK_SECRETS, NO_NAMES, SECRETS, Quoted, render, told_of

# The least that the airlock needs, and the host that charts/apps adds.
REVIEWERS = {"enabled": True, "reviewers": ["researcher@example.org"]}
HOST = {"domain": "tre-airlock.example.org"}

ROOT = pathlib.Path(__file__).resolve().parents[3]
EXAMPLE = ROOT / "examples/omop-vre"
CLUSTER = [EXAMPLE / f"{name}.yaml" for name in ("config", "org", "server", "alerts")]


def helm(chart, *files, namespace="argo", values=None, check=True, directory=ROOT / "charts"):
    args = ["helm", "template", chart, str(directory / chart), "-n", namespace]
    for file in files:
        args += ["-f", str(file)]
    result = subprocess.run(
        [*args, "-f", "-"], input=yaml.dump(values or {}, Dumper=Quoted), text=True, capture_output=True, check=False
    )
    if not check:
        return result
    if result.returncode:
        raise AssertionError(result.stderr)
    return [m for m in yaml.safe_load_all(result.stdout) if m]


def helm_apps_with_only(template, values, check=True):
    """The Application of one template. The others write the shared settings too, and Helm parses them all.

    check=False switches off the check of the texts, to see what the template writes without it.
    """
    with tempfile.TemporaryDirectory() as scratch:
        chart = pathlib.Path(scratch) / "apps"
        (chart / "templates").mkdir(parents=True)
        for name in ("Chart.yaml", "templates/_app.tpl", f"templates/{template}"):
            text = (ROOT / "charts/apps" / name).read_text()
            if not check:
                start = '{{- define "TreCheckText" -}}'
                text = text.replace(start, start + '{{- end -}}{{- define "unused" -}}')
            (chart / name).write_text(text)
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
            return [m for m in manifests if m["metadata"]["name"] not in ("tre", "jupyter", "apps", "monitoring")]

        self.assertEqual(others(self.on), others(self.off))
        # The example TRE overlay also locks Grafana down to operators.
        off_strict = helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"]})
        self.assertEqual(application(self.on, "monitoring"), application(off_strict, "monitoring"))
        mon_values = chart_source(application(self.on, "monitoring"))["helm"]["values"]
        self.assertIn("role_attribute_strict: true", mon_values)
        self.assertIn("&& 'Admin' || ''", mon_values)
        self.assertNotIn("|| 'Viewer'", mon_values)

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

    def every_text(self, text):
        """The TRE values with `text` in each place that charts/tre gets, and what charts/tre must get."""
        resources = {"requests": {text: text}, "limits": {text: text}}
        sizes = {"dataSize": text, "tempSize": text, "auditSize": text}
        postgres = {"image": text, "resources": resources, "testFixture": False} | sizes
        session = {
            "nodeSelector": {text: text}, "workspaceSize": text, "gateway": {"resources": resources},
            "desktop": {"resources": resources}, "database": {"statementTimeout": text, "tempFileLimit": text},
        }  # fmt: skip
        provider = dict.fromkeys(("authorizeUrl", "tokenUrl", "userdataUrl", "usernameClaim", "loginService"), text)
        same = {
            **dict.fromkeys(("domain", "image", "storageClassName", "dataClassification"), text),
            # A name has no space and nothing outside ASCII.
            "allowedUsers": [re.sub("[^!-~]", "", text) or "x"], "nodeSelector": {text: text}, "session": session, "postgres": postgres,
            "identityProvider": provider | {"podLabels": {text: text}, "scope": [text]},
            "ingress": {"className": text, "controllerNamespace": text}, "tls": {"acmeServer": text},
        }  # fmt: skip
        pod = {"resources": resources, "nodeSelector": {text: text}}
        shared = {"global": {"domain": text}, "email": text, "network": {"cni": text}}
        values = shared | {"tre": {"enabled": True, "useSecretsFile": True, "hub": pod | {"storage": text}, "proxy": pod} | same}
        return values, same | {
            "existingHubHost": text, "email": text, "cni": text, "hubStorageSize": text, "useExistingSecrets": False,
            "jupyterhub": {"hub": pod, "proxy": {"chp": pod}},
        }  # fmt: skip

    def test_every_text_arrives_unchanged(self):
        for text in (
            "x", " x ", "yes", "null", "~", "0x10", "1e3", "010", "- x", "? x", "x: y #z", "#", "!x", "&x", "*x", "|", ">-", "%x", "@x",
            "'x'", '"x"', "x\\ny", "{{ x }}", "$x", "[x", "ü \U0001f600", "\u00a0x", "\ufeffx", "\u200b", "x " * 200,
        ):  # fmt: skip
            with self.subTest(text=text):
                values, expected = self.every_text(text)
                app = helm_apps_with_only("tre.yml", values)
                self.assertEqual(yaml.safe_load(chart_source(app)["helm"]["values"]), expected)

    def test_a_control_character_is_refused_in_every_place(self):
        """YAML changes some of them: U+0085 arrives as a space, and charts/tre would check another text."""
        def places(node, path=()):
            for key, value in node.items():
                yield (*path, key), None
                if isinstance(value, dict):
                    yield from places(value, (*path, key))
                elif value in ("x", ["x"]):
                    yield (*path, key), ["bad"] if value == ["x"] else "bad"

        def with_text(node, path, replace, text):
            """`text` as the value at `path`, or as its key."""
            key, *rest = path
            if rest:
                return node | {key: with_text(node[key], rest, replace, text)}
            if replace is None:
                return {k: v for k, v in node.items() if k != key} | {text: node[key]}
            return node | {key: [text] if replace == ["bad"] else text}

        values, _ = self.every_text("x")
        cases = [case for case in places(values) if case[1] or case[0][-1] == "x"]
        self.assertGreater(len(cases), 40)
        characters = "\x85\n\u2028\u2029\x00\x1b\x7f\x9f\r\t"
        cases = [(*case, characters[number % len(characters)]) for number, case in enumerate(cases)]
        cases += [(("tre", "allowedUsers"), ["bad"], character) for character in characters]
        for path, replace, character in cases:
            with self.subTest(path=path, key=replace is None, character=character):
                changed = with_text(values, path, replace, f"a{character}b")
                with self.assertRaisesRegex(AssertionError, "has a line break, another control character or a code point"):
                    helm_apps_with_only("tre.yml", changed)

    def test_no_line_break_leaves_the_values_without_that_check(self):
        """The comment hides what follows in the same line."""
        for character in "\n\x85\u2028\u2029":
            with self.subTest(character=character):
                values, expected = self.every_text(f"x{character}      valuesObject: #")
                source = chart_source(helm_apps_with_only("tre.yml", values, check=False))["helm"]
                self.assertEqual(set(source), {"valueFiles", "values"})
                self.assertEqual(set(yaml.safe_load(source["values"])), set(expected))

    def test_a_line_break_adds_no_field_to_the_application(self):
        """In the shared settings, each with a field that Argo CD would obey. With and without the check."""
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
                with self.assertRaisesRegex(AssertionError, "has a line break"):
                    helm_apps_with_only("tre.yml", changes)
                app = helm_apps_with_only("tre.yml", changes, check=False)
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

    def refused(self, change, message):
        with self.subTest(change=change):
            result = helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": self.tre["tre"] | change}, check=False)
            self.assertNotEqual(result.returncode, 0, "the Application rendered")
            self.assertIn(message, result.stderr)

    def test_every_switch_is_a_boolean(self):
        """The text "false" counts as true. The other text can carry lines into the Application."""
        for change, switch in (
            ({"useSecretsFile": "true", "useExistingSecrets": "false\n  secrets: {oauthClientId: x}"}, "useExistingSecrets"),
            ({"useSecretsFile": "false", "useExistingSecrets": "true\n  allowedUsers: [eve]"}, "useExistingSecrets"),
            ({"useExistingSecrets": "false\nreleaseName: x\nvaluesObject:"}, "useExistingSecrets"),
            ({"useSecretsFile": "false", "useExistingSecrets": True}, "useSecretsFile"),
            ({"useExistingSecrets": 0}, "useExistingSecrets"),
            ({"enabled": "false"}, "enabled"), ({"enabled": "true"}, "enabled"), ({"enabled": 1}, "enabled"),
            # jupyter.yml reads this one as well.
            ({"jupyterhubAuth": {"enabled": "false"}}, "jupyterhubAuth.enabled"),
            ({"enabled": False, "jupyterhubAuth": {"enabled": "false"}}, "jupyterhubAuth.enabled"),
            ({"postgres": {"testFixture": "false"}}, "postgres.testFixture"),
            ({"airlock": {"enabled": "false"}}, "airlock.enabled"),
        ):  # fmt: skip
            self.refused(change, f"tre.{switch} must be true or false")

    def test_a_switch_that_is_off_or_missing_is_off(self):
        for off in ({"enabled": False}, {"enabled": None}):
            manifests = helm("apps", *CLUSTER, values={"tre": self.tre["tre"] | off})
            self.assertIsNone(application(manifests, "tre"))
            self.assertEqual(application(manifests, "jupyter"), application(self.off, "jupyter"))
        for off in ({}, {"enabled": False}, {"enabled": None}, None):
            manifests = helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": self.tre["tre"] | {"jupyterhubAuth": off}})
            forwarded = yaml.safe_load(chart_source(application(manifests, "tre"))["helm"]["values"])
            self.assertNotIn("identityProvider", forwarded)
            self.assertEqual(application(manifests, "jupyter"), application(self.off, "jupyter"))

    def test_a_wrong_type_does_not_count_as_missing(self):
        """The chart would then use its default in silence."""
        for name in ("hub", "proxy", "identityProvider", "jupyterhubAuth", "session", "postgres", "ingress", "tls", "cull", "nodeSelector", "airlock"):
            for value in (False, "", 0, [], "x"):
                self.refused({name: value}, f"tre.{name} must be a map")
        for name in ("domain", "image", "storageClassName", "dataClassification"):
            for value in (False, 0, [], {}):
                self.refused({name: value}, f"tre.{name} must be a string")
        for value in (False, "", 0, {}):
            self.refused({"allowedUsers": value}, "tre.allowedUsers must be a slice")
        for pod in ("hub", "proxy"):
            self.refused({pod: {"nodeSelector": False}}, f"tre.{pod}.nodeSelector must be a map")
        self.refused({"hub": {"storage": 0}}, "tre.hub.storage must be a string")
        self.refused({"identityProvider": {"authorizeUrl": False}}, "tre.identityProvider.authorizeUrl must be a string")

    def test_the_airlock_is_forwarded(self):
        self.assertNotIn("airlock", yaml.safe_load(chart_source(application(self.on, "tre"))["helm"]["values"]))
        for enabled in (True, False):
            app = application(helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": self.tre["tre"] | {"airlock": REVIEWERS | {"enabled": enabled}}}), "tre")
            values = yaml.safe_load(chart_source(app)["helm"]["values"])
            self.assertEqual(values["airlock"], REVIEWERS | {"enabled": enabled} | (HOST if enabled else {}))
            quotas = [m for m in render(values | {"secrets": SECRETS | AIRLOCK_SECRETS}) if m["kind"] == "ResourceQuota"]
            self.assertEqual(len(quotas), int(enabled))

    def test_the_sizes_of_the_airlock_are_forwarded(self):
        airlock = {"enabled": True, "dataSize": "30Gi", "backupSize": "120Gi"}
        app = application(helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": self.tre["tre"] | {"airlock": airlock}}), "tre")
        self.assertEqual(yaml.safe_load(chart_source(app)["helm"]["values"])["airlock"], airlock | HOST)
        for name in ("dataSize", "backupSize"):
            for value in (30, False, {}, []):
                self.refused({"airlock": {"enabled": True, name: value}}, f"tre.airlock.{name} must be a string")

    def test_the_drain_of_the_airlock_is_forwarded(self):
        for drain in (True, False):
            app = application(helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": self.tre["tre"] | {"airlock": {"enabled": True, "drain": drain}}}), "tre")
            self.assertEqual(yaml.safe_load(chart_source(app)["helm"]["values"])["airlock"], {"enabled": True, "drain": drain} | HOST)
        for value in ("true", 1, {}):
            self.refused({"airlock": {"enabled": True, "drain": value}}, "tre.airlock.drain must be true or false")

    def forwarded(self, run):
        """What the Application says of the airlock, and the deadline and the resources of a run that charts/tre makes of that."""
        app = application(helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": self.tre["tre"] | {"airlock": REVIEWERS | {"run": run}}}), "tre")
        values = yaml.safe_load(chart_source(app)["helm"]["values"])
        [pod] = [m["template"]["spec"] for m in render(values | {"secrets": SECRETS | AIRLOCK_SECRETS}) if m["kind"] == "PodTemplate"]
        return values["airlock"], pod["activeDeadlineSeconds"], pod["initContainers"][0]["resources"]

    def test_the_limits_of_a_run_are_forwarded(self):
        run = {"maxSeconds": 600, "resources": {"requests": {"cpu": 1}, "limits": {"cpu": "2", "memory": "4Gi", "ephemeral-storage": "3Gi"}}}
        self.assertEqual(self.forwarded(run), (REVIEWERS | HOST | {"run": run}, 600, {
            "requests": {"cpu": 1, "memory": "4Gi", "ephemeral-storage": "3Gi"}, "limits": {"cpu": "2", "memory": "4Gi", "ephemeral-storage": "3Gi"}}))  # fmt: skip
        for run, message in (
            ("x", "tre.airlock.run must be a map"), ({"resources": []}, "tre.airlock.run.resources must be a map"),
            ({"resources": {"limits": 1}}, "tre.airlock.run.resources.limits must be a map"), ({"resources": {"requests": False}}, "tre.airlock.run.resources.requests must be a map"),
            ({"secrets": "x"}, "tre.airlock.run has keys that charts/tre does not know: secrets"),
            ({"resources": {"claims": []}}, "tre.airlock.run.resources has keys that charts/tre does not know: claims"),
            ({"resources": {"requests": {"x": 1}}}, "tre.airlock.run.resources.requests has keys that charts/tre does not know: x"),
            ({"resources": {"limits": {"example.org/x": 1}}}, "tre.airlock.run.resources.limits has keys that charts/tre does not know: example.org/x"),
        ):  # fmt: skip
            self.refused({"airlock": {"enabled": True, "run": run}}, message)

    def test_a_limit_of_a_run_that_is_no_number_or_quantity_stays_out(self):
        """charts/tre refuses it as well, but then the Application has it, with what somebody put there by mistake."""
        wrong = ({"password": "PLAINTEXT"}, {"a": {"b": ["PLAINTEXT"]}}, ["PLAINTEXT"], [{"password": "PLAINTEXT"}], {}, [], "PLAINTEXT", "", True, False, 0, -1)
        quantities = {"cpu": ("1Gi", "0.0", "1e3", "1\n", " 1", "PLAINTEXT 1", 0.5, "1.0", "1.0000000000000001", 1000000, "1000000m"),
                      "memory": (4, "4", "4gi", "500m", "0Gi", "4Gi\n", "4G", "1Ti", "16777216.000000001G", "1000000Mi"), "ephemeral-storage": (4, "4Ki", "+4Gi", "1.5Gi", "1e9", 1073741824)}
        cases = [({"maxSeconds": value}, "maxSeconds must be a whole number from 60 to 14400") for value in (*wrong, "600", 59, 14401, 600.5, 1e9)]
        cases += [({"resources": {part: {name: value}}}, f"resources.{part}.{name} must be {'whole cores or millicores, such as 2 or 500m' if name == 'cpu' else 'a whole number of Mi or Gi, such as 512Mi or 4Gi'}, with at most 6 digits")
                  for part in ("requests", "limits") for name, more in quantities.items() for value in (*wrong, *more)]  # fmt: skip

        def check(case):
            (run, message), (tre, airlock) = case
            result = helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": self.tre["tre"] | {"enabled": tre, "airlock": {"enabled": airlock, "run": run}}}, check=False)
            return case, result.returncode != 0 and f"tre.airlock.run.{message}" in result.stderr and "PLAINTEXT" not in result.stdout + result.stderr

        # The switches do not matter. Each is off with some of the values.
        switches = itertools.cycle([(True, True), (True, False), (False, True)])
        with ThreadPoolExecutor() as pool:
            self.assertEqual([case for case, refused in pool.map(check, zip(cases, switches)) if not refused], [])
        # The largest, and both units.
        run = {"maxSeconds": 14400, "resources": {"requests": {"cpu": "999999m", "memory": "999999Mi"}, "limits": {"cpu": 999999, "memory": "999999Gi", "ephemeral-storage": "1Mi"}}}
        self.assertEqual(self.forwarded(run)[:2], (REVIEWERS | HOST | {"run": run}, 14400))

    def test_an_entry_that_is_no_name_stays_out(self):
        """charts/tre refuses it as well, but then the Application has it, with what somebody put there by mistake."""
        def refused(case):
            name, (_, value), switches = case
            lists = {"allowedUsers": ["bob"], "airlock.reviewers": ["bob"], name: ["bob", value]}
            values = self.tre["tre"] | switches | {"allowedUsers": lists["allowedUsers"], "airlock": switches["airlock"] | {"reviewers": lists["airlock.reviewers"]}}
            return helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": values}, check=False)

        cases = list(itertools.product(("allowedUsers", "airlock.reviewers"), NO_NAMES.items(), (
            {"airlock": {"enabled": True}}, {"airlock": {"enabled": False}}, {"enabled": False, "airlock": {}}, {"enabled": False, "airlock": {"enabled": True}})))  # fmt: skip
        with ThreadPoolExecutor(4) as pool:
            for (name, (what, _), switches), result in zip(cases, pool.map(refused, cases), strict=True):
                with self.subTest(name=name, what=what, switches=switches):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertRegex(result.stderr, rf"tre: tre\.{name} entry 2 (must be a name|has )")
                    self.assertEqual(told_of(result.stdout + result.stderr), [])

    def test_a_null_in_a_run(self):
        """With one Helm drops the default of charts/tre, which then has nothing to go by. Only a request has the limit in its place."""
        for run, path in (
            (None, "run"), ({"maxSeconds": None}, "run.maxSeconds"), ({"resources": None}, "run.resources"), ({"resources": {"limits": None}}, "run.resources.limits"),
            *(({"resources": {"limits": {name: None}}}, f"run.resources.limits.{name}") for name in ("cpu", "memory", "ephemeral-storage")),
        ):  # fmt: skip
            for switches in ({"airlock": {"enabled": True, "run": run}}, {"airlock": {"enabled": False, "run": run}}, {"enabled": False, "airlock": {"run": run}}):
                self.refused(switches, f"tre.airlock.{path} must not be null. Leave it out for the default of charts/tre")
        limits = {"cpu": "4", "memory": "16Gi", "ephemeral-storage": "10Gi"}
        for run, requests in (
            ({}, limits | {"cpu": "1", "memory": "4Gi"}), ({"resources": {}}, limits | {"cpu": "1", "memory": "4Gi"}),
            ({"resources": {"requests": None}}, limits), ({"resources": {"requests": {"memory": None}}}, limits | {"cpu": "1"}), ({"resources": {"requests": {"cpu": None}}}, limits | {"memory": "4Gi"}),
            # charts/tre has no default for this one, so Helm keeps the null and the guard meets it.
            ({"resources": {"requests": {"ephemeral-storage": None}}}, limits | {"cpu": "1", "memory": "4Gi"}),
        ):  # fmt: skip
            with self.subTest(run=run):
                self.assertEqual(self.forwarded(run), (REVIEWERS | HOST | {"run": run}, 3600, {"requests": requests, "limits": limits}))

    def test_the_host_of_the_page_is_a_sibling_of_the_hub(self):
        for tre, airlock, host in (
            ({}, {}, "tre-airlock.example.org"), ({"domain": "tre.lab.example"}, {}, "tre-airlock.lab.example"), ({"domain": "tre.lab.example"}, {"domain": ""}, "tre-airlock.lab.example"),
            ({"domain": "tre.lab.example"}, {"domain": "review.lab.example"}, "review.lab.example"),
        ):  # fmt: skip
            with self.subTest(tre=tre, airlock=airlock):
                app = application(helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": self.tre["tre"] | tre | {"airlock": REVIEWERS | airlock}}), "tre")
                values = yaml.safe_load(chart_source(app)["helm"]["values"])
                self.assertEqual(values["airlock"], REVIEWERS | {"domain": host})
                [ingress] = [m for m in render(values | {"secrets": SECRETS | AIRLOCK_SECRETS}) if m["kind"] == "Ingress" and m["metadata"]["namespace"] == "tre-airlock"]
                self.assertEqual([rule["host"] for rule in ingress["spec"]["rules"]], [host])
        for name, value, message in (
            ("domain", 1, "tre.airlock.domain must be a string"), ("domain", [], "tre.airlock.domain must be a string"),
            ("reviewers", "alice", "tre.airlock.reviewers must be a slice"), ("reviewers", {}, "tre.airlock.reviewers must be a slice"),
        ):  # fmt: skip
            self.refused({"airlock": {"enabled": True, name: value}}, message)

    def test_the_airlock_takes_no_other_name(self):
        for tre in (True, False):
            for enabled in (True, False):
                for name in ("host", "agent", "secrets", "airlockApiToken"):
                    self.refused({"enabled": tre, "airlock": {"enabled": enabled, name: "x"}},
                                 f"tre.airlock has keys that charts/tre does not know: {name}")  # fmt: skip

    def test_no_secret_in_an_application(self):
        self.assertNotRegex(yaml.safe_dump(application(self.on, "tre")), r"(?i)password|clientSecret|token:|cookie")
        for change, message in (
            ({"secrets": {"oauthClientSecret": "x"}}, "secrets do not belong"),
            ({"useExistingSecrets": True}, "exactly one of"),
            ({"useSecretsFile": False}, "exactly one of"),
        ):
            result = helm("apps", *CLUSTER, values={"monitoring": self.tre["monitoring"], "tre": self.tre["tre"] | change}, check=False)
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

    def test_shared_log_store_must_be_operator_only_when_tre_is_enabled(self):
        """Host journal and auditd logs still reach Loki unfiltered (docs/tre-hub.md)."""
        for monitoring, message in (
            ({}, "monitoring.strictRoleMapping must be true"),
            ({"strictRoleMapping": False}, "monitoring.strictRoleMapping must be true"),
            ({"strictRoleMapping": None}, "monitoring.strictRoleMapping must be true"),
            ({"strictRoleMapping": "true"}, "tre: monitoring.strictRoleMapping must be true or false"),
            ({"strictRoleMapping": "false"}, "tre: monitoring.strictRoleMapping must be true or false"),
            ({"strictRoleMapping": 1}, "tre: monitoring.strictRoleMapping must be true or false"),
            ({"strictRoleMapping": True, "networkPolicy": None}, "monitoring.networkPolicy must not be null"),
            ({"strictRoleMapping": True, "networkPolicy": {"enabled": False}}, "monitoring.networkPolicy.enabled must not be false"),
            ({"strictRoleMapping": True, "networkPolicy": {"enabled": None}}, "monitoring.networkPolicy.enabled must not be false"),
            ({"strictRoleMapping": True, "networkPolicy": {"enabled": "false"}}, "tre: monitoring.networkPolicy.enabled must be true or false"),
        ):
            with self.subTest(monitoring=monitoring):
                result = helm("apps", *CLUSTER, values={"tre": self.tre["tre"], "monitoring": monitoring}, check=False)
                self.assertNotEqual(result.returncode, 0, "the Application rendered")
                self.assertIn(message, result.stderr)

        # GrafanaAdmins must be a list of non-empty strings (not a scalar string, null, or invalid entries).
        for admins, message in (
            ("example-admin", "tre: GrafanaAdmins must be a slice"),
            (None, "tre: GrafanaAdmins must be set to a list of non-empty strings"),
            ([123], "tre: GrafanaAdmins must contain only non-empty strings"),
            ([None], "tre: GrafanaAdmins must contain only non-empty strings"),
            ([""], "tre: GrafanaAdmins must contain only non-empty strings"),
            (["   "], "tre: GrafanaAdmins must contain only non-empty strings"),
            ([{}], "tre: GrafanaAdmins must contain only non-empty strings"),
        ):
            with self.subTest(GrafanaAdmins=admins):
                result = helm("apps", *CLUSTER, EXAMPLE / "tre.yaml", values={"GrafanaAdmins": admins}, check=False)
                self.assertNotEqual(result.returncode, 0, "the Application rendered")
                self.assertIn(message, result.stderr)

        # An empty list is valid and fails closed (no user gets Admin).
        manifests = helm("apps", *CLUSTER, EXAMPLE / "tre.yaml", values={"GrafanaAdmins": []})
        self.assertIn("contains(`[]`, login) && 'Admin' || ''", chart_source(application(manifests, "monitoring"))["helm"]["values"])

        # Without security.logging, no monitoring Application is rendered.
        manifests = helm("apps", *CLUSTER, values={"tre": self.tre["tre"], "security": {"logging": False}})
        self.assertIsNotNone(application(manifests, "tre"))
        self.assertIsNone(application(manifests, "monitoring"))

        # GrafanaGH cannot override or shadow strict role mapping, skip_org_role_sync, or org_mapping.
        manifests = helm(
            "apps",
            *CLUSTER,
            EXAMPLE / "tre.yaml",
            values={
                "GrafanaGH": {
                    "role_attribute_strict": False,
                    "role_attribute_path": "'Viewer'",
                    "skip_org_role_sync": True,
                    "org_mapping": "*:1:Viewer",
                }
            },
        )
        mon_values = chart_source(application(manifests, "monitoring"))["helm"]["values"]
        mon_ini = yaml.safe_load(mon_values)["kube-prometheus-stack"]["grafana"]["grafana.ini"]
        self.assertIs(mon_ini["auth"]["disable_login_form"], True)
        self.assertIs(mon_ini["auth.basic"]["enabled"], False)
        self.assertIn("role_attribute_strict: true", mon_values)
        self.assertIn("skip_org_role_sync: false", mon_values)
        self.assertIn('org_mapping: ""', mon_values)
        self.assertNotIn("role_attribute_strict: false", mon_values)
        self.assertNotIn("skip_org_role_sync: true", mon_values)
        self.assertNotIn("*:1:Viewer", mon_values)
        self.assertNotIn("'Viewer'", mon_values)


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


def workloads_project():
    projects = helm("argo", values={"projects": {"enabled": True, "platformRepo": "https://git.example.org/p", "configRepo": "https://git.example.org/c"}})
    [workloads] = [m for m in projects if m["kind"] == "AppProject" and m["metadata"]["name"] == "workloads"]
    return workloads


class ArgoAndMonitoringTest(unittest.TestCase):
    def test_the_project_allows_the_namespaces(self):
        destinations = workloads_project()["spec"]["destinations"]
        for namespace in ("tre", "tre-data", "tre-airlock", "tre-run"):
            self.assertIn({"namespace": namespace, "name": "in-cluster"}, destinations)

    def test_the_project_allows_the_admission_policies_of_the_airlock(self):
        allowed = [kind["kind"] for kind in workloads_project()["spec"]["clusterResourceWhitelist"] if kind["group"] == "admissionregistration.k8s.io"]
        self.assertLessEqual({"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}, set(allowed))
        self.assertNotIn("*", allowed)

    def test_alloy_drops_sessions_the_database_and_the_airlock(self):
        manifests = helm("monitoring", namespace="monitoring")
        config = next(m["data"]["config.alloy"] for m in manifests if "config.alloy" in m.get("data", {}))
        block = config[config.index('discovery.relabel "pods"'):]
        rule = block[block.index("rule {"):block.index("}")]
        self.assertIn('action = "drop"', rule)
        self.assertIn('["__meta_kubernetes_namespace", "__meta_kubernetes_pod_label_component"]', rule)
        expression = re.search(r'regex = "([^"]+)"', rule)[1]
        for labels, dropped in {
            "tre-data;": True, "tre-data;anything": True, "tre;singleuser-server": True,
            "tre-airlock;": True, "tre-airlock;x": True, "tre-run;": True, "tre-run;singleuser-server": True,
            "tre-airlocks;": False, "tre-runner;": False, "x-tre-run;": False,
            "tre;hub": False, "tre;": False, "jupyter;singleuser-server": False, "tre-database;": False,
        }.items():  # fmt: skip
            # Alloy anchors the expression at both ends.
            self.assertEqual(bool(re.fullmatch(expression, labels)), dropped, labels)
        # Every pod log goes through that block.
        for source in re.findall(r'loki\.source\.kubernetes "[^"]+" {(.*?)}', config, re.S):
            self.assertIn("discovery.relabel.pods.output", source)

    def test_alloy_drops_the_events_of_all_four_namespaces(self):
        """What the TRE's pods log stays out, and so does what Kubernetes says about them."""
        manifests = helm("monitoring", namespace="monitoring")
        config = next(m["data"]["config.alloy"] for m in manifests if "config.alloy" in m.get("data", {}))
        # A rule in a comment is no rule.
        config = re.sub(r"(?m)^\s*//.*$", "", config)
        block = config[config.index('loki.relabel "kubernetes"'):]
        rule = block[block.index("rule {"):block.index("}")]
        self.assertIn('action = "drop"', rule)
        self.assertIn('source_labels = ["namespace"]', rule)
        expression = re.search(r'regex = "([^"]+)"', rule)[1]
        for namespace, dropped in {
            "tre": True, "tre-data": True, "tre-airlock": True, "tre-run": True,
            "tre-airlock2": False, "tre-runner": False,
            "jupyter": False, "tre-other": False, "tre-database": False, "tre-data2": False, "": False,
        }.items():  # fmt: skip
            self.assertEqual(bool(re.fullmatch(expression, namespace)), dropped, namespace)
        # Every event goes through that block, and nowhere else.
        sources = re.findall(r'loki\.source\.kubernetes_events\s+"[^"]+"\s*{(.*?)}', config, re.S)
        self.assertTrue(sources)
        for source in sources:
            self.assertEqual(re.findall(r"forward_to\s*=\s*\[(.*?)\]", source), ["loki.relabel.kubernetes.receiver"])


if __name__ == "__main__":
    unittest.main()

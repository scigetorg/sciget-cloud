"""Whatever an operator writes arrives as it is, or the render fails.

Random values, from a fixed seed, in every place that charts/apps/templates/tre.yml
and charts/tre read. Run it with another Helm by putting that one first in PATH.
"""
import base64
import collections
import json
import pathlib
import random
import re
import subprocess
import tempfile
import unittest
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

import yaml
from test_tre_wiring import ROOT, chart_source, helm
from tre_render import AIRLOCK_SECRETS, CHART, SECRETS, VALID_VALUES, Quoted, helm_template

APPS = ROOT / "charts/apps"
TEMPLATE = (APPS / "templates/tre.yml").read_text()

# What the reviews found, and what else YAML, Helm, Go or sprig reads as more than text.
REFUSED_TEXTS = [
    "a<no value>lice", "<no value>", "connection<no value>Limit", "\ufffe", "x\uffff", "\ufdd0", "\U0001fffe", "\U0010ffff", "\ufffd",
    "x\x85y", "x\u2028y", "x\u2029y", "x\ny", "x\ry", "x\ty", "\x00", "\x1b", "\x7f", "\x9f", "x\n---\nkind: ConfigMap", "x\x85      valuesObject: #",
]  # fmt: skip
ODD_TEXTS = [
    "", " ", " x ", "<<", "~", "null", "Null", "true", "false", "yes", "no", "on", "y", "=", "1", "0", "-1", "010", "0x10", "0b1", "1e3", "1_000", "1:30", ".5", ".inf",
    ".nan", "2020-01-01", "- x", "? x", "x: y #z", "#", "!x", "!!binary aGk=", "&x", "*x", "|", ">-", "%YAML 1.1", "@x", "`x`", "'x'", '"x"', "''", "x\\ny", "\\u0085", "\\x85",
    "\\", "{{ .Values }}", "{{ fail \"x\" }}", "{{/*", "$x", "${ARGOCD_APP_NAME}", "$ARGOCD_APP_NAME", "[x", "{x", "---", "...", "x,y", "a.b", "a/b", "<nil>", "map[x:y]", "%!s(<nil>)", "%s",
    "Lab,type:str]", "mac", "mac,type:str]", "2026-02-30", "1.5e+999", "<no  value>", "< no value>", "no value", "&lt;no value&gt;", "\\u003cno value\\u003e", "ü", "\u00e4", "a\u0308", "\U0001f600", "\u00a0x", "\ufeffx", "\u200b", "\u202ex", "\u3000",
    "\U000e0001", "x" * 5000, "x " * 2000,
]  # fmt: skip


# The peers in other namespaces that the hub's policy always has: Postgres and the cluster's DNS.
FIXED_PEERS = (
    {"k8s:io.kubernetes.pod.namespace": "tre-data", "app": "tre-postgres"},
    {"k8s:io.kubernetes.pod.namespace": "kube-system", "k8s-app": "kube-dns"},
)

class Generator(random.Random):
    def text(self):
        kind = self.random()
        if kind < 0.6:
            return self.choice(ODD_TEXTS)
        if kind < 0.7:
            return self.choice(REFUSED_TEXTS)
        ranges = [(0x20, 0x7E), (0xA0, 0x24F), (0x2000, 0x206F), (0x4E00, 0x4EFF), (0xE000, 0xE0FF), (0xFE00, 0xFFFC), (0x10000, 0x1FFFD)]
        if kind > 0.95:
            ranges.append((0x00, 0xFF))
        return "".join(chr(self.randint(*self.choice(ranges))) for _ in range(self.randint(1, 12)))

    def key(self):
        # YAML allows 1024 characters for a key in one line.
        return self.text()[:200]

    def number(self):
        return self.choice([
            0, 1, -1, 5, 512, 1073741824, 2**53 - 1, 2**53, 2**53 + 1, -(2**53), 2**63, 2**64 + 1, 10**21, 10**30, 0.1, 0.5, -0.0, 1.0, 1e-9, 1e21, 1e300,
            0.1 + 0.2, self.randint(-(10**6), 10**6), self.random(),
        ])  # fmt: skip

    def value(self, depth=3):
        kind = self.random()
        if kind < 0.45 or not depth:
            return self.text()
        if kind < 0.6:
            return self.number()
        if kind < 0.75:
            return self.choice([None, True, False, [], {}])
        if kind < 0.85:
            return [self.value(depth - 1) for _ in range(self.randint(0, 3))]
        return {self.key(): self.value(depth - 1) for _ in range(self.randint(0, 3))}

    def like(self, value):
        """Another value of the same kind."""
        if isinstance(value, bool):
            return self.random() < 0.5
        if isinstance(value, str):
            return self.text()
        if isinstance(value, list):
            return [self.text() for _ in range(self.randint(0, 3))]
        if isinstance(value, dict):
            return {self.key(): self.text() for _ in range(self.randint(0, 3))}
        return self.number()

    def change(self, node):
        """Changes `node`, a map, in one place."""
        path = self.choice(list(paths(node)))
        *parents, leaf = path
        for key in parents:
            node = node[key]
        kind = self.random()
        if kind < 0.6:
            node[leaf] = self.like(node[leaf])
        elif kind < 0.75:
            node[leaf] = self.value()
        elif kind < 0.85:
            node[self.key()] = node.pop(leaf)
        else:
            target = node[leaf] if isinstance(node[leaf], dict) else node
            target[self.key()] = self.value()


def fresh(values):
    """A copy in which no two places are the same object, so that a change is in one place only."""
    return json.loads(json.dumps(values))


def paths(node, path=()):
    for key, value in node.items():
        yield (*path, key)
        if isinstance(value, dict):
            yield from paths(value, (*path, key))


def exact(value, rounded=False):
    """Text that differs when two values do. JSON has one kind of number, and Python takes True for 1."""
    def plain(node):
        if isinstance(node, dict):
            return {key: plain(item) for key, item in node.items()}
        if isinstance(node, (list, tuple)):
            return [plain(item) for item in node]
        if rounded and isinstance(node, int) and not isinstance(node, bool):
            node = float(node)
        if isinstance(node, float) and node.is_integer():
            return int(node)
        return node

    return json.dumps(plain(value), sort_keys=True)


def same(found, wanted):
    """A null that the operator wrote may be there or not. Any other null is a difference."""
    if isinstance(found, dict) and isinstance(wanted, dict):
        return all(
            same(found[key], wanted[key]) if key in found and key in wanted else wanted.get(key, found) is None
            for key in {*found, *wanted}
        )
    return exact(found) == exact(wanted)


# Every setting that tre.yml reads.
QUANTITIES = {"requests": {"cpu": "1", "memory": "1Gi"}, "limits": {"cpu": 2, "memory": 1073741824, "example.org/x": 0.5}}
POD = {"resources": QUANTITIES, "nodeSelector": {"pool": "x"}}
SETTINGS = {
    "global": {"domain": "hub.example.org"}, "email": "ops@example.org", "network": {"cni": "cilium"},
    "repo": {"url": "https://git.example.org/platform", "branch": "main"},
    "platform": {"repo": "https://git.example.org/fork", "revision": "v1"},
    "configRepo": {"url": "https://git.example.org/fleet", "revision": "live", "clusterPath": "clusters/x"},
    "appProjects": {"tre": "research", "workloads": "workloads"}, "autoSync": True, "appAutoSync": {"tre": False},
    "security": {"logging": True}, "GrafanaAdmins": ["example-admin"],
    "monitoring": {"strictRoleMapping": True, "networkPolicy": {"enabled": True}},
    "tre": {
        "enabled": True, "useSecretsFile": True, "useExistingSecrets": False, "jupyterhubAuth": {"enabled": True},
        "domain": "tre.example.org", "allowedUsers": ["alice", "mac"], "image": "x@sha256:1", "storageClassName": "encrypted",
        "dataClassification": "synthetic", "nodeSelector": {"pool": "tre"}, "hub": POD | {"storage": "2Gi"}, "proxy": POD,
        "cull": {"timeout": 3600, "every": 300, "maxAge": 43200}, "ingress": {"className": "x", "controllerNamespace": "x"},
        "tls": {"acmeServer": "https://acme.example.org/directory"},
        "identityProvider": {
            "authorizeUrl": "https://idp.example.org/a", "tokenUrl": "https://idp.example.org/t", "userdataUrl": "https://idp.example.org/u",
            "podLabels": {"app": "x"}, "usernameClaim": "sub", "scope": ["openid"], "loginService": "Example",
        },
        "session": {
            "nodeSelector": {"pool": "x"}, "workspaceSize": "20Gi", "gateway": {"resources": QUANTITIES}, "desktop": {"resources": QUANTITIES},
            "database": {"connectionLimit": 5, "statementTimeout": "30min", "tempFileLimit": "512MB"},
        },
        "postgres": {"image": "x@sha256:2", "dataSize": "50Gi", "tempSize": "25Gi", "auditSize": "50Gi", "resources": QUANTITIES, "testFixture": True},
        "airlock": {
            "enabled": True, "drain": True, "domain": "tre-airlock.example.org", "reviewers": ["alice"], "dataSize": "20Gi", "backupSize": "80Gi",
            "run": {"maxSeconds": 3600, "resources": {"requests": {"cpu": "1"}, "limits": {"cpu": "1", "memory": "1Gi", "ephemeral-storage": "1Gi"}}},
        },
    },
}  # fmt: skip


def expected_application(values):
    """What tre.yml must write, in Python: (project, automated sync, sources, values of charts/tre)."""
    def pick(node, *names):
        return {name: node[name] for name in names if name in node}

    def section(name):
        return values.get(name) or {}

    tre, host = values["tre"], values["global"]["domain"]
    hub, proxy = tre.get("hub") or {}, tre.get("proxy") or {}
    provider = pick(
        tre.get("identityProvider") or {}, "authorizeUrl", "tokenUrl", "userdataUrl", "podLabels", "usernameClaim", "scope", "loginService"
    )
    if (tre.get("jupyterhubAuth") or {}).get("enabled") and not provider.get("authorizeUrl"):
        provider["authorizeUrl"] = f"https://{host}/hub/api/oauth2/authorize"
    airlock = tre.get("airlock")
    if (airlock or {}).get("enabled") and not airlock.get("domain"):
        airlock = airlock | {"domain": re.sub("^[^.]*", "tre-airlock", tre.get("domain") or f"tre.{host}", count=1)}
    pods = {"hub": pick(hub, "resources", "nodeSelector"), "proxy": pick(proxy, "resources", "nodeSelector")}
    for pod in pods.values():
        if tre.get("nodeSelector") and not pod.get("nodeSelector"):
            pod["nodeSelector"] = tre["nodeSelector"]
    jupyterhub = {name: {"chp": pod} if name == "proxy" else pod for name, pod in pods.items() if pod}
    if tre.get("cull"):
        jupyterhub["cull"] = pick(tre["cull"], "timeout", "every", "maxAge")
    optional = {
        "hubStorageSize": hub.get("storage"), "dataClassification": tre.get("dataClassification"),
        "nodeSelector": tre.get("nodeSelector"), "identityProvider": provider,
        "session": pick(tre.get("session") or {}, "nodeSelector", "workspaceSize", "gateway", "desktop", "database"),
        "postgres": pick(tre.get("postgres") or {}, "image", "dataSize", "tempSize", "auditSize", "resources", "testFixture"),
        "ingress": pick(tre.get("ingress") or {}, "className", "controllerNamespace"),
        "tls": pick(tre.get("tls") or {}, "acmeServer"), "jupyterhub": jupyterhub,
        "airlock": airlock,
    }  # fmt: skip
    chart = {
        "cni": section("network").get("cni") or "standard", "domain": tre.get("domain") or f"tre.{host}", "existingHubHost": host,
        "email": values["email"], "allowedUsers": tre.get("allowedUsers") or [], "image": tre.get("image") or "",
        "storageClassName": tre.get("storageClassName") or "", "useExistingSecrets": tre.get("useExistingSecrets") or False,
    } | {name: value for name, value in optional.items() if value or value == "" and isinstance(value, str)}  # fmt: skip
    repo, platform, config, projects = map(section, ("repo", "platform", "configRepo", "appProjects"))
    helm_source = {}
    if tre.get("useSecretsFile"):
        helm_source["valueFiles"] = [f"$config/{config.get('clusterPath') or 'config'}/secrets/tre.yaml"]
    sources = [
        {"repoURL": config.get("url") or repo["url"], "targetRevision": config.get("revision") or "main", "ref": "config"},
        {
            "repoURL": platform.get("repo") or repo["url"], "targetRevision": platform.get("revision") or repo["branch"],
            "path": "charts/tre", "helm": helm_source,
        },
    ]  # fmt: skip
    automated = section("appAutoSync").get("tre", values.get("autoSync", True))
    automated = {"prune": True, "selfHeal": True} if automated else None
    return projects.get("tre", projects.get("workloads") or "default"), automated, sources, chart


def run(chart, *files, values=None, namespace="argo", options=()):
    args = ["helm", "template", "x", str(chart), "-n", namespace, *options, *(part for file in files for part in ("-f", str(file)))]
    text = None if values is None else yaml.dump(values, Dumper=Quoted, width=10**9)
    return subprocess.run([*args, *(() if text is None else ("-f", "-"))], input=text, text=True, capture_output=True, check=False)


# With the schema, and without it where Helm can: 3.12 has no such option and would refuse every case.
NO_SCHEMA = "--skip-schema-validation"
SCHEMA_MODES = ((), (NO_SCHEMA,)) if NO_SCHEMA in subprocess.run(["helm", "template", "--help"], text=True, capture_output=True, check=True).stdout else ((),)


class ForwardingTest(unittest.TestCase):
    """From the values of the operator to those that charts/tre gets."""

    CASES = 600

    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.scratch = pathlib.Path(scratch.name)
        # One chart with the check of the texts and one without.
        start = '{{- define "TreCheckText" -}}'
        assert TEMPLATE.count(start) == 1
        for name, template in (("checked", TEMPLATE), ("unchecked", TEMPLATE.replace(start, start + '{{- end -}}{{- define "unused" -}}'))):
            (cls.scratch / name / "templates").mkdir(parents=True)
            for file in ("Chart.yaml", "templates/_app.tpl"):
                (cls.scratch / name / file).write_text((APPS / file).read_text())
            (cls.scratch / name / "templates/tre.yml").write_text(template)
        # Prints the values as Helm reads them, which is how charts/tre gets them.
        (cls.scratch / "probe/templates").mkdir(parents=True)
        (cls.scratch / "probe/Chart.yaml").write_text("{apiVersion: v2, name: probe, version: 0.0.1}")
        (cls.scratch / "probe/templates/values.yaml").write_text("values: {{ .Values | mustToJson | b64enc }}")

    def outcome(self, chart, values, options=()):
        """None and Helm's message, or what the Application says and no message."""
        result = run(self.scratch / chart, values=values, options=options)
        if result.returncode:
            return None, result.stderr
        app = yaml.safe_load(result.stdout)
        spec = app["spec"]
        self.assertEqual(set(app), {"apiVersion", "kind", "metadata", "spec"})
        self.assertEqual(set(spec), {"project", "destination", "sources", "syncPolicy"})
        text = chart_source(app)["helm"].pop("values")
        # As the backend for sops in the helm-secrets that charts/argo/Dockerfile pins looks for an encrypted file.
        self.assertIsNone(re.search(r"mac.*,type:str]", text), "helm-secrets takes the values for encrypted")
        with tempfile.NamedTemporaryFile("w", dir=self.scratch, encoding="utf-8", newline="") as file:
            file.write(text)
            file.flush()
            probe = run(self.scratch / "probe", file.name)
        self.assertEqual(probe.returncode, 0, probe.stderr)
        read = json.loads(base64.b64decode(yaml.safe_load(probe.stdout)["values"]))
        self.assertEqual(exact(json.loads(text)), exact(read), "Helm reads other values than JSON says")
        return (spec["project"], spec["syncPolicy"].get("automated"), spec["sources"], read), None

    def cases(self, seed):
        generator = Generator(seed)
        for _ in range(self.CASES):
            values = fresh(SETTINGS)
            for _ in range(generator.randint(1, 3)):
                generator.change(values)
            if generator.random() < 0.9:  # Most cases are about the rest.
                values["tre"] = values["tre"] if isinstance(values.get("tre"), dict) else fresh(SETTINGS["tre"])
                values["tre"] |= {"enabled": True, "useSecretsFile": True, "useExistingSecrets": False}
            yield values

    def check(self, chart, values):
        found, message = self.outcome(chart, values)
        if found and chart == "checked":
            self.assertEqual(exact(found), exact(expected_application(values)))
        elif found:
            # Helm has rounded the numbers before, and _app.tpl, not tre.yml, writes the project.
            self.assertEqual(exact(found[1:], rounded=True), exact(expected_application(values)[1:], rounded=True))
        return message

    def test_the_settings_above_are_all_that_the_template_reads(self):
        names = set(re.findall(r'"(tre(?:\.\w+)+)" "\w+"', TEMPLATE)) | {f"tre.{name}" for name in re.findall(r"\$tre\.([\w.]+)", TEMPLATE)}
        for section, picked in re.findall(r'pick \(default dict \$tre\.(\w+)\)((?: "\w+")+)', TEMPLATE):
            names |= {f"tre.{section}.{name}" for name in re.findall(r"\w+", picked)}
        for section in ("hub", "proxy"):
            names |= {f"tre.{section}.{name}" for name in ("resources", "nodeSelector")}
        self.assertGreater(len(names), 40)
        self.assertLessEqual(names, {".".join(path) for path in paths(SETTINGS)})
        self.assertIsNone(self.check("checked", SETTINGS))

    def test_all_arrives_as_it_is_or_the_render_fails(self):
        with ThreadPoolExecutor(6) as pool:
            for chart, seed in (("checked", 1), ("unchecked", 2)):
                cases = [values for values in self.cases(seed)
                         if isinstance(values.get("tre"), dict) and values["tre"].get("enabled") is True]  # fmt: skip
                results = list(zip(cases, pool.map(lambda values: self.attempt(chart, values), cases)))
                messages = [message for _, (message, _) in results if message]
                for values, (_, failure) in results:
                    with self.subTest(chart=chart, values=exact(values)[:3000]):
                        self.assertIsNone(failure)
                # Neither of the two may be rare, or this would show little.
                self.assertGreater(len(messages), len(cases) // 10)
                self.assertGreater(len(cases) - len(messages), len(cases) // 4)
                for message in messages:
                    # Without the check, YAML itself refuses the characters that it cannot hold.
                    self.assertRegex(message, "tre: " if chart == "checked" else "tre: |control characters are not allowed")

    def attempt(self, chart, values):
        try:
            return self.check(chart, values), None
        except AssertionError as error:
            return None, str(error)[:3000]

    def places(self):
        """Every place in SETTINGS that takes a text: (path, whether it is the key)."""
        free = {("nodeSelector",), ("podLabels",), ("requests",), ("limits",)}
        for path in paths(SETTINGS):
            node = SETTINGS
            for key in path:
                node = node[key]
            if isinstance(node, (str, list)):
                yield path, False
            if path[-2:-1] in free:
                yield path, True

    def put(self, path, key, text):
        values = fresh(SETTINGS)
        if path[0] == "repo":  # Only read without the others.
            del values["platform"], values["configRepo"]
        *parents, leaf = path
        node = values
        for name in parents:
            node = node[name]
        if key:
            node[text] = node.pop(leaf)
        else:
            node[leaf] = [text] if isinstance(node[leaf], list) else text
        return values

    def test_every_text_in_every_place(self):
        """The check refuses each of these texts, and without it each one arrives, or YAML refuses it."""
        texts = REFUSED_TEXTS + ["<<", "${ARGOCD_APP_NAME}", "true", "~", " x "]
        cases = []
        for number, (path, key) in enumerate(self.places()):
            # Each place with <no value> and <<, and with some of the others in turn.
            for text in ("a<no value>b", "<<", *(texts[(number + step) % len(texts)] for step in range(0, len(texts), 5))):
                cases.append((path, key, text, self.put(path, key, text)))
        self.assertGreater(len(cases), 300)
        with ThreadPoolExecutor(6) as pool:
            for chart in ("checked", "unchecked"):
                for (path, key, text, _), (message, failure) in zip(cases, pool.map(lambda case: self.attempt(chart, case[3]), cases)):
                    with self.subTest(chart=chart, path=path, key=key, text=text):
                        self.assertIsNone(failure)
                        if chart == "checked":
                            refused = text in REFUSED_TEXTS or "<no value>" in text or key and (text == "<<" or path[:2] == ("tre", "airlock"))
                            # The values under it are numbers and quantities.
                            refused = refused or path[:3] == ("tre", "airlock", "run")
                            self.assertEqual(bool(message), refused or path[-1] == "clusterPath" and "$" in text, message)

    def test_helm_secrets_does_not_take_the_values_for_an_encrypted_file(self):
        """`outcome` looks for the pattern. It needs "mac" and later ",type:str]", in one value or in two."""
        for users, service in ((["mac"], "Lab,type:str]"), (["alice"], "mac,type:str]"), (["mac"], "a,type:str],type:str]")):
            with self.subTest(users=users, service=service):
                values = fresh(SETTINGS)
                values["tre"]["allowedUsers"] = users
                values["tre"]["identityProvider"]["loginService"] = service
                self.assertIsNone(self.check("checked", values))

    def test_a_cluster_path_names_one_directory(self):
        for path in ("clusters/*", "clusters/?", "clusters/[a-z]", "clusters/{a,b}", "a,b", "$X", "clusters/$ARGOCD_APP_NAME", "clusters/${X}",
                     "..", "../x", "x/..", "x/../y", "a!b", "a\\*b"):  # fmt: skip
            with self.subTest(path=path):
                values = self.put(("configRepo", "clusterPath"), False, path)
                self.assertIn("tre: configRepo.clusterPath must name one directory", self.check("checked", values) or "")
                # Without a secrets file nothing reads it.
                values["tre"] |= {"useSecretsFile": False, "useExistingSecrets": True}
                self.assertIsNone(self.check("checked", values))
        for path in ("clusters/x", "x", "a..b/c", "...", "clusters/x.y_z-1", "./x", "a b", "\u00e4"):
            with self.subTest(path=path):
                self.assertIsNone(self.check("checked", self.put(("configRepo", "clusterPath"), False, path)))

    def test_a_number_of_a_parameter_is_not_rounded(self):
        """--set and the parameters of an Argo CD Application give an int64, a values file a float64."""
        for path in ("tre.hub.resources.limits.memory", "tre.postgres.resources.requests.cpu", "tre.session.gateway.resources.limits.cpu"):
            for number in (2**53, 2**53 + 1, -(2**53) - 1, 2**63 - 1):
                with self.subTest(path=path, number=number):
                    _, message = self.outcome("checked", SETTINGS, ["--set", f"{path}={number}"])
                    self.assertIn(f"tre: {path} is a number that Helm rounds", message or "")
            with self.subTest(path=path):
                values = fresh(SETTINGS)
                node = values
                *parents, leaf = path.split(".")
                for key in parents:
                    node = node[key]
                node[leaf] = 2**53 - 1
                found, message = self.outcome("checked", SETTINGS, ["--set", f"{path}={2**53 - 1}"])
                self.assertIsNone(message)
                self.assertEqual(exact(found), exact(expected_application(values)))

    def test_a_shared_setting_of_a_wrong_type_is_refused(self):
        """`default` hides false, 0 and an empty value, and the rest becomes the text that Go prints for it."""
        for path in paths({name: value for name, value in SETTINGS.items() if name != "tre"}):
            node = SETTINGS
            for key in path:
                node = node[key]
            for value in (False, True, 0, 1, [1], ["x"], {"x": "y"}, "false"):
                if isinstance(value, type(node)) and not (isinstance(node, bool) and not isinstance(value, bool)):
                    continue
                with self.subTest(path=path, value=value):
                    values = fresh(SETTINGS)
                    target = values
                    for key in path[:-1]:
                        target = target[key]
                    target[path[-1]] = value
                    message = run(self.scratch / "checked", values=values).stderr
                    self.assertIn(f"tre: {'.'.join(path)} must be", message)

    def test_a_shared_setting_that_is_missing(self):
        for path, value in (
            (("email",), ""), (("global", "domain"), ""), (("global",), {}), (("appProjects", "tre"), ""), (("appProjects", "tre"), None),
            (("autoSync",), None), (("appAutoSync", "tre"), None),
            (("monitoring", "strictRoleMapping"), False), (("monitoring", "strictRoleMapping"), None),
            (("monitoring", "networkPolicy"), None),
            (("monitoring", "networkPolicy", "enabled"), False), (("monitoring", "networkPolicy", "enabled"), None),
            (("GrafanaAdmins",), None), (("GrafanaAdmins",), [123]), (("GrafanaAdmins",), [None]),
            (("GrafanaAdmins",), [""]), (("GrafanaAdmins",), [{}]),
        ):  # fmt: skip
            with self.subTest(path=path, value=value):
                values = fresh(SETTINGS)
                target = values
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.assertRegex(
                    run(self.scratch / "checked", values=values).stderr,
                    r"tre: [\w.]+ must (be set|not be blank|be true|not be false|not be null|contain only non-empty strings)",
                )
        # Those with a default, or with repo behind them, may be missing or empty.
        for path, empty in (
            (("platform",), {}), (("configRepo",), {}), (("platform", "repo"), ""), (("configRepo", "clusterPath"), ""),
            (("appProjects",), {}), (("network",), {}), (("security",), {}),
        ):
            for value in (None, empty):
                with self.subTest(path=path, value=value):
                    values = fresh(SETTINGS)
                    target = values
                    for key in path[:-1]:
                        target = target[key]
                    target[path[-1]] = value
                    self.assertIsNone(self.check("checked", values))
        values = fresh(SETTINGS)
        values["monitoring"]["networkPolicy"] = {}
        self.assertIsNone(self.check("checked", values))
        values = fresh(SETTINGS)
        values["GrafanaAdmins"] = []
        self.assertIsNone(self.check("checked", values))
        values = fresh(SETTINGS)
        del values["repo"], values["platform"]
        self.assertIn("tre: platform.repo or repo.url must be set", run(self.scratch / "checked", values=values).stderr)

    def test_an_empty_text_does_not_count_as_missing(self):
        """charts/tre has a default for these two. It gets the empty text and refuses it."""
        for path, name in ((("tre", "dataClassification"), "dataClassification"), (("tre", "hub", "storage"), "hubStorageSize")):
            with self.subTest(path=path):
                found, message = self.outcome("checked", self.put(path, False, ""))
                self.assertIsNone(message)
                self.assertEqual(found[3][name], "")

    def test_the_other_applications_do_not_change(self):
        """A value that the TRE refuses is none of their business while the TRE is off."""
        values = {"appProjects": {"tre": True}, "configRepo": {"revision": "<no value>x"}, "tre": {"enabled": False}}
        cluster = [ROOT / f"examples/omop-vre/{name}.yaml" for name in ("config", "org", "server", "alerts")]
        self.assertGreater(len(helm("apps", *cluster, values=values)), 5)


class Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    """Reads 1e-09 as a number, as Kubernetes does. The parser in C is ten times as fast, where there is one."""


Loader.add_implicit_resolver("tag:yaml.org,2002:float", re.compile(r"[-+]?[0-9]+[eE][-+]?[0-9]+$"), list("-+0123456789"))


def manifests(result):
    return [m for m in yaml.load_all(result.stdout, Loader) if m]


def merged(defaults, values):
    """As Helm merges them. A null removes the default; it stays here, for same()."""
    result = dict(defaults)
    for key, value in values.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = merged(result[key], value)
        else:
            result[key] = value
    return result


class ChartTest(unittest.TestCase):
    """From the values of charts/tre to its manifests."""

    CASES = 400
    IMAGE = "example.org/x@sha256:" + "c" * 64
    LABELS = {"pool": "tre"}
    RESOURCES = {"requests": {"cpu": "1", "memory": "1Gi"}, "limits": {"cpu": "2", "memory": "2Gi", "ephemeral-storage": "1Gi"}}
    OF_THE_HUB = {"requests": {"cpu": 0.5, "memory": "512Ki"}, "limits": {"example.org/x": 7, "memory": 1073741824}}
    VALUES = {key: value for key, value in VALID_VALUES.items() if key != "useExistingSecrets"} | {
        "secrets": SECRETS, "hubStorageSize": "3Gi", "nodeSelector": LABELS, "dataClassification": "a: b #c",
        "identityProvider": {
            "authorizeUrl": "https://idp.example.org/a", "tokenUrl": "http://idp.research.svc.cluster.local:9000/t",
            "userdataUrl": "http://api.research.svc.cluster.local:9001/u", "podLabels": {"team": "x"}, "usernameClaim": "sub",
            "scope": ["openid", "true"], "loginService": "Example \u00fc",
        },
        "session": {
            "nodeSelector": LABELS, "workspaceSize": "7Gi", "gateway": {"resources": RESOURCES}, "desktop": {"resources": RESOURCES},
            "database": {"connectionLimit": 4, "statementTimeout": "20min", "tempFileLimit": "256MB"},
        },
        "postgres": {"image": IMAGE, "dataSize": "60Gi", "tempSize": "40Gi", "auditSize": "70Gi", "resources": RESOURCES, "testFixture": False},
        "ingress": {"className": "edge", "controllerNamespace": "edge"}, "tls": {"acmeServer": "https://acme.example.org/directory"},
        "airlock": {"enabled": False, "drain": False, "domain": "tre-airlock.example.org", "reviewers": ["bob"], "dataSize": "30Gi", "backupSize": "120Gi", "run": {"maxSeconds": 900, "resources": RESOURCES}},
        "jupyterhub": {
            "hub": {"resources": OF_THE_HUB, "nodeSelector": LABELS}, "proxy": {"chp": {"resources": OF_THE_HUB, "nodeSelector": LABELS}},
            "cull": {"timeout": 3600, "every": 200, "maxAge": 7200},
        },
    }  # fmt: skip
    # In a guard only, and with the airlock off.
    NOT_RENDERED = {"cni", "existingHubHost", "airlock.drain", "airlock.domain", "airlock.reviewers", "airlock.dataSize", "airlock.backupSize", "airlock.run.maxSeconds", "airlock.run.resources"}

    @staticmethod
    def rendered(objects):
        """Each setting, with every value that the manifests have for it."""
        def one(kind, name, namespace=None):
            [found] = [m for m in objects if m["kind"] == kind and m["metadata"]["name"] == name and namespace in (None, m["metadata"].get("namespace"))]
            return found

        def host(url, prefix="https://", suffix=""):
            assert url.startswith(prefix) and url.endswith(suffix), url
            return url[len(prefix):len(url) - len(suffix)]

        def fields(node, *names):
            assert set(node) == set(names), f"{sorted(node)} are not {names}"
            return node

        hub = json.loads(one("ConfigMap", "tre-hub")["data"]["config.json"])
        on = any(m["metadata"]["name"] == "tre-airlock" for m in objects)
        fields(hub, "domain", "allowedUsers", "image", "storageClassName", "session", "identityProvider", "postgres", *(["airlock"] if on else []))
        login = fields(hub["identityProvider"], "authorizeUrl", "tokenUrl", "userdataUrl", "usernameClaim", "scope", "loginService")
        ingress, issuer = one("Ingress", "tre-gate")["spec"], one("Issuer", "letsencrypt", "tre")["spec"]["acme"]
        pods = {
            name: one(kind, name)["spec"]["template"]["spec"]
            for kind, name in (("Deployment", "hub"), ("Deployment", "proxy"), ("Deployment", "tre-gate"), ("StatefulSet", "tre-postgres"))
        }
        gate = {entry["name"]: entry.get("value") for entry in pods["tre-gate"]["containers"][0]["env"]}
        [bootstrap], [server] = pods["tre-postgres"]["initContainers"], pods["tre-postgres"]["containers"]
        database = {entry["name"]: entry.get("value") for entry in bootstrap["env"]}
        claims = {m["metadata"]["name"]: m["spec"] for m in objects if m["kind"] == "PersistentVolumeClaim"}
        sizes = {name: claim["resources"]["requests"]["storage"] for name, claim in claims.items()}
        policies = {(m["metadata"]["namespace"], m["metadata"]["name"]): m["spec"] for m in objects if m["kind"] == "CiliumNetworkPolicy"}
        namespace = "k8s:io.kubernetes.pod.namespace"
        controllers = [
            endpoint["matchLabels"][namespace] for name in ("gate", "acme-http01-solver")
            for rule in policies["tre", name]["ingress"] for endpoint in rule["fromEndpoints"]
        ]  # fmt: skip
        provider = [
            {key: value for key, value in endpoint["matchLabels"].items() if key != namespace}
            for rule in policies["tre", "hub"]["egress"] for endpoint in rule.get("toEndpoints", [])
            if namespace in endpoint["matchLabels"] and endpoint["matchLabels"] not in FIXED_PEERS
        ]  # fmt: skip
        # The hub reads it with this parser.
        upstream = yaml.safe_load(base64.b64decode(one("Secret", "hub")["data"]["values.yaml"]))
        secrets, data = one("Secret", "tre-secrets")["stringData"], one("Secret", "tre-data-secrets")["stringData"]
        session = fields(hub["session"], "nodeSelector", "workspaceSize", "gateway", "desktop", "database")
        limits = fields(session["database"], "connectionLimit", "statementTimeout", "tempFileLimit")
        airlock, images, taken_in, runs, ways_in, issuers = {}, [], [], [], [ingress], [issuer]
        if on:
            passwords = one("Secret", "tre-airlock-secrets")["stringData"]
            pods["airlock-postgres"] = one("StatefulSet", "airlock-postgres")["spec"]["template"]["spec"]
            pods["airlock-backup"] = one("CronJob", "airlock-backup")["spec"]["jobTemplate"]["spec"]["template"]["spec"]
            pods["airlock-controller"] = one("Deployment", "airlock-controller")["spec"]["template"]["spec"]
            controller = {entry["name"]: entry.get("value") for entry in pods["airlock-controller"]["containers"][0]["env"]}
            pods["airlock-web"] = one("Deployment", "airlock-web")["spec"]["template"]["spec"]
            page = {entry["name"]: entry.get("value") for entry in pods["airlock-web"]["containers"][0]["env"]}
            shown = fields(json.loads(one("ConfigMap", "airlock-web")["data"]["config.json"]), "domain", "allowedUsers", "reviewers", "records")
            taken_in = [json.loads(one("ConfigMap", "airlock-controller")["data"]["config.json"])["allowedUsers"], shown["allowedUsers"]]
            front = one("Ingress", "airlock-web")["spec"]
            ways_in.append(front)
            issuers.append(one("Issuer", "letsencrypt", "tre-airlock")["spec"]["acme"])
            controllers += [
                endpoint["matchLabels"][namespace] for name in ("airlock-web", "acme-http01-solver")
                for rule in policies["tre-airlock", name]["ingress"] for endpoint in rule["fromEndpoints"]
            ]  # fmt: skip
            images = [container["image"] for name in ("airlock-postgres", "airlock-backup")
                      for container in (*pods[name].get("initContainers", []), *pods[name]["containers"])]  # fmt: skip
            runs = [one("PodTemplate", "tre-run")["template"]["spec"]]
            [run] = runs[0]["initContainers"]
            [seconds] = re.findall(r"activeDeadlineSeconds == (\d+)", json.dumps(one("ValidatingAdmissionPolicy", "tre-run-jobs")))
            airlock = {
                "airlock.domain": [
                    fields(hub["airlock"], "domain")["domain"], shown["domain"], front["rules"][0]["host"], *front["tls"][0]["hosts"],
                    *one("Certificate", "airlock-web-tls")["spec"]["dnsNames"], host(page["JUPYTERHUB_OAUTH_CALLBACK_URL"], suffix="/oauth_callback"), host(page["JUPYTERHUB_PUBLIC_URL"], suffix="/"),
                ],
                "airlock.reviewers": [shown["reviewers"]],
                "secrets.airlockApiToken": [passwords["airlock-api-token"], secrets["airlock-api-token"]],
                "airlock.run.maxSeconds": [runs[0]["activeDeadlineSeconds"], int(seconds) - 900],
                "airlock.run.resources": [run["resources"]],
                "airlock.dataSize": [sizes["airlock-postgres-data"]], "airlock.backupSize": [sizes["airlock-backup"]],
                "airlock.drain": [{"true": True, "false": False}[controller["AIRLOCK_DRAIN"]]],
                "secrets.postgresAirlockPassword": [passwords["postgres-airlock-password"], data["postgres-airlock-password"]],
                "secrets.airlockControllerPassword": [passwords["controller-password"]],
                "secrets.airlockWebPassword": [passwords["web-password"]], "secrets.airlockBackupPassword": [passwords["backup-password"]],
            }  # fmt: skip
        return airlock | {
            "domain": [
                hub["domain"], ingress["rules"][0]["host"], *ingress["tls"][0]["hosts"], *one("Certificate", "tre-tls")["spec"]["dnsNames"],
                host(gate["TRE_GATE_ORIGIN"]), host(gate["JUPYTERHUB_OAUTH_CALLBACK_URL"], suffix="/services/tre-gate/oauth_callback"),
                host(one("Middleware", "root-to-hub")["spec"]["redirectRegex"]["replacement"], suffix="/hub/"),
                *([host(page["JUPYTERHUB_HOST"])] if on else []),
            ],
            "email": [each["email"] for each in issuers], "allowedUsers": [hub["allowedUsers"], *taken_in], "image": [hub["image"], *(pod["initContainers"][0]["image"] for pod in runs)],
            "storageClassName": [hub["storageClassName"], *(claim["storageClassName"] for claim in claims.values())],
            "hubStorageSize": [sizes["hub-db-dir"]], "dataClassification": [database["TRE_DATA_CLASSIFICATION"]],
            "nodeSelector": [pods[name].get("nodeSelector", {}) for name in ("tre-gate", "tre-postgres", "airlock-postgres", "airlock-backup", "airlock-controller", "airlock-web") if name in pods],
            **{f"identityProvider.{name}": [value] for name, value in login.items()},
            "identityProvider.podLabels": provider,
            "session.nodeSelector": [session["nodeSelector"], *(pod.get("nodeSelector", {}) for pod in runs)], "session.workspaceSize": [session["workspaceSize"]],
            **{f"session.{name}.resources": [session[name]["resources"]] for name in ("gateway", "desktop")},
            **{f"session.database.{name}": [value] for name, value in limits.items()},
            "postgres.image": [bootstrap["image"], server["image"], *images], "postgres.resources": [bootstrap["resources"], server["resources"]],
            "postgres.dataSize": [sizes["tre-postgres-data"]], "postgres.auditSize": [sizes["tre-postgres-audit"]],
            "postgres.tempSize": [sizes["tre-postgres-temp"]],
            "postgres.testFixture": [{"true": True, "false": False}[database["TRE_TEST_FIXTURE"]]],
            "ingress.className": [*(each["ingressClassName"] for each in ways_in), *(each["solvers"][0]["http01"]["ingress"]["class"] for each in issuers)],
            "ingress.controllerNamespace": controllers, "tls.acmeServer": [each["server"] for each in issuers],
            "airlock.enabled": [any(m["kind"] == "ResourceQuota" for m in objects)],
            "secrets.hubCookieSecret": [secrets["cookie-secret"]], "secrets.proxyAuthToken": [secrets["proxy-auth-token"]],
            "secrets.gateApiToken": [secrets["gate-api-token"]], "secrets.oauthClientId": [secrets["oauth-client-id"]],
            "secrets.oauthClientSecret": [secrets["oauth-client-secret"]],
            "secrets.postgresBrokerPassword": [secrets["postgres-broker-password"], data["postgres-broker-password"]],
            "secrets.postgresOwnerPassword": [data["postgres-owner-password"]],
            "secrets.postgresSuperuserPassword": [data["postgres-superuser-password"]],
            **{f"jupyterhub.cull.{name}": [upstream["cull"][name]] for name in ("timeout", "every", "maxAge")},
            **{f"jupyterhub.{path}.{name}": [
                pods[pod].get(name, {}) if name == "nodeSelector" else pods[pod]["containers"][0].get(name, {}), settings[name],
            ] for path, pod, settings in (("hub", "hub", upstream["hub"]), ("proxy.chp", "proxy", upstream["proxy"]["chp"]))
              for name in ("nodeSelector", "resources")},
        }  # fmt: skip

    @staticmethod
    def provider_in_the_policy(objects):
        """The identity provider in the hub's policy: (namespace or host, port), and the names that the hub may resolve."""
        [policy] = [m["spec"] for m in objects if m["kind"] == "CiliumNetworkPolicy" and m["metadata"]["name"] == "hub"]
        routes, names = set(), set()
        for rule in policy["egress"]:
            targets = {name["matchName"] for name in rule.get("toFQDNs", [])}
            for endpoint in rule.get("toEndpoints", []):
                if endpoint["matchLabels"] not in FIXED_PEERS:
                    targets |= {endpoint["matchLabels"].get("k8s:io.kubernetes.pod.namespace")} - {None}
            for ports in rule["toPorts"]:
                routes |= {(target, port["port"]) for target in targets for port in ports["ports"]}
                names |= {name["matchName"] for name in ports.get("rules", {}).get("dns", []) if "matchName" in name}
        return routes, names

    @staticmethod
    def provider_in_the_settings(settings):
        routes, names = set(), set()
        for name in ("tokenUrl", "userdataUrl"):
            url = urllib.parse.urlsplit(settings["identityProvider"][name])
            inside = re.fullmatch(r"[^.]+\.([^.]+)\.svc\.cluster\.local", url.hostname)
            routes.add((inside[1] if inside else url.hostname, str(url.port or {"https": 443, "http": 80}[url.scheme])))
            if not inside:
                names.add(url.hostname)
        return routes, names

    def check(self, values, *args):
        """None when the chart refuses `values`. Else what differs between them and the manifests."""
        result = helm_template(values, *args)
        if result.returncode:
            return None
        settings, objects = merged(DEFAULTS, values), manifests(result)
        different = {}
        try:
            rendered = self.rendered(objects)
        except (AssertionError, ValueError) as error:
            return {"unreadable": str(error)}
        provider = self.provider_in_the_settings(settings)
        if provider != self.provider_in_the_policy(objects):
            different["provider"] = provider, self.provider_in_the_policy(objects)
        for path, found in rendered.items():
            wanted = settings
            for key in path.split("."):
                wanted = {} if wanted.get(key) is None else wanted[key]
            if path == "airlock.run.resources":
                # The template has a request for each limit, as the API gives one to a pod.
                requests = {name: value for name, value in (wanted.get("requests") or {}).items() if value is not None}
                wanted = {"limits": wanted["limits"], "requests": wanted["limits"] | requests}
            # With a provider outside the cluster no rule has its labels.
            missing = not found and not (path == "identityProvider.podLabels" and provider[0] == {(host, port) for host, port in provider[0] if host in provider[1]})
            if missing or not all(same(value, wanted) for value in found):
                different[path] = (wanted, found)
        return different

    def test_every_setting_has_a_place(self):
        """In the list above, so that the next test looks at all of them."""
        found = set(self.rendered(manifests(helm_template(self.VALUES))))
        maps = re.compile(r"(.*(?:nodeSelector|podLabels|resources))\..*")
        known = {maps.sub(r"\1", ".".join(path)) for path in paths(self.VALUES)}
        known = {path for path in known if not any(other.startswith(path + ".") for other in known)}
        self.assertEqual(found, known - self.NOT_RENDERED)
        own = {".".join(path) for path in paths({key: value for key, value in DEFAULTS.items() if key != "jupyterhub"})}
        self.assertLessEqual({maps.sub(r"\1", path) for path in own if not any(o.startswith(path + ".") for o in own)},
                             known | {"useExistingSecrets", "secrets"})  # fmt: skip
        self.assertEqual(self.check(self.VALUES), {})

    def test_all_arrives_as_it_is_or_the_render_fails(self):
        generator, cases = Generator(3), []
        # More often than by chance a value that the guards take.
        good = {
            "domain": ["a.b", "x-1.example.org", "1e3", "0x10"], "email": ["a+b@c", "'@\"", "#@{}", "&x@y"],
            "image": [self.IMAGE, "{x}@sha256:" + "0" * 64], "storageClassName": ["true", "null", "1.0", "1e3", "010"],
            "dataClassification": ["yes", "~", " x ", "{{ x }}", "x: y # z", "$x", "\\u0085", "<nil>", "'", '"', "- x", "|"],
            "usernameClaim": ["null", "<<", "{x}", "1"], "loginService": ODD_TEXTS, "className": ["true", "1", "null", "1e3"],
            "controllerNamespace": ["true", "1", "null", "y"], "pool": ["true", "", "null", "1", "1.0", "1e3", "y", "2026-02-30", "2026-02-03", "1_000", "0o7"],
            "tokenUrl": ["https://idp.example.org/t", "https://idp.example.org:8443/t", "http://x.sso.svc.cluster.local/t", "https://x.sso.svc.cluster.local/t"],
            "userdataUrl": ["https://api.example.org/u", "https://idp.example.org/u", "http://x.sso.svc.cluster.local:81/u"], "team": ["null", "0x1", "010"],
            "allowedUsers": [["null", "true", "1", "1e3"], ["a@b", "0x10"], ["y", "_", "0"]], "scope": [["~", "<<", "null"], [], ["1", "a:b"]],
            "cpu": ["1", "500m", 2, 0.5, "1.5"], "memory": ["1Gi", "3G"], "example.org/x": [1, "1e3", "1e-9", 1e-9, ".5", "1.5e+400", 1.5e-7, 1e21, 2**53 + 1, None],
            "acmeServer": ["https://x", "https://{{x}}#'\""], "connectionLimit": [1, 2, 3.0], "every": [30, 600.0],
            "statementTimeout": ["1s", "9h"], "tempFileLimit": ["1MB"], "oauthClientId": ["true", "1", "{x}", "'\"\\"],
            "gateApiToken": ["\\\"'{}#: "[:-1] * 5, "1" * 32, "<>&%$" * 7],
            "airlockBackupPassword": ["\\\"'{}#:$(X)" * 4, "1" * 32], "postgresAirlockPassword": ["\\\"'{}#:$(X)" * 4, "1" * 32], "airlockApiToken": ["\\\"'{}#:$(X)" * 4, "1" * 32], "dataSize": ["30Gi", "1Ti"], "backupSize": ["1e3", "4Ti"],
        }  # fmt: skip
        for number in range(self.CASES):
            values = fresh(self.VALUES)
            if number % 2:
                values["airlock"]["enabled"], values["dataClassification"] = True, "synthetic-and-open-only"
                values["secrets"] |= AIRLOCK_SECRETS
            for path in generator.sample([path for path in paths(values) if path[-1] in good], 4):
                node = values
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = generator.choice(good[path[-1]])
            # The page's host goes with that of the hub, and a reviewer is a user.
            values["airlock"] |= {"domain": re.sub("^[^.]*", "tre-airlock", values["domain"], count=1), "reviewers": values["allowedUsers"][-1:]}
            for _ in range(generator.choice((0, 0, 1, 2))):
                generator.change(values)
            cases.append(values)
        counts = collections.Counter()
        with ThreadPoolExecutor(6) as pool:
            for schema in SCHEMA_MODES:
                for values, different in zip(cases, pool.map(lambda values: self.check(values, *schema), cases)):
                    counts["refused" if different is None else "rendered"] += 1
                    with self.subTest(schema=not schema, values=exact(values)[:3000]):
                        self.assertFalse(different)
        self.assertGreater(min(counts["refused"], counts["rendered"]), self.CASES // 5, counts)

    def test_the_hub_reads_the_settings_of_the_upstream_chart_as_they_are(self):
        """In every key and value that the operator may set there: refused, or the same for PyYAML."""
        labels = {
            True: ["2026-02-30", "0000-00-00", "2026-13-01", "0x10000000000000000"],
            False: ["2026-02-03", "2026-02-3", "1_000", "0o7", "0x1F", "010", "08", "1.5", "1e3", "yes", "No", "null", "y", "1.2.3"],
        }
        quantities = {
            True: [1e-9, 1e-12, "1.5e+400", "1" * 310, "1" * 310 + ".0", "1" * 4301],
            False: ["1n", "1e-9", 1.5e-7, 0.5, "1.5e3", "+1", "1.", "1.e-999", "+.5E+999", None],
        }  # fmt: skip
        cases = [(True, "hub", {"resources": {"limits": {"2026-02-30": 1}}})]
        for refused in (True, False):
            for pod in ("hub", "proxy.chp"):
                cases += [(refused, pod, {"nodeSelector": map_}) for text in labels[refused] for map_ in ({text: "x"}, {"pool": text})]
                cases += [(refused, pod, {"resources": {part: {"cpu": q}}}) for q in quantities[refused] for part in ("requests", "limits")]

        def outcome(case, schema):
            _, pod, settings = case
            for key in reversed(pod.split(".")):
                settings = {key: settings}
            values = VALID_VALUES | {"useExistingSecrets": False, "secrets": SECRETS, "jupyterhub": settings}
            return self.check(values, *schema), "which the hub would read as another value" in helm_template(values, *schema).stderr

        with ThreadPoolExecutor(6) as pool:
            for schema in SCHEMA_MODES:
                for case, found in zip(cases, pool.map(lambda case: outcome(case, schema), cases)):
                    with self.subTest(case=case, schema=not schema):
                        self.assertEqual(found, (None, True) if case[0] else ({}, False))

    def test_a_number_of_a_parameter_is_not_rounded(self):
        for path in ("jupyterhub.hub.resources.limits.memory", "postgres.resources.limits.cpu", "session.gateway.resources.limits.cpu"):
            for schema in SCHEMA_MODES:
                for number in (2**53, 2**53 + 1, 2**63 - 1):
                    with self.subTest(path=path, number=number, schema=not schema):
                        result = helm_template(self.VALUES, "--set", f"{path}={number}", *schema)
                        self.assertIn(f"charts/tre: {path} is a number that Helm rounds", result.stderr)
                result = helm_template(self.VALUES, "--set", f"{path}={2**53 - 1}", *schema)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_every_text_that_is_more_than_text_is_refused(self):
        """With the schema and without it, in every value and key, in names that the chart does not know as well."""
        cases = []
        places = [path for path in paths(self.VALUES)]
        for number, path in enumerate(places):
            for text, key in (("a<no value>b", False), ("a<no value>b", True), ("<<", True), (REFUSED_TEXTS[number % len(REFUSED_TEXTS)], number % 2)):
                values = fresh(self.VALUES)
                node = values
                for name in path[:-1]:
                    node = node[name]
                if key:
                    node[text] = fresh(node[path[-1]])
                else:
                    node[path[-1]] = [text] if isinstance(node[path[-1]], list) else text
                cases.append((path, key, text, values))
        cases += [(("unknown",), False, text, self.VALUES | {"unknown": {"x": [{"y": text}]}}) for text in REFUSED_TEXTS]
        cases += [(("unknown",), False, 2**53, self.VALUES | {"unknown": {"x": [2**53]}})]
        with ThreadPoolExecutor(6) as pool:
            for schema in SCHEMA_MODES:
                for (path, key, text, _), result in zip(cases, pool.map(lambda case: helm_template(case[3], *schema), cases)):
                    with self.subTest(schema=not schema, path=path, key=bool(key), text=text):
                        self.assertNotEqual(result.returncode, 0, "the chart rendered")


DEFAULTS = yaml.safe_load((CHART / "values.yaml").read_text())


class SameCheckTest(unittest.TestCase):
    def test_both_charts_refuse_the_same_characters(self):
        [here], [there] = (re.findall(r"regexMatch `(.+)` \$value", text) for text in (TEMPLATE, (CHART / "templates/_guards.tpl").read_text()))
        self.assertEqual(here, there)

    def test_no_template_writes_a_value_as_yaml(self):
        """toYaml leaves "<<" without quotes, and writes nothing after an error."""
        for path in (APPS / "templates/tre.yml", *(CHART / "templates").iterdir()):
            code = re.sub(r"\{\{-? ?/\*.*?\*/ ?-?\}\}", "", path.read_text(), flags=re.S)
            code = code.replace("$written := toYaml $value", "")  # A guard that looks at what the upstream chart writes.
            self.assertNotIn("toYaml", code, path.name)


if __name__ == "__main__":
    unittest.main()

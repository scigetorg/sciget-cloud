"""charts/tre must refuse to render anything that weakens docs/tre-hub.md."""
import copy
import itertools
import json
import re
import tarfile
import unittest
from concurrent.futures import ThreadPoolExecutor

import yaml
from tre_render import AIRLOCK, AIRLOCK_SECRETS, CHART, NO_NAMES, SECRETS, VALID_VALUES, helm_template, render, told_of

DIGEST = "sha256:" + "b" * 64
DELETE = object()
WITH_AIRLOCK = VALID_VALUES | {"airlock": AIRLOCK}
SOPS_VALUES = {k: v for k, v in VALID_VALUES.items() if k != "useExistingSecrets"} | {"secrets": SECRETS}


def changed(path, value, base=VALID_VALUES):
    """Return `base` with one dotted path set, or removed when `value` is None.

    DELETE sends a null, with which Helm drops the chart's default.
    """
    values = copy.deepcopy(base)
    node = values
    *parents, leaf = path.split(".")
    for key in parents:
        node = node.setdefault(key, {})
    if value is None:
        node.pop(leaf, None)
    else:
        node[leaf] = None if value is DELETE else value
    return values


# path, value, text the error must contain
# Forms that Kubernetes knows, but that cannot all be compared as whole numbers, and no quantities.
NO_QUANTITY_OF_A_RUN = {
    "cpu": (0, "0", "0m", -1, "-1", 0.5, "0.5", "1.0", "1.0000000000000001", "1.5m", "1e3", "1k", "2 ", "02", "+2", "1n", "1Gi", "1x", "", True, 1000000, "1000000", "1000000m"),
    **dict.fromkeys(("memory", "ephemeral-storage"), (
        "0Gi", "0Mi", "-1Gi", "1.5Gi", "16777216.000000001G", "4G", "4M", "1T", "1Ti", "4k", "4Ki", "1e9", "4e3Mi", "1073741824", 1073741824, 4, "4", "04Gi", "4gi", "4 Gi", "4GiB", "ten", "",
        "1000000Gi", "1000000Mi", False)),
}  # fmt: skip
REFUSED = [
    # The Guards section of the contract.
    ("cni", "standard", "cni must be cilium"),
    ("cni", "calico", "cni must be cilium"),
    ("cni", None, "cni must be cilium"),
    ("allowedUsers", [], "allowedUsers must list at least one user"),
    ("allowedUsers", None, "allowedUsers must list at least one user"),
    ("image", None, "image must be pinned"),
    ("image", "ghcr.io/scigetorg/sciget-cloud/tre-desktop:latest", "image must be pinned"),
    ("image", "ghcr.io/scigetorg/sciget-cloud/tre-desktop@sha256:abc", "image must be pinned"),
    ("postgres.image", "postgres:16", "postgres.image must be pinned"),
    ("jupyterhub.hub.image.tag", "4.4.5", "locked"),
    ("jupyterhub.proxy.chp.image.tag", "5.4.0", "locked"),
    ("domain", "hub.example.org", "domain must differ from the existing hub's host"),
    ("useExistingSecrets", None, "secrets.oauthClientId is required"),
    ("jupyterhub.hub.networkPolicy.enabled", True, "locked"),
    ("jupyterhub.proxy.chp.networkPolicy.enabled", True, "locked"),
    ("jupyterhub.singleuser.networkPolicy.enabled", True, "locked"),
    ("jupyterhub.singleuser.networkPolicy.egress", [{"ports": []}], "locked"),
    # Values without which a guard could not compare or a claim would not hold.
    ("domain", None, "domain must be set"),
    ("domain", "TRE.example.org", "lower-case host name"),
    ("existingHubHost", None, "existingHubHost must be set"),
    ("existingHubHost", "https://hub.example.org", "lower-case host name"),
    ("email", None, "email must be set"),
    ("storageClassName", None, "storageClassName must be set"),
    *(("allowedUsers", ["alice", name], "allowedUsers entry") for name in (
        "", ".", "..", "a/b", "Alice", "%2e%2e", "-x", "a" * 256)),
    *(("allowedUsers", ["alice", name], "allowedUsers") for name in ("a b", "ü")),
    ("allowedUsers", ["alice", "alice"], "allowedUsers"),
    ("identityProvider.authorizeUrl", None, "authorizeUrl must be a complete URL"),
    ("identityProvider.authorizeUrl", "http://idp.example.org/a", "authorizeUrl must be an https:// URL"),
    ("identityProvider.tokenUrl", "http://idp.example.org/token", "tokenUrl must use https"),
    ("identityProvider.userdataUrl", "http://idp.example.org/me", "userdataUrl must use https"),
    ("identityProvider.tokenUrl", "https://idp.example.org", "must be a complete URL"),
    ("identityProvider.tokenUrl", "https:///token", "must be a complete URL"),
    ("identityProvider.tokenUrl", "https://user:pw@idp.example.org/token", "must be a complete URL"),
    ("identityProvider.tokenUrl", "https://idp.example.org:port/token", "https://idp.example.org:port/token"),
    ("identityProvider.tokenUrl", "https://192.0.2.1/token", "must be a complete URL"),
    ("identityProvider.userdataUrl", "https://idp.example.org/me#x", "must be a complete URL"),
    ("identityProvider.userdataUrl", "http://hub.jupyter.svc:8081/me", "in full"),
    ("identityProvider.authorizeUrl", "https://idp.example.org /a", "authorizeUrl"),
    ("identityProvider.authorizeUrl", "https://IDP.example.org/a", "must be a complete URL"),
    # Labels with which the hub's egress rule would reach another namespace.
    # In Cilium, the source "reserved" also lifts the limit to this cluster.
    *(("identityProvider.podLabels", {"app": "x", key: value}, message) for key, value, message in (
        ("k8s:io.kubernetes.pod.namespace", "kube-system", "does not match pattern"),
        ("any:io.kubernetes.pod.namespace", "kube-system", "does not match pattern"),
        ("reserved:world", "", "does not match pattern"), ("$world", "", "does not match pattern"),
        ("reserved.world", "", "podLabels must not have the key"),
        ("io.kubernetes.pod.namespace", "kube-system", "podLabels must not have the key"),
        ("io.cilium.k8s.namespace.labels.team", "x", "podLabels must not have the key"))),
    ("identityProvider.podLabels", {"app": None, "component": None}, "podLabels"),
    ("jupyterhub.cull.maxAge", 0, "maxAge must be between 600 and 86400"),
    ("jupyterhub.cull.maxAge", 86401, "maxAge must be between 600 and 86400"),
    ("jupyterhub.cull.timeout", 0, "timeout must be at least 60"),
    ("jupyterhub.cull.timeout", 43201, "at most jupyterhub.cull.maxAge"),
    ("jupyterhub.cull.every", 0, "every must be between 30 and 600"),
    ("jupyterhub.cull.every", 86400, "every must be between 30 and 600"),
    *((f"session.{container}.resources.limits{path}", DELETE, f"session.{container}.resources.limits.{name} must be set")
      for container in ("gateway", "desktop") for path, name in (
        ("", "cpu"), (".cpu", "cpu"), (".memory", "memory"), (".ephemeral-storage", "ephemeral-storage"))),
    *((f"{owner}.resources.{resource}", value, f"{owner}.resources.{resource} must be a positive quantity")
      for owner, resource, values in (
        ("session.gateway", "limits.cpu", (0, -1, "0", "0.0", "0m")),
        ("session.desktop", "limits.cpu", (-2, "2Gi")),
        ("session.desktop", "limits.memory", ("0Gi", "4", "500m", "1.Gi", "+1Gi", "1e9", "512Ki")),
        ("session.desktop", "requests.memory", ("0Gi",)),
        ("postgres", "limits.memory", ("0Gi",)),
        ("jupyterhub.hub", "requests.memory", (0, "0", "0Gi", "+0.0", "0e5")),
        ("jupyterhub.proxy.chp", "limits.cpu", (-1,)),
      ) for value in values),
    *((f"{owner}.resources.{resource}", value, "does not match pattern")
      for owner, resource, values in (
        ("session.gateway", "limits.cpu", ("-1", "1x", "1 ", "m", "")),
        ("session.desktop", "limits.memory", ("", "-1Gi", "4GB", "4gi", "4 Gi", "4Gi\nx: y")),
        ("session.desktop", "limits.ephemeral-storage", ("-1Gi", "ten")),
        ("postgres", "requests.memory", ("-8Gi",)),
        ("jupyterhub.hub", "limits.memory", ("-1Gi", "1Gi\n", "1Zi", ".", "1e", "1 Gi", "")),
        ("jupyterhub.proxy.chp", "limits.cpu", ("1\n",)),
      ) for value in values),
    *((f"jupyterhub.{pod}.{path}", {"x": {}}, path.split(".")[-1])
      for pod in ("hub", "proxy.chp") for path in ("nodeSelector", "resources", "resources.limits")),
    *(("identityProvider.loginService", f"Sci{character}Get", "does not match pattern")
      for character in "\n\x7f\x85\u2028\u2029"),
    ("session.workspaceSize", "0Gi", "workspaceSize"),
    ("session.workspaceSize", "-1Gi", "workspaceSize"),
    ("hubStorageSize", "0", "hubStorageSize"),
    # Postgres reads each of these as "no limit".
    *(("session.database.connectionLimit", value, "connectionLimit") for value in (-1, 0)),
    *(("session.database.statementTimeout", value, "statementTimeout") for value in ("0", "0min", "-1", 0)),
    *(("session.database.tempFileLimit", value, "tempFileLimit") for value in ("-1", "0", "0MB", -1)),
    # Text that counts as true.
    ("postgres.testFixture", "false", "testFixture"),
    ("useExistingSecrets", "false", "useExistingSecrets"),
    *((f"airlock.{name}", value, name) for name in ("enabled", "drain") for value in ("false", "true", 1)),
    *((f"airlock.{name}", value, name) for name in ("dataSize", "backupSize") for value in ("", "500Mi", "20G", "20", 20, "20Gi\n")),
    *(("airlock.run.maxSeconds", value, "maxSeconds") for value in (59, 14401, 0, -3600, 3600.5, "3600", "", 2**63, True)),
    *((f"airlock.run.resources.limits.{name}", DELETE, f"missing property '{name}'") for name in ("cpu", "memory", "ephemeral-storage")),
    ("airlock.run.resources.limits", DELETE, "missing property 'limits'"),
    *((f"airlock.run.resources.{part}.{name}", value, name) for part in ("requests", "limits") for name, values in NO_QUANTITY_OF_A_RUN.items() for value in values),
    # More than the guard can multiply and Kubernetes can hold.
    *((f"airlock.{name}", value, name) for name in ("dataSize", "backupSize") for value in ("1000000000Gi", "1000000Ti", "8796093022208Ti")),
    # The hub calculates with these.
    *((f"jupyterhub.cull.{name}", value, name) for name, value in (
        ("timeout", "0x1000"), ("timeout", "3600"), ("maxAge", "43200"), ("every", "300"), ("maxAge", 43200.5))),
    ("session.database.connectionLimit", "5", "connectionLimit"),
    ("identityProvider.tokenUrl", "https://idp.example.org:65536/token", "port above 65535"),
    ("identityProvider.userdataUrl", "https://idp.example.org:99999/me", "port above 65535"),
    ("identityProvider.authorizeUrl", "https://idp.example.org:99999/a", "port above 65535"),
    ("identityProvider.tokenUrl", "https://idp.example.org:0/token", "must be a complete URL"),
    ("session.database.tempFileLimit", "1GB", "more than half of postgres.tempSize"),
    # More than the server's 32-bit count of kB, which would fail every session start.
    *(("session.database.tempFileLimit", value, "tempFileLimit") for value in ("2097152MB", "2048GB", "99999999MB", "9" * 30 + "GB")),
    ("postgres.tempSize", "6Gi", "more than half of postgres.tempSize"),
    ("postgres.tempSize", "500Mi", "tempSize"),
    ("postgres.dataSize", "500Mi", "dataSize"),
    ("postgres.auditSize", "49Gi", "auditSize must be at least 50Gi"),
    # Upstream's own safeToShowValues=false and nothing else.
    *((f"{path}global.{key}", value, "global.* must not be set") for path in ("", "jupyterhub.") for key, value in (
        ("safeToShowValues", True), ("x", {}), ("x", False), ("x", []), ("x", ""))),
    ("jupyterhub.global.safeToShowValues", DELETE, "global.* must not be set"),
    ("secrets", SECRETS, "EITHER useExistingSecrets=true OR"),
    ("sops", {"version": "3"}, "not decrypted"),
    ("secrets.other", "x", "other"),
    # Features the contract leaves out. The upstream values are locked.
    ("jupyterhub.hub.config.Authenticator.allow_all", True, "locked"),
    ("jupyterhub.hub.config.Authenticator.admin_users", ["alice"], "locked"),
    ("jupyterhub.hub.config.JupyterHub.admin_access", True, "locked"),
    ("jupyterhub.hub.allowNamedServers", True, "locked"),
    ("jupyterhub.hub.extraConfig.zzz", "c.JupyterHub.admin_access = True", "locked"),
    ("jupyterhub.hub.extraEnv.X", "value", "locked"),
    ("jupyterhub.hub.services.x", {"admin": True}, "locked"),
    ("jupyterhub.hub.loadRoles.x", {"scopes": ["admin:users"]}, "locked"),
    # Entries that look empty. Upstream registers a service, with a token, for the first.
    *(("jupyterhub.hub.services.research", value, "locked") for value in ({}, {"x": {}})),
    *(("jupyterhub.hub.loadRoles.research", value, "locked") for value in ({}, [], DELETE, "", False, 0)),
    *((f"jupyterhub.{path}", DELETE, "locked") for path in ("hub.services", "hub.loadRoles", "hub.db.url")),
    ("jupyterhub.hub.image.tag", "4.4.4@" + DIGEST, "locked"),
    ("jupyterhub.hub.containerSecurityContext.readOnlyRootFilesystem", False, "locked"),
    ("jupyterhub.singleuser.profileList", [{"display_name": "x"}], "locked"),
    ("jupyterhub.singleuser.extraContainers", [{"name": "x"}], "locked"),
    ("jupyterhub.singleuser.cloudMetadata.blockWithIptables", True, "locked"),
    ("jupyterhub.ingress.enabled", True, "locked"),
    ("jupyterhub.proxy.service.type", "LoadBalancer", "locked"),
    ("jupyterhub.prePuller.hook.enabled", True, "locked"),
    ("jupyterhub.prePuller.continuous.enabled", True, "locked"),
    ("jupyterhub.scheduling.userScheduler.enabled", True, "locked"),
    ("jupyterhub.rbac.create", True, "locked"),
    ("jupyterhub.cull.enabled", False, "locked"),
    ("jupyterhub.hub.db.type", "sqlite-memory", "locked"),
    ("jupyterhub.hub.db.pvc.storageClassName", "plain", "locked"),
    ("jupyterhub.hub.extraPodSpec", {"hostNetwork": True}, "locked"),
]
NO_SCHEMA = "--skip-schema-validation"


# Defaults that may be removed with a null, because the templates and Kubernetes
# do without them, or because that is how an operator replaces a default.
OPTIONAL = re.compile(
    r"nodeSelector|secrets|identityProvider\.podLabels\..+"
    r"|postgres\.resources\..+|(session\.\w+|airlock\.run)\.resources\.requests(\..+)?"
)


def paths(node, prefix=""):
    for key, value in node.items():
        yield prefix + key
        if isinstance(value, dict):
            yield from paths(value, f"{prefix}{key}.")


SCHEMA = json.loads((CHART / "values.schema.json").read_text())


def resolve(node):
    return SCHEMA["definitions"][node["$ref"].removeprefix("#/definitions/")] if "$ref" in node else node


def strings(node, path=""):
    """Each place in the schema that takes a string: name, name[] in a list, name{} and name{key} in a map."""
    node = resolve(node)
    if "string" in node.get("type", ""):
        yield path, node
    for key, child in node.get("properties", {}).items():
        yield from strings(child, f"{path}.{key}".lstrip("."))
    if "items" in node:
        yield from strings(node["items"], path + "[]")
    if isinstance(node.get("additionalProperties"), dict):
        yield path + "{key}", node.get("propertyNames", {})
        yield from strings(node["additionalProperties"], path + "{}")


def unconstrained(node, path=""):
    """Each place in the schema that takes a key or a value of which it says nothing."""
    node = resolve(node)
    kind = node.get("type")
    if kind is None or kind == "object" and "additionalProperties" not in node or kind == "array" and "items" not in node:
        yield path
    if isinstance(node.get("additionalProperties"), dict):
        if "pattern" not in node.get("propertyNames", {}):
            yield path + "{key}"
        yield from unconstrained(node["additionalProperties"], path + "{}")
    elif node.get("additionalProperties") is True:
        yield path
    for key, child in node.get("properties", {}).items():
        yield from unconstrained(child, f"{path}.{key}".lstrip("."))
    if "items" in node:
        yield from unconstrained(node["items"], path + "[]")


def closed(node, path=""):
    """Each map in the schema that takes the names it lists and no other."""
    node = resolve(node)
    if node.get("additionalProperties") is False:
        yield path
    for key, child in node.get("properties", {}).items():
        yield from closed(child, f"{path}.{key}".lstrip("."))


# Only the schema refuses a name it does not know, except in resources and secrets.
UNKNOWN = [f"{path}.extraEnv".lstrip(".") for path in closed(SCHEMA) if not re.search("resources$|^secrets$", path)]

# Lines that would add a manifest if a template wrote them as they are.
BREAK = "\n---\napiVersion: v1\nkind: ConfigMap\nmetadata: { name: injected }\ndata:\n  x: "


class GuardTest(unittest.TestCase):
    def refused_without_the_schema(self, values):
        """By a guard, or by the parser of a URL, which runs before."""
        result = helm_template(values, NO_SCHEMA)
        self.assertNotEqual(result.returncode, 0, "the chart rendered without the schema")
        self.assertRegex(result.stderr, r"charts/tre|include \"tre\.endpoint\"")

    def test_every_string_is_one_line(self):
        """Secrets have no pattern: Helm prints a value that does not match. _guards.tpl checks them, and the names of people."""
        defaults = yaml.safe_load((CHART / "values.yaml").read_text()) | VALID_VALUES
        cases = []
        for place, node in strings(SCHEMA):
            name = re.sub(r"\[]|{.*}", "", place)
            value = defaults
            for key in name.split("."):
                value = value.get(key, "") if isinstance(value, dict) else ""
            text = (value if isinstance(value, str) and value else "x") + BREAK
            if place.endswith("[]"):
                text = [text]
            elif place.endswith("}"):
                text = {text: "x"} if place.endswith("{key}") else {"x": text}
            base = SOPS_VALUES if name.startswith("secrets.") else VALID_VALUES
            cases.append((place, changed(name, text, base)))
            if not name.startswith("secrets."):
                with self.subTest(schema=place):
                    # One pattern from end to end: an alternative outside brackets would undo an anchor.
                    self.assertRegex(node.get("pattern", ""), r"^\^.*\$$")
                    self.assertNotIn("|", re.sub(r"\(.*\)", "", node["pattern"]))
                    # YAML 1.1 ends a line at each of these.
                    for character in "\n\r\x85\u2028\u2029":
                        for example in ("x", "1", "1Gi", "https://x", "x@y", "x/y", defaults.get(name, "x")):
                            self.assertIsNone(re.fullmatch(node["pattern"], f"{example}{character}"), example)
                            self.assertIsNone(re.fullmatch(node["pattern"], f"{example}{character}{example}"), example)
        self.assertGreater(len(cases), 30)
        with ThreadPoolExecutor(4) as pool:
            for (place, _), result in zip(cases, pool.map(lambda case: helm_template(case[1]), cases)):
                with self.subTest(line_break_in=place):
                    self.assertNotEqual(result.returncode, 0, "the chart rendered")
                    # Helm gives a wrong path for a bad key.
                    last = re.sub(r"\[]|{}", "", place).split(".")[-1]
                    self.assertIn("does not match pattern" if place.endswith("{key}") else last, result.stderr)
            for (place, _), check in zip(cases, [pool.submit(self.refused_without_the_schema, v) for _, v in cases]):
                with self.subTest(line_break_without_the_schema_in=place):
                    check.result()

    def test_every_map_says_what_it_takes(self):
        """Or a guard refuses every key that the schema does not name. Upstream's schema is not ours to rely on."""
        guarded = {"global": "global.* must not be set", "sops": "not decrypted"} | dict.fromkeys(
            ("jupyterhub", "jupyterhub.hub", "jupyterhub.proxy", "jupyterhub.proxy.chp", "jupyterhub.cull"), "a locked jupyterhub.* value")
        # The guards look at each entry of the two lists of names, see test_a_refusal_has_nothing_of_an_entry.
        self.assertEqual(set(unconstrained(SCHEMA)), {*guarded, "allowedUsers", "airlock.reviewers"})
        for path, message in guarded.items():
            with self.subTest(path=path):
                result = helm_template(changed(f"{path}.unknown", {}), NO_SCHEMA)
                self.assertNotEqual(result.returncode, 0, "the chart rendered")
                self.assertIn(message, result.stderr)

    def test_a_line_break_injects_nothing_without_schema_and_guards(self):
        """The templates quote as well."""
        def kinds(manifests):
            return sorted((m["kind"], m["metadata"]["name"]) for m in manifests)

        expected = kinds(render(VALID_VALUES))
        for name in ("email", "tls.acmeServer", "ingress.className", "ingress.controllerNamespace",
                     "storageClassName", "hubStorageSize", "dataClassification",
                     "identityProvider.loginService", "identityProvider.usernameClaim"):  # fmt: skip
            with self.subTest(path=name):
                manifests = render(changed(name, "x" + BREAK, VALID_VALUES), NO_SCHEMA, guards=False)
                self.assertEqual(kinds(manifests), expected)
        for character in "\n\x85\u2028\u2029":
            text = f"x{character}  injected: #"
            manifests = render(changed("identityProvider.loginService", text), NO_SCHEMA, guards=False)
            [data] = [m["data"] for m in manifests if m["kind"] == "ConfigMap" and m["metadata"]["name"] == "tre-hub"]
            self.assertNotIn("injected", data)
            self.assertEqual(json.loads(data["config.json"])["identityProvider"]["loginService"], text)

    def test_no_default_that_is_read_can_be_removed(self):
        """Helm drops a default for a null, and the hub or the broker would fail much later."""
        defaults = yaml.safe_load((CHART / "values.yaml").read_text())
        del defaults["jupyterhub"]  # Locked; see REFUSED.
        names = list(paths(defaults))
        with ThreadPoolExecutor(4) as pool:
            results = pool.map(lambda name: helm_template(changed(name, DELETE)), names)
            for name, result in zip(names, results):
                with self.subTest(path=name):
                    self.assertEqual(result.returncode == 0, bool(OPTIONAL.fullmatch(name)), result.stderr)
            for name, result in zip(names, pool.map(lambda name: helm_template(changed(name, DELETE), NO_SCHEMA), names)):
                with self.subTest(path_without_the_schema=name):
                    self.assertEqual(result.returncode == 0, bool(OPTIONAL.fullmatch(name)), result.stderr)

    def test_each_unsafe_value_is_refused(self):
        with ThreadPoolExecutor(4) as pool:
            results = pool.map(lambda case: helm_template(changed(*case[:2])), REFUSED)
            for (path, value, message), result in zip(REFUSED, results):
                with self.subTest(path=path, value=value):
                    self.assertNotEqual(result.returncode, 0, "the chart rendered")
                    self.assertIn(message, result.stderr)
            checks = [pool.submit(self.refused_without_the_schema, changed(*case[:2])) for case in REFUSED]
            for (path, value, _), check in zip(REFUSED, checks):
                with self.subTest(path_without_the_schema=path, value=value):
                    check.result()

    def test_an_unknown_name_changes_nothing(self):
        """The hub restarts when its settings change, so they must not have it either."""
        self.assertGreater(set(UNKNOWN), {"extraEnv", "session.desktop.extraEnv", "identityProvider.extraEnv"})
        expected = render(VALID_VALUES)
        # A guard refuses a name under airlock, see below.
        for path in {path for path in UNKNOWN if not path.startswith("airlock.")}:
            with self.subTest(path=path):
                values = changed(path, {"X": "- first: second"})
                self.assertIn("extraEnv", helm_template(values).stderr)
                self.assertEqual(render(values, NO_SCHEMA), expected)

    def test_no_guard_overlooks_a_wrong_type(self):
        """`default` takes false, 0, "" and [] for a missing value. The guards alone refuse all that the schema does."""
        defaults = yaml.safe_load((CHART / "values.yaml").read_text())
        del defaults["jupyterhub"]
        cull = [f"jupyterhub.cull.{name}" for name in ("timeout", "every", "maxAge")]
        pods = [f"jupyterhub.{pod}.{name}" for pod in ("hub", "proxy.chp") for name in (
            "nodeSelector", "resources", "resources.requests", "resources.limits", "resources.limits.cpu")]  # fmt: skip
        cases = [(path, value) for path in [*paths(defaults), "global", *cull, *pods] for value in (False, 0, "", [], "600")]
        with ThreadPoolExecutor(4) as pool:
            accepted = [case for case, result in zip(cases, pool.map(
                lambda case: helm_template(changed(*case), NO_SCHEMA), cases)) if result.returncode == 0]  # fmt: skip
            for case, result in zip(accepted, pool.map(lambda case: helm_template(changed(*case)), accepted)):
                with self.subTest(case=case):
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_hub_and_the_proxy_take_every_quantity(self):
        quantities = ("1073741824", 1073741824, "512Ki", "1.5Gi", "1Ei", "1e9", "12E6", "1E", "+1Gi", "1.", ".5", "100u", "7n", 0.5)
        for number, quantity in enumerate(quantities):
            pod, part = (("hub", "requests"), ("proxy.chp", "limits"))[number % 2]
            path = f"jupyterhub.{pod}.resources.{part}"
            for schema in ((), (NO_SCHEMA,)):
                with self.subTest(quantity=quantity, schema=not schema):
                    result = helm_template(changed(path, {"memory": quantity, "ephemeral-storage": quantity}), *schema)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_each_secret_is_required(self):
        self.assertEqual(helm_template(SOPS_VALUES).returncode, 0)
        for key in SECRETS:
            for value in (None, ""):
                with self.subTest(key=key, value=value):
                    result = helm_template(changed(f"secrets.{key}", value, SOPS_VALUES))
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"secrets.{key} is required", result.stderr)
        result = helm_template(changed("secrets.hubCookieSecret", "short", SOPS_VALUES))
        self.assertIn("64 hexadecimal characters", result.stderr)

    def test_weak_secrets_are_refused(self):
        for key in set(SECRETS) - {"hubCookieSecret", "oauthClientId"}:
            short = "x" * (15 if key == "oauthClientSecret" else 31)
            for value in (short, "x" * 40 + "\n", "x" * 20 + " " + "x" * 20):
                with self.subTest(key=key, value=value):
                    result = helm_template(changed(f"secrets.{key}", value, SOPS_VALUES))
                    self.assertNotEqual(result.returncode, 0)
                    self.assertRegex(result.stderr, rf"secrets\.{key} (must have at least|has a line break)")
                    self.assertNotIn(value.strip(), result.stderr)

        for value in ("  ", "service tre", "service-tre\n"):
            with self.subTest(key="oauthClientId", value=value):
                result = helm_template(changed("secrets.oauthClientId", value, SOPS_VALUES))
                self.assertRegex(result.stderr, r"secrets\.oauthClientId (must have no space|has a line break)")

    def test_a_secret_is_a_text(self):
        """A list or a map counts as the text that Go prints for it, which is long enough."""
        for key, secret in SECRETS.items():
            for value in ([secret], {secret: secret}, {"x": {"y": secret}}, 10**15, 1.5, True):
                with self.subTest(key=key, value=value):
                    result = helm_template(changed(f"secrets.{key}", value, SOPS_VALUES), NO_SCHEMA)
                    self.assertNotEqual(result.returncode, 0, "the chart rendered")
                    self.assertIn(f"secrets.{key} must be a text", result.stderr)
                    self.assertNotIn(secret, result.stderr)

    def test_the_temporary_file_bound_matches_the_server(self):
        """The guard's numbers are the server's, and one session stays below half the volume."""
        settings = dict(re.findall(r"(?m)^(\w+) = (\d+)$", (CHART / "files/postgres/postgresql.conf").read_text()))
        ordinary = (int(settings["max_connections"]) - int(settings["superuser_reserved_connections"])
                    - int(settings["reserved_connections"]))  # fmt: skip
        guard = (CHART / "templates/_guards.tpl").read_text()
        self.assertIn(f"$processes := add (min {ordinary} (int64 $database.connectionLimit)) {settings['max_worker_processes']} -", guard)
        # Processes, tempFileLimit, and the smallest volume: 2 x processes x limit.
        for connections, limit, smallest in ((5, "256MB", 7), (5, "1GB", 26), (24, "256MB", 16), (92, "256MB", 50), (1000, "256MB", 50)):
            values = changed("session.database.connectionLimit", connections, changed("session.database.tempFileLimit", limit))
            for size, accepted in ((smallest, True), (smallest - 1, False)):
                with self.subTest(connections=connections, limit=limit, size=size):
                    result = helm_template(changed("postgres.tempSize", f"{size}Gi", values))
                    self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_the_largest_temporary_file_limit_of_the_server_renders(self):
        """The bound is the server's own: one more is refused in the table above."""
        for limit in ("2097151MB", "2047GB"):
            with self.subTest(limit=limit):
                values = changed("postgres.tempSize", "60Ti", changed("session.database.tempFileLimit", limit))
                result = helm_template(values)
                self.assertEqual(result.returncode, 0, result.stderr)
        for limit in ("2097152MB", "2048GB"):
            for schema in ((), (NO_SCHEMA,)):
                with self.subTest(limit=limit, schema=schema):
                    values = changed("postgres.tempSize", "60Ti", changed("session.database.tempFileLimit", limit))
                    result = helm_template(values, *schema)
                    self.assertNotEqual(result.returncode, 0, "the chart rendered")
                    self.assertIn("more than PostgreSQL takes", result.stderr)

    def test_a_tre_from_before_the_temporary_volume_must_set_its_size(self):
        """Values that the chart before this volume took can need more than the default size."""
        values = changed("session.database.connectionLimit", 43, changed("postgres.dataSize", "50Gi"))
        refused = helm_template(values)
        self.assertNotEqual(refused.returncode, 0, "the chart rendered")
        self.assertIn("more than half of postgres.tempSize", refused.stderr)
        accepted = helm_template(changed("postgres.tempSize", "26Gi", values))
        self.assertEqual(accepted.returncode, 0, accepted.stderr)

    def test_only_upstreams_own_null_defaults_do_not_count(self):
        """A null that is missing from the file locks operators out; one too many hides a change."""
        [package] = (CHART / "charts").glob("jupyterhub-*.tgz")
        with tarfile.open(package) as archive:
            defaults = yaml.safe_load(archive.extractfile("jupyterhub/values.yaml"))

        def nulls(node, prefix=""):
            for key, value in node.items():
                if isinstance(value, dict):
                    yield from nulls(value, f"{prefix}{key}.")
                elif value is None:
                    yield prefix + key

        listed = (CHART / "files/upstream-null-defaults.txt").read_text().splitlines()
        self.assertEqual(listed, sorted(nulls(defaults)))

    def test_fixture_only_with_the_synthetic_classification(self):
        values = changed("postgres.testFixture", True)
        self.assertEqual(helm_template(values).returncode, 0)
        result = helm_template(changed("dataClassification", "sensitive", values))
        self.assertIn("testFixture requires dataClassification", result.stderr)

    def test_no_other_name_under_airlock_renders(self):
        """Those of docs/tre-airlock.md come with the unit that uses them. On or off, with the schema or without it."""
        for name, value in {"host": "x", "reviewer": "bob", "agent": {}, "image": "x",
                            "extraEnv": {}, "secrets": {"x": "PLAINTEXT"}, "Enabled": None}.items():  # fmt: skip
            for enabled in (True, False):
                with self.subTest(name=name, enabled=enabled):
                    values = VALID_VALUES | {"airlock": AIRLOCK | {"enabled": enabled, name: value}}
                    result = helm_template(values, NO_SCHEMA)
                    self.assertNotEqual(result.returncode, 0, "the chart rendered")
                    self.assertIn(f"airlock has keys that this version of the chart does not know: {name}", result.stderr)
                    self.assertNotIn("PLAINTEXT", result.stderr)
                    self.assertNotEqual(helm_template(values).returncode, 0, "the chart rendered with the schema")

    def test_a_run_takes_two_settings_and_three_resources(self):
        for path, message in (
            ("", "airlock.run has keys that this version of the chart does not know: more"), ("resources.", "airlock.run.resources may have requests and limits only"),
            ("resources.requests.", "airlock.run.resources.requests may have cpu, memory and ephemeral-storage only"),
            ("resources.limits.", "airlock.run.resources.limits may have cpu, memory and ephemeral-storage only"),
        ):  # fmt: skip
            for enabled in (True, False):
                with self.subTest(path=path, enabled=enabled):
                    values = changed(f"airlock.run.{path}more", "1Gi", changed("airlock.enabled", enabled, WITH_AIRLOCK))
                    result = helm_template(values, NO_SCHEMA)
                    self.assertNotEqual(result.returncode, 0, "the chart rendered")
                    self.assertIn(message, result.stderr)
                    self.assertNotEqual(helm_template(values).returncode, 0, "the chart rendered with the schema")

    def test_a_run_needs_all_three_limits(self):
        for name in ("cpu", "memory", "ephemeral-storage"):
            for enabled in (True, False):
                values = changed(f"airlock.run.resources.limits.{name}", DELETE, changed("airlock.enabled", enabled, WITH_AIRLOCK))
                result = helm_template(values, NO_SCHEMA)
                self.assertNotEqual(result.returncode, 0, "the chart rendered")
                self.assertIn(f"airlock.run.resources.limits.{name} must be set, so that one session or run cannot take a node", result.stderr)

    def test_a_run_takes_whole_numbers_of_four_units(self):
        """Without the schema too, and with a message that says which."""
        cases = [(f"{part}.{name}", value, enabled) for part in ("requests", "limits") for name, values in NO_QUANTITY_OF_A_RUN.items()
                 for value in values for enabled in (True, False)]  # fmt: skip
        with ThreadPoolExecutor(6) as pool:
            for (path, value, _), result in zip(cases, pool.map(lambda case: helm_template(
                    changed(f"airlock.run.resources.{case[0]}", case[1], changed("airlock.enabled", case[2], WITH_AIRLOCK)), NO_SCHEMA), cases)):  # fmt: skip
                with self.subTest(path=path, value=value):
                    forms = "whole cores or millicores, such as 2 or 500m" if path.endswith("cpu") else "a whole number of Mi or Gi, such as 512Mi or 4Gi"
                    self.assertNotEqual(result.returncode, 0, "the chart rendered")
                    self.assertIn(f"airlock.run.resources.{path} must be {forms}, with at most 6 digits", result.stderr)

    def test_a_run_asks_for_no_more_than_its_limits(self):
        """Else no pod of a run could be created. The defaults ask for 1 CPU and 4Gi, and have limits of 4, 16Gi and 10Gi."""
        for changes, refused in (
            ({"limits.memory": "2Gi"}, "memory (4Gi) is above airlock.run.resources.limits.memory (2Gi)"),
            ({"limits.cpu": "500m"}, "cpu (1) is above airlock.run.resources.limits.cpu (500m)"),
            ({"requests.cpu": 8}, "cpu (8) is above"), ({"requests.cpu": "4001m"}, "cpu (4001m) is above"), ({"limits.cpu": "999m"}, "cpu (1) is above"),
            ({"requests.memory": "32Gi"}, "memory (32Gi) is above"), ({"requests.ephemeral-storage": "20Gi"}, "ephemeral-storage (20Gi) is above"),
            ({"requests.memory": "16385Mi"}, "memory (16385Mi) is above"), ({"requests.ephemeral-storage": "10241Mi"}, "ephemeral-storage (10241Mi) is above"),
            ({"requests.memory": "1Gi", "limits.memory": "1023Mi"}, "memory (1Gi) is above"), ({"requests.memory": "1025Mi", "limits.memory": "1Gi"}, "memory (1025Mi) is above"),
            # The largest numbers that are accepted.
            ({"requests.memory": "999999Gi", "limits.memory": "999998Gi"}, "memory (999999Gi) is above"), ({"requests.memory": "999999Gi", "limits.memory": "999999Mi"}, "memory (999999Gi) is above"),
            ({"requests.cpu": 999999, "limits.cpu": "999998"}, "cpu (999999) is above"), ({"requests.cpu": "1000", "limits.cpu": "999999m"}, "cpu (1000) is above"),
            ({"requests.cpu": 999999, "limits.cpu": "999999"}, None), ({"requests.memory": "999999Gi", "limits.memory": "999999Gi"}, None),
            ({"requests.cpu": "999999m", "limits.cpu": 1000}, None), ({"requests.ephemeral-storage": "999999Mi", "limits.ephemeral-storage": "977Gi"}, None),
            ({"requests.cpu": "4000m"}, None), ({"requests.cpu": 4}, None), ({"limits.cpu": "1000m"}, None), ({"limits.memory": "4Gi"}, None), ({"limits.memory": "4096Mi"}, None),
            ({"requests.memory": "1Gi", "limits.memory": "1024Mi"}, None), ({"requests.memory": "1024Mi", "limits.memory": "1Gi"}, None),
            ({"requests.memory": DELETE, "limits.memory": "1Gi"}, None), ({"requests": DELETE, "limits.memory": "1Gi", "limits.cpu": "100m"}, None),
        ):  # fmt: skip
            for enabled in (True, False):
                values = changed("airlock.enabled", enabled, WITH_AIRLOCK)
                for path, value in changes.items():
                    values = changed(f"airlock.run.resources.{path}", value, values)
                for schema in ((), (NO_SCHEMA,)):
                    with self.subTest(changes=changes, enabled=enabled, schema=schema):
                        result = helm_template(values, *schema)
                        self.assertEqual(result.returncode != 0, refused is not None, result.stderr)
                        self.assertIn(f"airlock.run.resources.requests.{refused}" if refused else "", result.stderr)

    def test_the_airlock_only_with_the_synthetic_classification(self):
        real = VALID_VALUES | {"dataClassification": "sensitive"}
        self.assertEqual(helm_template(real).returncode, 0)
        for schema in ((), (NO_SCHEMA,)):
            result = helm_template(real | {"airlock": AIRLOCK}, *schema)
            self.assertNotEqual(result.returncode, 0, "the chart rendered")
            self.assertIn("airlock.enabled requires dataClassification=synthetic-and-open-only", result.stderr)

    def test_the_sizes_of_the_airlock(self):
        for data, backup, message in (
            ("20Gi", "80Gi", None), ("1Ti", "4Ti", None), ("1Ti", "4096Gi", None), ("30Gi", "120Gi", None),
            ("19Gi", "80Gi", "airlock.dataSize must be at least 20Gi"), ("1Gi", "80Gi", "airlock.dataSize must be at least 20Gi"),
            ("20Gi", "79Gi", "must be at least four times airlock.dataSize"), ("1Ti", "4095Gi", "must be at least four times airlock.dataSize"),
            ("21Gi", "80Gi", "must be at least four times airlock.dataSize"),
            ("249999Ti", "999996Ti", None), ("249999999Gi", "999999996Gi", None),
        ):  # fmt: skip
            for enabled in (True, False):
                for schema in ((), (NO_SCHEMA,)):
                    with self.subTest(data=data, backup=backup, enabled=enabled, schema=schema):
                        values = VALID_VALUES | {"airlock": AIRLOCK | {"enabled": enabled, "dataSize": data, "backupSize": backup}}
                        result = helm_template(values, *schema)
                        self.assertEqual(result.returncode == 0, message is None or not enabled, result.stderr)
                        if result.returncode:
                            self.assertIn(message, result.stderr)

    def test_the_sizes_of_the_airlock_cannot_overflow(self):
        """The data is 2^62 MiB, and four times that is 0 in 64 bits."""
        for schema, message in (((), "values don't meet the specifications of the schema"), ((NO_SCHEMA,), "airlock.dataSize must be set, as a text that matches")):
            result = helm_template(VALID_VALUES | {"airlock": AIRLOCK | {"dataSize": "4503599627370496Gi", "backupSize": "1Gi"}}, *schema)
            self.assertNotEqual(result.returncode, 0, "the chart rendered")
            self.assertIn(message, result.stderr)

    def test_the_secrets_of_the_airlock(self):
        on = SOPS_VALUES | {"airlock": AIRLOCK, "secrets": SECRETS | AIRLOCK_SECRETS}
        for schema in ((), (NO_SCHEMA,)):
            self.assertEqual(helm_template(on, *schema).returncode, 0)
            for key in AIRLOCK_SECRETS:
                with self.subTest(key=key, schema=schema):
                    self.assertIn(f"secrets.{key} is required", helm_template(changed(f"secrets.{key}", None, on), *schema).stderr)
                    for value in ("x" * 31, "x" * 40 + "\n", "x" * 20 + " " + "x" * 20, [AIRLOCK_SECRETS[key]]):
                        for enabled in (True, False):  # A weak one is refused also before it is used.
                            result = helm_template(changed(f"secrets.{key}", value, changed("airlock.enabled", enabled, on)), *schema)
                            self.assertNotEqual(result.returncode, 0, (value, enabled))
                            self.assertRegex(result.stderr, rf"{key}\b")
                            self.assertNotIn("PLAINTEXT", result.stderr)

    def test_the_host_of_the_page(self):
        """A sibling of the hub's: the same but for the first label. With the schema and without it, and only while the airlock is on."""
        lab = VALID_VALUES | {"domain": "tre.lab.example", "existingHubHost": "hub.lab.example"}
        form, sibling = "airlock.domain must be set, as a lower-case host name", "airlock.domain must be a sibling of domain"
        long = ".".join(["l" * 47] * 4)
        cases = [
            (lab, "tre-airlock.lab.example", None), (lab, "review.lab.example", None), (lab, "x.lab.example", None),
            # The two of the contract, and others that share only a part.
            (lab, "review.other.example", sibling), (lab, "review.extra.lab.example", sibling), (lab, "lab.example", sibling), (lab, "review.example", sibling),
            (lab, "airlock.tre.lab.example", sibling), (lab, "review.xlab.example", sibling), (lab, "reviewlab.example", sibling), (lab, "tre.lab.example", sibling), (lab, "review", sibling),
            (lab, "hub.lab.example", "airlock.domain must differ from the existing hub's host"),
            *((lab, value, form) for value in ("", "Review.lab.example", "review.lab.example.", ".lab.example", "review.lab.example:443", "https://review.lab.example", "-review.lab.example",
                                               "review_x.lab.example", "*.lab.example", "review.lab.example/x", "r\u00e9view.lab.example")),
            (lab | {"domain": "a.b"}, "c.b", None), (lab | {"domain": "a.b"}, "c.d", sibling),
            # Each label by the rule of the DNS: 1 to 63 signs, and no hyphen at either end.
            (lab, "a--b.lab.example", None), (lab, "0.lab.example", None), (lab, f"{'x' * 63}.lab.example", None),
            *((lab, value, form) for value in ("review-.lab.example", "-.lab.example", f"{'x' * 64}.lab.example", "review..lab.example", "review.-lab.example", "review.lab-.example", f"review.{'x' * 64}.example")),
            # And 253 for the whole name.
            (lab | {"domain": f"t.{long}"}, f"{'x' * 61}.{long}", None), (lab | {"domain": f"t.{long}"}, f"{'x' * 62}.{long}", form),
        ]  # fmt: skip
        with ThreadPoolExecutor(6) as pool:
            for enabled in (True, False):
                for schema in ((), (NO_SCHEMA,)):
                    for (base, domain, message), result in zip(cases, pool.map(lambda case: helm_template(
                            case[0] | {"airlock": AIRLOCK | {"enabled": enabled, "domain": case[1]}}, *schema), cases)):  # fmt: skip
                        with self.subTest(domain=domain, enabled=enabled, schema=schema):
                            if schema or domain.isascii():
                                self.assertEqual(result.returncode == 0, message is None or not enabled, result.stderr)
                            else:
                                self.assertNotEqual(result.returncode, 0)
                            if schema and result.returncode:
                                self.assertIn(message, result.stderr)

    def test_the_reviewers(self):
        empty, unknown, no_name = "airlock.reviewers must list at least one user", "is not in allowedUsers", "must be a name, a text that is not empty"
        ascii_only = "must be a name of printable ASCII characters, without a space"
        cases = [(["bob"], None), (["alice@example.org", "bob"], None), ([], empty), (["carol"], unknown), (["bob", "carol"], unknown), (["Bob"], unknown), (["bob "], ascii_only), ([" "], ascii_only), (["bob", "a b"], ascii_only), (["b\u00f6b"], ascii_only), (["bob\u00a0"], ascii_only), ([""], no_name), (["bob", ""], no_name),
                 (["bob", "bob"], "airlock.reviewers entry 2 is there a second time"), (["bob", "alice@example.org", "bob"], "airlock.reviewers entry 3 is there a second time"),
                 *(([value], no_name) for value in (7, 0, True, False, None, ["bob"], [], {}, {"password": "PLAINTEXT"}, [{"password": "PLAINTEXT"}])), (["bob", {"password": "PLAINTEXT"}], no_name)]  # fmt: skip
        for reviewers, message in cases:
            for enabled in (True, False):
                with self.subTest(reviewers=reviewers, enabled=enabled):
                    result = helm_template(VALID_VALUES | {"airlock": AIRLOCK | {"enabled": enabled, "reviewers": reviewers}}, NO_SCHEMA)
                    # What is no name stays out at any time.
                    self.assertEqual(result.returncode == 0, message is None or not enabled and message in (empty, unknown), result.stderr)
                    self.assertNotIn("PLAINTEXT", result.stderr)
                    if result.returncode:
                        self.assertIn(message, result.stderr)
            if message:
                self.assertNotEqual(helm_template(VALID_VALUES | {"airlock": AIRLOCK | {"reviewers": reviewers}}).returncode, 0)
        for name, value, kind in (("reviewers", "bob", "slice"), ("reviewers", DELETE, "slice"), ("domain", 1, "string"), ("domain", DELETE, "string")):
            for enabled in (True, False):
                result = helm_template(changed(f"airlock.{name}", value, changed("airlock.enabled", enabled, WITH_AIRLOCK)), NO_SCHEMA)
                self.assertIn(f"airlock.{name} must be set, as a {kind}", result.stderr)

    def test_a_refusal_has_nothing_of_an_entry(self):
        """Of both lists, with the schema and without it, and also while the airlock is off."""
        def refused(name, entry, enabled, schema):
            lists = {"allowedUsers": ["bob"], "reviewers": ["bob"], name: ["bob", entry]}
            result = helm_template(VALID_VALUES | {"allowedUsers": lists["allowedUsers"], "airlock": AIRLOCK | {"enabled": enabled, "reviewers": lists["reviewers"]}}, *schema)
            return result.returncode, result.stdout + result.stderr

        cases = list(itertools.product(("allowedUsers", "reviewers"), (NO_NAMES | {"a name of nobody": "7071"}).items(), (True, False), ((), (NO_SCHEMA,))))
        with ThreadPoolExecutor(4) as pool:
            for (name, (what, entry), enabled, schema), (status, output) in zip(cases, pool.map(lambda case: refused(case[0], case[1][1], *case[2:]), cases), strict=True):
                with self.subTest(name=name, what=what, enabled=enabled, schema=schema):
                    if entry == "7071" and (name == "allowedUsers" or not enabled):
                        self.assertEqual(status, 0)
                        continue
                    self.assertNotEqual(status, 0)
                    self.assertEqual(told_of(output), [])
                    # Counted from 1. Also with the schema it is the guard that says so: Helm counts from 0.
                    self.assertRegex(output, rf"charts/tre: (airlock\.)?{name} entry 2 (must be a name|is not in allowedUsers|has )")
        # Nor has one of a name in another form, or of a list that is none.
        for changes in ({"allowedUsers": ["bob", "Mallory"]}, {"allowedUsers": {"Mallory": "line\nbreak"}}, {"allowedUsers": "Mallory\n"}, {"airlock": AIRLOCK | {"reviewers": {"Mallory": "line\nbreak"}}}, {"airlock": AIRLOCK | {"reviewers": "Mallory\n"}}):
            for schema in ((), (NO_SCHEMA,)):
                with self.subTest(changes=changes, schema=schema):
                    result = helm_template(VALID_VALUES | changes, *schema)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("Mallory", result.stdout + result.stderr)
                    if schema:
                        self.assertRegex(result.stderr, "allowedUsers entry 2 must be a user name|(allowedUsers|airlock.reviewers) must be set, as a slice")

    def test_the_airlock_needs_kubernetes_1_30(self):
        for version, accepted in (("1.29.15", False), ("1.29.15+k3s1", False), ("1.30.0", True), ("1.30.14-gke.100", True), ("1.37.4+k3s1", True)):
            for enabled in (True, False):
                with self.subTest(version=version, enabled=enabled):
                    result = helm_template(VALID_VALUES | {"airlock": AIRLOCK | {"enabled": enabled}}, "--kube-version", version)
                    self.assertEqual(result.returncode == 0, accepted or not enabled, result.stderr)
                    if result.returncode:
                        self.assertIn("airlock.enabled requires Kubernetes 1.30 or later", result.stderr)

    def test_defaults_and_wrong_namespace_do_not_render(self):
        self.assertNotEqual(helm_template({}).returncode, 0)
        result = helm_template(VALID_VALUES, namespace="jupyter")
        self.assertIn("must be installed into the namespace tre", result.stderr)

    def test_a_missing_gate_script_does_not_render(self):
        result = helm_template(VALID_VALUES, gate_script=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tre_gate.py", result.stderr)

    def test_the_paths_an_operator_may_set_do_render(self):
        values = VALID_VALUES
        for path, value in {
            "jupyterhub.hub.resources": {"requests": {"cpu": "1"}},
            "jupyterhub.hub.nodeSelector": {"pool": "tre"},
            "jupyterhub.proxy.chp.resources": {"requests": {"cpu": "1"}},
            "jupyterhub.proxy.chp.nodeSelector": {"pool": "tre"},
            "hubStorageSize": "2Gi",
            "session.desktop.resources": {
                "requests": {"cpu": "500m", "memory": "1.5Gi"},
                "limits": {"cpu": 2.5, "memory": "4G", "ephemeral-storage": "10Gi"},
            },
            "identityProvider.tokenUrl": "https://idp.example.org:65535/token",
            "jupyterhub.cull.timeout": 3600,
            "jupyterhub.cull.every": 60,
            "jupyterhub.cull.maxAge": 7200,
        }.items():
            values = changed(path, value, values)
        result = helm_template(values)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()

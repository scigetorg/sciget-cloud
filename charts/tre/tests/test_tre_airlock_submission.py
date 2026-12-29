"""What charts/tre renders for the controller, and its intake: units 3 to 5 of docs/tre-airlock.md."""
import hashlib
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import leaks
import tre_render
import yaml
from test_tre_airlock_records import ON, SOPS_VALUES
from test_tre_hub_files import tre_db
from test_tre_render import DNS, DROP_ALL, IN_DATA, IN_THE_CONTRACT, IN_TRE, LOAD_JOB, NAMESPACE, SESSION, contract_peers, expect, peer, read_policy
from tre_render import AIRLOCK_SECRETS, CHART, SECRETS, VALID_VALUES, helm_template, render

CONTRACT = (CHART.parents[1] / "docs/tre-airlock.md").read_text()
CONTROLLER = {"app": "airlock-controller"}
WEAK = ("", "x" * 31, "x" * 20 + " " + "x" * 20, "x" * 40 + "\n", "é" * 40)


def load(name, **modules):
    """A script of the chart, with the other ones that it imports."""
    spec = importlib.util.spec_from_file_location(name, CHART / f"files/{name}.py")
    module = importlib.util.module_from_spec(spec)
    others = {"tre_db": tre_db, "psycopg2": tre_db.psycopg2, **modules}
    with mock.patch.dict(sys.modules, others):
        spec.loader.exec_module(module)
        imported = {name: found for name, found in sys.modules.items() if name not in others}
    # The patch also takes back what was imported first in here, such as http.client: a test would then patch another copy of it.
    sys.modules.update(imported)
    return module


evidence = load("airlock_evidence")
kubernetes = load("airlock_kubernetes")
runs = load("airlock_runs", airlock_kubernetes=kubernetes)
check = load("airlock_check")
execution = load("airlock_execution", airlock_check=check, airlock_evidence=evidence, airlock_kubernetes=kubernetes, airlock_runs=runs)
controller = load("airlock_controller", airlock_execution=execution, airlock_kubernetes=kubernetes, airlock_runs=runs)
SCRIPTS = ("airlock_check.py", "airlock_controller.py", "airlock_evidence.py", "airlock_execution.py", "airlock_kubernetes.py", "airlock_runs.py", "tre_db.py")
RIGHTS = {"tre-airlock": ("ServiceAccount",), "tre-run": ("Role", "RoleBinding")}


def by_place(manifests):
    return {(m["kind"], m["metadata"].get("namespace"), m["metadata"]["name"]): m for m in manifests}


def secret(name, key):
    return {"secretKeyRef": {"name": name, "key": key}}


def variables(container):
    assert "envFrom" not in container
    return {entry["name"]: entry.get("value", entry.get("valueFrom")) for entry in container.get("env", [])}


class SubmissionRenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.on, cls.off = by_place(render(SOPS_VALUES | ON)), by_place(render(SOPS_VALUES | {"nodeSelector": ON["nodeSelector"]}))
        cls.deployment = cls.on["Deployment", "tre-airlock", "airlock-controller"]["spec"]
        cls.template = cls.deployment["template"]
        [cls.container] = cls.template["spec"]["containers"]

    def changed(self, **values):
        return by_place(render(SOPS_VALUES | ON | values))

    def test_these_objects_and_no_other(self):
        added = {place for place in self.on if place[2] == "airlock-controller"}
        expected = {"tre-airlock": ("CiliumNetworkPolicy", "ConfigMap", "Deployment", *RIGHTS["tre-airlock"]), "tre-run": RIGHTS["tre-run"]}
        self.assertEqual(added, {(kind, namespace, "airlock-controller") for namespace, kinds in expected.items() for kind in kinds})
        changed = {place for place in self.on if place in self.off and self.on[place] != self.off[place]}
        of_the_hub = {("CiliumNetworkPolicy", "tre", "hub"), ("ConfigMap", "tre", "tre-hub"), ("Secret", "tre", "tre-secrets")}
        self.assertEqual(changed, of_the_hub | {(kind, "tre-data", name) for kind, name in (
            ("CiliumNetworkPolicy", "postgres"), ("ConfigMap", "tre-postgres-scripts"), ("ConfigMap", "tre-postgres-config"), ("StatefulSet", "tre-postgres"), ("Secret", "tre-data-secrets"))})  # fmt: skip

    def test_the_policies_are_the_rows_of_the_contract(self):
        rows = [[cell.strip() for cell in line.strip("|").split("|")]
                for line in CONTRACT[CONTRACT.index("## Network"):CONTRACT.index("## Identity")].splitlines() if line.startswith("| ")]  # fmt: skip
        [(policy, namespace, receives, connects)] = [row[1:] for row in rows if row[0] == "airlock controller"]
        self.assertEqual((policy, namespace, receives), ("`airlock-controller`", "`tre-airlock`", "nothing"))
        names = {"airlock Postgres": {"app": "airlock-postgres"}, "Postgres": IN_THE_CONTRACT["Postgres"]}
        with mock.patch.dict(IN_THE_CONTRACT, names):
            documented = set(contract_peers(connects))
        found = read_policy(self.on["CiliumNetworkPolicy", "tre-airlock", "airlock-controller"])
        self.assertEqual(found, (CONTROLLER, set(), documented))
        api = ("Entities", "kube-apiserver")
        self.assertEqual(documented, expect(
            (api, "443/TCP"), (api, "6443/TCP"), (IN_DATA | {"app": "tre-postgres"}, "5432/TCP"), ({"app": "airlock-postgres"}, "5432/TCP"), *DNS))

        [added] = [row[1] for row in rows if row[0] == "Postgres"]
        self.assertEqual(added, "may receive from every pod in `tre-run` and from the airlock controller, TCP 5432")
        postgres = ("CiliumNetworkPolicy", "tre-data", "postgres")
        (labels, before, _), (same, after, egress) = read_policy(self.off[postgres]), read_policy(self.on[postgres])
        self.assertEqual((labels, before < after, egress), (same, True, set()))
        self.assertEqual(after - before, expect(({NAMESPACE: "tre-airlock"} | CONTROLLER, "5432/TCP"), ({NAMESPACE: "tre-run"}, "5432/TCP")))
        self.assertIn((*peer(IN_TRE | SESSION), "5432/TCP"), before)
        self.assertIn((*peer(LOAD_JOB), "5432/TCP"), before)

    def test_the_names_that_the_controller_may_resolve(self):
        rules = [rule for rule in self.on["CiliumNetworkPolicy", "tre-airlock", "airlock-controller"]["spec"]["egress"] if "rules" in rule["toPorts"][0]]
        self.assertEqual([rule["toPorts"][0]["rules"] for rule in rules], [{"dns": [{"matchPattern": "**.cluster.local"}]}])

    def test_one_controller_that_is_locked_down(self):
        self.assertEqual((self.deployment["replicas"], self.deployment["strategy"]), (1, {"type": "Recreate"}))
        self.assertEqual(self.deployment["selector"]["matchLabels"], CONTROLLER)
        self.assertLessEqual(CONTROLLER.items(), self.template["metadata"]["labels"].items())
        pod = self.template["spec"]
        self.assertEqual(set(pod), {"serviceAccountName", "automountServiceAccountToken", "enableServiceLinks", "dnsConfig", "nodeSelector", "securityContext", "containers", "volumes"})
        self.assertEqual((pod["serviceAccountName"], pod["automountServiceAccountToken"]), ("airlock-controller", True))
        self.assertIs(self.on["ServiceAccount", "tre-airlock", "airlock-controller"]["automountServiceAccountToken"], False)
        self.assertIs(pod["enableServiceLinks"], False)
        self.assertEqual(pod["dnsConfig"], {"options": [{"name": "ndots", "value": "1"}]})
        self.assertEqual(pod["nodeSelector"], {"pool": "tre"})
        self.assertEqual(pod["securityContext"], {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000, "seccompProfile": {"type": "RuntimeDefault"}})
        self.assertEqual(self.container["securityContext"], DROP_ALL | {"capabilities": {"drop": ["ALL"]}})
        self.assertEqual(self.container["resources"], {"requests": {"cpu": "100m", "memory": "256Mi"}, "limits": {"cpu": "1", "memory": "1Gi"}})
        hub = yaml.safe_load((CHART / "values.yaml").read_text())["jupyterhub"]["hub"]["image"]
        self.assertEqual(self.container["image"], f"{hub['name']}:{hub['tag']}")
        self.assertRegex(self.container["image"], r"@sha256:[a-f0-9]{64}$")
        self.assertEqual(pod["volumes"], [{"name": "files", "configMap": {"name": "airlock-controller"}}])
        self.assertEqual(self.container["volumeMounts"], [{"name": "files", "mountPath": "/etc/airlock-controller", "readOnly": True}])
        self.assertEqual(controller.CONFIG.parent.as_posix(), "/etc/airlock-controller")

    def test_the_controller_gets_the_two_keys_that_it_uses(self):
        self.assertEqual(variables(self.container), {
            "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1", "AIRLOCK_DRAIN": "false",
            "AIRLOCK_CONTROLLER_PASSWORD": secret("tre-airlock-secrets", "controller-password"),
            "TRE_AIRLOCK_PASSWORD": secret("tre-airlock-secrets", "postgres-airlock-password"),
        })  # fmt: skip
        self.assertEqual(set(controller.PASSWORDS), {name for name, value in variables(self.container).items() if isinstance(value, dict)})

    def test_the_configuration_is_the_list_the_limits_the_class_and_two_addresses(self):
        data = self.on["ConfigMap", "tre-airlock", "airlock-controller"]["data"]
        self.assertEqual(json.loads(data["config.json"]), {
            "allowedUsers": VALID_VALUES["allowedUsers"], "connectionLimit": 5, "statementTimeout": "30min", "tempFileLimit": "256MB", "dataClassification": "synthetic-and-open-only",
            "tre": {"host": "tre-postgres.tre-data.svc.cluster.local", "port": 5432, "database": "tre"},
            "records": {"host": "airlock-postgres.tre-airlock.svc.cluster.local", "port": 5432, "database": "airlock"},
        })  # fmt: skip
        for name in SCRIPTS:
            self.assertEqual(data[name].rstrip("\n"), (CHART / "files" / name).read_text().rstrip("\n"))
        self.assertEqual(set(data), {"config.json", *SCRIPTS})
        limits = {"connectionLimit": 3, "statementTimeout": "7min", "tempFileLimit": "64MB"}
        config = json.loads(self.changed(session={"database": limits})["ConfigMap", "tre-airlock", "airlock-controller"]["data"]["config.json"])
        self.assertEqual({name: config[name] for name in limits}, limits)

    def test_the_rights_are_those_of_the_contract_word_for_word(self):
        table = CONTRACT[CONTRACT.index("**1. RBAC.**"):CONTRACT.index("**2. Admission.**")]
        rows = [re.fullmatch(r"\| `(\w+)`(?: \(`(\w+)`\))?(?:, only the one named `([\w-]+)`)? \| (.+) \|", line) for line in table.splitlines() if line.startswith("| `")]
        documented = [{"apiGroups": [row[2] or ""], "resources": [row[1]], "verbs": re.findall(r"`(\w+)`", row[4])} | ({"resourceNames": [row[3]]} if row[3] else {}) for row in rows]
        self.assertEqual(len(documented), 3)
        self.assertEqual(self.on["Role", "tre-run", "airlock-controller"]["rules"], documented)
        binding = self.on["RoleBinding", "tre-run", "airlock-controller"]
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "airlock-controller"})
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": "airlock-controller", "namespace": "tre-airlock"}])
        # And nobody else gets anything there, nor this one anything elsewhere.
        for (kind, namespace, name), manifest in self.on.items():
            if kind in ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding") and name != "airlock-controller":
                self.assertNotRegex(json.dumps(manifest), "tre-run|airlock", name)
                self.assertNotIn(namespace, ("tre-run", "tre-airlock"))

    def test_what_replaces_the_pods(self):
        """A new password, `drain` and another script. The list of users does not: the controller restarts by itself for that."""
        scripts = {name: (CHART / "files" / name).read_text() for name in SCRIPTS}
        text = json.dumps(scripts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        for sign in "&<>":  # As Go writes them.
            text = text.replace(sign, f"\\u{ord(sign):04x}")
        self.assertEqual(self.template["metadata"]["annotations"]["checksum/scripts"], hashlib.sha256(text.encode()).hexdigest())

        def templates(manifests):
            return [manifests[place]["spec"]["template"] for place in (
                ("Deployment", "tre-airlock", "airlock-controller"), ("StatefulSet", "tre-data", "tre-postgres"), ("Deployment", None, "hub"))]  # fmt: skip

        before = templates(self.on)
        for values, replaced in (
            ({"airlock": ON["airlock"] | {"drain": True}}, [True, False, False]), ({"allowedUsers": ["bob"]}, [False, False, False]),
            ({"secrets": SECRETS | AIRLOCK_SECRETS | {"postgresAirlockPassword": "x" * 40}}, [True, True, False]),
            ({"secrets": SECRETS | AIRLOCK_SECRETS | {"airlockControllerPassword": "x" * 40}}, [True, False, False]),
        ):  # fmt: skip
            self.assertEqual([old != new for old, new in zip(before, templates(self.changed(**values)), strict=True)], replaced, list(values))

    def test_the_bootstrap_of_the_tre_database_knows_that_the_airlock_is_on(self):
        def bootstrap(manifests):
            [container] = manifests["StatefulSet", "tre-data", "tre-postgres"]["spec"]["template"]["spec"]["initContainers"]
            return variables(container)

        added = {"TRE_AIRLOCK": "true", "TRE_AIRLOCK_PASSWORD": secret("tre-data-secrets", "postgres-airlock-password")}
        self.assertEqual(bootstrap(self.on), bootstrap(self.off) | added)
        self.assertFalse(added.keys() & bootstrap(self.off).keys())
        for manifests, there, gone in ((self.on, "airlock.sql", "airlock_off.sql"), (self.off, "airlock_off.sql", "airlock.sql")):
            scripts = manifests["ConfigMap", "tre-data", "tre-postgres-scripts"]["data"]
            self.assertIn(there, scripts)
            self.assertNotIn(gone, scripts)

    def access(self, manifests, config, name):
        """The rules in one file for logins."""
        lines = manifests["ConfigMap", "tre-data", config]["data"][name].splitlines()
        return [line.split() for line in lines if line and not line.startswith("#")]

    def test_only_the_controller_can_log_in_while_research_sessions_are_shut_out(self):
        """What server.sh does not touch, and what it takes away during a cleanup of the shared catalogs."""
        def rule(login):
            return ["hostssl", "tre", login, "all", "scram-sha-256"]

        door = ["include_if_exists", "/var/run/postgresql/pg_hba_sessions.conf"]
        for manifests, trusted, research in ((self.off, [], []), (self.on, ["tre_airlock"], ["+tre_run_writer"])):
            self.assertEqual(self.access(manifests, "tre-postgres-config", "pg_hba.conf"), [
                ["local", "all", "postgres", "peer"], *map(rule, ["tre_owner", "tre_broker", *trusted]), door, ["host", "all", "all", "all", "reject"]])
            self.assertEqual(self.access(manifests, "tre-postgres-scripts", "pg_hba_sessions.conf"), [rule(login) for login in ["+tre_reader", *research]])

    def test_a_login_rule_cannot_be_lost_unseen(self):
        """The template puts the one of the controller after that of the broker. When it does not find that, it stops."""
        with tempfile.TemporaryDirectory() as scratch:
            chart = pathlib.Path(scratch) / "tre"
            shutil.copytree(CHART, chart, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            rules = chart / "files/postgres/pg_hba.conf"
            rules.write_text(rules.read_text().replace("tre_broker  ", "tre_broker "))
            with mock.patch.object(tre_render, "CHART", chart):
                self.assertEqual(helm_template(SOPS_VALUES).returncode, 0)
                result = helm_template(SOPS_VALUES | ON)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must have the rule of tre_broker once", result.stderr)

    def test_the_password_is_in_two_secrets_and_nowhere_else(self):
        password = AIRLOCK_SECRETS["postgresAirlockPassword"]
        found = {place for place, manifest in self.on.items() if password in json.dumps(manifest)}
        self.assertEqual(found, {("Secret", "tre-data", "tre-data-secrets"), ("Secret", "tre-airlock", "tre-airlock-secrets")})
        for place in found:
            self.assertTrue(self.on[place]["stringData"].get("postgres-airlock-password") == password, place)
        self.assertNotIn("postgres-airlock-password", set(self.off["Secret", "tre-data", "tre-data-secrets"]["stringData"]))

    def test_the_policy_comes_first_and_the_controller_last(self):
        def wave(kind, namespace="tre-airlock"):
            return int(self.on[kind, namespace, "airlock-controller"]["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0))

        self.assertLess(wave("CiliumNetworkPolicy"), wave("ConfigMap"))
        for place in (("ConfigMap",), *((kind, namespace) for namespace, kinds in RIGHTS.items() for kind in kinds)):
            self.assertLess(wave(*place), wave("Deployment"))

    def test_nothing_that_the_controller_has_stays_when_the_airlock_is_off(self):
        for (kind, namespace, name), manifest in self.on.items():
            if name == "airlock-controller":
                self.assertNotIn("argocd.argoproj.io/sync-options", manifest["metadata"].get("annotations", {}), kind)

    def test_the_bootstrap_refuses_a_weak_or_missing_password(self):
        script = CHART / "files/postgres/bootstrap.sh"
        names = ["TRE_SUPERUSER_PASSWORD", "TRE_OWNER_PASSWORD", "TRE_BROKER_PASSWORD", "TRE_AIRLOCK_PASSWORD"]
        base = {"PATH": "/usr/bin:/bin", "TRE_DATA_CLASSIFICATION": "x", "TRE_TEST_FIXTURE": "false", "TRE_AIRLOCK": "true"} | dict.fromkeys(names, "x" * 32)
        expected = "TRE_AIRLOCK_PASSWORD must have at least 32 characters and no space or line break\n"
        for case, value in enumerate((None, *WEAK)):
            env = {name: text for name, text in (base | {"TRE_AIRLOCK_PASSWORD": value}).items() if text is not None}
            done = subprocess.run(["bash", script], env=env, capture_output=True, text=True, check=False)
            secrets_to_hide = ("x" * 32, *((value,) if isinstance(value, str) and value else ()))
            leaks.without(self, done.stdout + done.stderr, secrets_to_hide)
            self.assertTrue(done.returncode == 1 and done.stderr == expected, f"case {case}: rc={done.returncode} stderr_len={len(done.stderr)}")


class ControllerTest(unittest.TestCase):
    """The parts that need no database. verify_airlock_tre_db.py has the rest."""

    def test_the_numbers_are_those_of_the_contract(self):
        """A test with a clock of its own cannot see a wrong one."""
        for text, value in (
            (r"makes a pass every (\d+) seconds", controller.PASS_SECONDS), (r"at most (\d+) in a\s+pass", controller.ROWS_IN_A_PASS),
            (r"32 KiB, (\d+) characters in a line", controller.LINE_LENGTH), (r"with a tab counted as (\d+)", controller.TAB_LENGTH),
        ):  # fmt: skip
            self.assertEqual(int(re.search(text, CONTRACT)[1]), value, text)

    def test_weak_and_missing_passwords(self):
        good = dict.fromkeys(controller.PASSWORDS, "x" * 32)
        found = controller.read_passwords(good | {"PATH": "x"})
        self.assertEqual(set(found), set(good))
        self.assertEqual([key for key in good if found[key] != good[key]], [])
        for name in controller.PASSWORDS:
            for case, value in enumerate((None, *WEAK)):
                environ = {key: text for key, text in (good | {name: value}).items() if text is not None}
                with self.assertRaises(SystemExit) as refusal:
                    controller.read_passwords(environ)
                text = str(refusal.exception)
                secrets_to_hide = ("x" * 32, *((value,) if isinstance(value, str) and value else ()))
                leaks.without(self, text, secrets_to_hide)
                self.assertTrue(f": {name}. " in text, f"case {case}: missing name {name} in refusal (len={len(text)})")

    def test_who_submitted(self):
        users = ["alice@example.org", "bob"]
        prefix = tre_db.role_prefix("bob")
        self.assertEqual(controller.requester(prefix + "_0123abcd", users), "bob")
        self.assertEqual(controller.requester(tre_db.role_prefix(users[0]) + "_00000000", users), users[0])
        for role in (prefix, prefix + "_0123abc", prefix + "_0123abcde", prefix + "_0123ABCD", prefix + "_0123abcd\n", "x" + prefix + "_0123abcd",
                     tre_db.role_prefix("carol") + "_0123abcd", "tre_owner", "postgres", ""):  # fmt: skip
            self.assertIsNone(controller.requester(role, users), role)

    def test_the_code_is_ascii(self):
        purpose = "Counts by year"
        for number in [*range(0x20, 0x7f), 0x0a, 0x09]:
            self.assertIsNone(controller.fault(f"a{chr(number)}b", purpose), hex(number))
        for number in (*range(1, 9), *range(0x0b, 0x20), 0x7f, 0x80, 0x85, 0xa0, 0xad, 0xe9, 0x37e, 0x200b, 0x2028, 0x202e, 0xfeff, 0x1f600):
            for code in (chr(number), f"SELECT 1;\n{chr(number)}", f"x{chr(number)}\n"):
                self.assertEqual(controller.fault(code, purpose), "the code has a character that is not allowed", hex(number))

    def test_the_length_of_a_line(self):
        for line, allowed in (
            ("x" * 200, True), ("x" * 201, False), ("\t" * 25, True), ("\t" * 25 + "x", False), ("x\t" + "x" * 191, True), ("x\t" + "x" * 192, False),
        ):  # fmt: skip
            for code in (line, f"a\n{line}", f"{line}\nb", f"a\n{line}\n"):
                self.assertEqual(controller.fault(code, "Counts"), None if allowed else "the code has a line of more than 200 characters", (line, code))
        self.assertIsNone(controller.fault("\n".join(["x" * 200] * 100), "Counts"))

    def test_the_purpose_is_a_sentence_in_latin_letters(self):
        allowed = {*range(0x20, 0x7f), 0x0a, *range(0xc0, 0x180)} - {0xd7, 0xf7}
        for number in [*range(1, 0x250), 0x300, 0x3b1, 0x430, 0x200b, 0x2013, 0x2019, 0x202e, 0x2028, 0xfeff, 0xff21, 0x1f600]:
            expected = None if number in allowed else "the purpose has a character that is not allowed"
            for purpose in (f"a{chr(number)}b", f"ab{chr(number)}"):
                self.assertEqual(controller.fault("SELECT 1", purpose), expected, hex(number))

    def test_a_connection_that_is_lost_is_noticed_at_both_ends(self):
        settings = {"allowedUsers": [], "tre": {"host": "h", "port": 5, "database": "d"}, "dataClassification": "x"} | dict.fromkeys(("connectionLimit", "statementTimeout", "tempFileLimit"))
        made = controller.Controller(settings, {"TRE_AIRLOCK_PASSWORD": "secret"}, False, None)
        with mock.patch.object(tre_db.psycopg2, "connect", mock.MagicMock(), create=True) as connect:
            connection = made.connect("tre")
        self.assertIs(connection.autocommit, True)
        self.assertEqual(connect.call_count, 1)
        args, kwargs = connect.call_args
        self.assertEqual(len(args), 0, "unexpected positional arguments to connect")
        expected_kwargs = {
            "host": "h", "port": 5, "dbname": "d", "user": "tre_airlock", "password": "secret", "sslmode": "require", "channel_binding": "require",
            "application_name": "airlock-controller", "connect_timeout": 10, "tcp_user_timeout": 30000,
            "keepalives_idle": 30, "keepalives_interval": 10, "keepalives_count": 3,
            "options": "-c statement_timeout=30000 -c tcp_keepalives_idle=30 -c tcp_keepalives_interval=10 -c tcp_keepalives_count=3",
        }
        missing = sorted(set(expected_kwargs) - set(kwargs))
        extra = len(set(kwargs) - set(expected_kwargs))
        self.assertTrue(not missing and extra == 0, f"connect keyword mismatch: expected {len(expected_kwargs)} keys, got {len(kwargs)}, missing={missing}")
        self.assertEqual([key for key, value in expected_kwargs.items() if kwargs[key] != value], [])


if __name__ == "__main__":
    unittest.main()

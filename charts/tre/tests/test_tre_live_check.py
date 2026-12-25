"""The parts of live_check.py that need no cluster."""
import contextlib
import io
import json
import pathlib
import re
import socket
import subprocess
import sys
import unittest
from unittest import mock

import live_check
from live_check import POLICIES, CannotCheck, Report
from test_tre_wiring import helm
from tre_render import VALID_VALUES, render

ROOT = pathlib.Path(__file__).resolve().parents[3]
DIGEST = "@sha256:" + "a" * 64


def pod(name="jupyter-alice", namespace="tre", user="alice", ready=True, labels=None, **spec):
    return {
        "metadata": {"name": name, "namespace": namespace, "annotations": {live_check.USERNAME: user},
                     "labels": live_check.SESSION_LABELS if labels is None else labels},
        "spec": {"containers": []} | spec,
        "status": {"phase": "Running", "podIPs": [{"ip": "10.1.0.9"}],
                   "conditions": [{"type": "Ready", "status": "True" if ready else "False"}]},
    }  # fmt: skip


def printed(action):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = action()
    return result, out.getvalue()


class ReportTest(unittest.TestCase):
    def test_every_check_runs_and_a_failure_decides_the_exit_status(self):
        report = Report()

        def run():
            report.check("first", False, "why")
            with report.section("broken"):
                raise CannotCheck("no tool")
            report.check("last", True)
            return report.finish()

        status, out = printed(run)
        self.assertEqual(status, 1)
        self.assertIn("FAIL first: why", out)
        self.assertIn("CannotCheck: no tool", out)
        self.assertIn("ok   last", out)
        self.assertIn("FAILED: 2 of 3 checks", out)

    def test_manual_checks_are_no_failure(self):
        report = Report()

        def run():
            report.check("one", True)
            report.leave("the clipboard", "test 5")
            return report.finish()

        status, out = printed(run)
        self.assertEqual(status, 0)
        self.assertIn("SKIP (manual): the clipboard (docs/tre-hub.md, test 5)", out)
        self.assertIn("OK: all 1 checks passed. 1 are left", out)

    def test_the_password_is_never_printed(self):
        report = Report()
        report.secret = "PLAINTEXT-session"
        _, out = printed(lambda: report.check("x", False, "server said PLAINTEXT-session"))
        self.assertNotIn("PLAINTEXT", out)


class BlockedOrMissingTest(unittest.TestCase):
    def test_only_a_dropped_connection_is_blocked(self):
        for outcome in ("timeout", "EHOSTUNREACH", "ENETUNREACH", "EPERM"):
            self.assertTrue(live_check.was_blocked(outcome), outcome)
        # A refusal is an answer, and an unknown outcome is no proof.
        for outcome in ("open", "ECONNREFUSED", "ECONNRESET", "EMFILE", "ValueError()", ""):
            self.assertFalse(live_check.was_blocked(outcome), outcome)

    def test_a_missing_tool_is_no_answer(self):
        for status, error in ((127, "sh: python3: not found"), (126, "permission denied"),
                              (1, 'exec: "/opt/conda/bin/python3": executable file not found in $PATH'),
                              (1, "FileNotFoundError: [Errno 2] No such file or directory: 'psql'")):  # fmt: skip
            with self.assertRaisesRegex(CannotCheck, "a tool is missing"):
                live_check.probe_answer(status, "", error)

    def test_a_failed_probe_is_no_answer(self):
        with self.assertRaisesRegex(CannotCheck, "probe in the session failed: .*lost connection"):
            live_check.probe_answer(1, '{"tcp": []}', "error: lost connection to pod")
        with self.assertRaisesRegex(CannotCheck, "no JSON"):
            live_check.probe_answer(0, "", "")
        self.assertEqual(live_check.probe_answer(0, '["timeout"]\n', ""), ["timeout"])

    def test_the_network_probe_tells_open_refused_and_nameless_apart(self):
        """The program itself, run here in place of the session."""
        with socket.create_server(("127.0.0.1", 0)) as server, socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))  # Bound, but it does not listen.
            given = {"tcp": [server.getsockname(), closed.getsockname()], "dns": [closed.getsockname()],
                     "names": ["name.invalid"], "database": server.getsockname(), "timeout": 1}  # fmt: skip
            done = subprocess.run([sys.executable, "-I", "-c", live_check.NETWORK], input=json.dumps(given),
                                  capture_output=True, text=True, check=False)  # fmt: skip
        answer = live_check.probe_answer(done.returncode, done.stdout, done.stderr)
        self.assertEqual(answer["tcp"], ["open", "ECONNREFUSED"])
        self.assertFalse(live_check.was_blocked(answer["dns"][0]))
        self.assertEqual(answer["database"], "open")
        self.assertEqual(answer["names"], {"name.invalid": "no name"})


class ParsingTest(unittest.TestCase):
    def test_sql_state(self):
        verbose = "ERROR:  42501: permission denied for table person\nLOCATION:  aclcheck_error, aclchk.c:2812"
        self.assertEqual(live_check.sql_state(verbose), "42501")
        self.assertEqual(live_check.sql_state("psql:<stdin>:2: " + verbose), "42501")
        self.assertIsNone(live_check.sql_state("psql: error: connection to server failed: FATAL:  pg_hba.conf rejects"))
        self.assertIsNone(live_check.sql_state(""))

    def test_settings_are_equal_in_any_unit(self):
        for shown, configured in (("30min", "1800s"), ("1h", "60min"), ("1GB", "1024MB"), ("256MB", "256MB")):
            self.assertEqual(live_check.setting(shown), live_check.setting(configured))
        for shown, configured in (("0", "30min"), ("-1", "256MB"), ("30min", "30s"), ("", "30min")):
            self.assertNotEqual(live_check.setting(shown), live_check.setting(configured))

    def test_audit_records(self):
        text = (
            "time=2026-01-01 00:00:00.000 UTC pid=7 session=a line=1 role=tre_s_x db=tre client=10.0.0.1 LOG:  statement: SELECT 1\n"
            "\tFROM role=fake db=tre\n"
            "time=2026-01-01 00:00:01.000 UTC pid=8 session=b line=1 role=tre_owner db=tre client=10.0.0.2 LOG:  x\n"
        )
        records = live_check.audit_records(text)
        self.assertEqual([role for role, _ in records], ["tre_s_x", "tre_owner"])
        self.assertIn("FROM role=fake", records[0][1])
        self.assertEqual(live_check.audit_records(""), [])

    def test_to_login(self):
        self.assertTrue(live_check.to_login(302, "/hub/login?next=%2Fhub%2F"))
        self.assertTrue(live_check.to_login(302, "/hub/api/oauth2/authorize?client_id=x"))
        for status, location in ((200, None), (302, "/user/alice/"), (302, None), (302, "/hub/login/../../user/alice/")):
            self.assertFalse(live_check.to_login(status, location), (status, location))

    def test_unpinned(self):
        pods = [pod(containers=[{"name": "a", "image": f"x:1{DIGEST}"}, {"name": "b", "image": "x:latest"}],
                    initContainers=[{"name": "c", "image": "y@sha256:abc"}])]  # fmt: skip
        self.assertEqual(live_check.unpinned(pods), ["jupyter-alice/c y@sha256:abc", "jupyter-alice/b x:latest"])


class SessionTest(unittest.TestCase):
    def test_only_the_users_own_running_session_counts(self):
        mine = pod()
        self.assertIs(live_check.find_session([pod("jupyter-bob", user="bob"), mine], "alice"), mine)
        ending = pod()
        ending["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
        for other in (pod(user="bob"), pod(namespace="jupyter"), pod(ready=False), pod(labels={"app": "x"}), ending):
            self.assertIsNone(live_check.find_session([other], "alice"))

    def test_no_session_is_said_clearly_and_fails(self):
        config = '{"domain": "tre.example.org", "storageClassName": "x", "session": {"database": {}}}'

        def get(kind, *args):
            return {"data": {"config.json": config}} if kind == "configmap" else []

        checks = ("check_gate", "check_deployment", "check_log_pipeline")
        with mock.patch.multiple(live_check, get=get, **{name: mock.Mock() for name in checks}), \
                mock.patch.object(live_check.shutil, "which", return_value="kubectl"), \
                mock.patch.object(live_check, "kubectl", side_effect=AssertionError("nothing may run")), \
                mock.patch.object(sys, "argv", ["live_check.py", "tre.example.org", "alice"]):  # fmt: skip
            status, out = printed(live_check.main)
        self.assertEqual(status, 1)
        self.assertIn("FAIL the user has a running session: start one: log in at https://tre.example.org/ as alice", out)
        self.assertIn("SKIP (no session): Database (test 6)", out)


class TargetsTest(unittest.TestCase):
    def test_all_that_listens_and_nothing_else(self):
        def slice_of(service, address, port, ready=True, **more):
            return {"metadata": {"namespace": "n", "labels": {"kubernetes.io/service-name": service}}, "addressType": "IPv4",
                    "endpoints": [{"addresses": [address], "conditions": {"ready": ready}}], "ports": [{"port": port} | more]}

        def service(name, address, port):
            return {"metadata": {"namespace": "n", "name": name}, "spec": {"clusterIPs": [address], "ports": [{"port": port}]}}

        targets = live_check.cluster_targets(
            [service("web", "10.0.0.1", 80), service("dead", "10.0.0.2", 80), service("headless", "None", 80)],
            [slice_of("web", "10.1.0.1", 8080), slice_of("dead", "10.1.0.2", 80, ready=False),
             slice_of("headless", "10.1.0.3", 80), slice_of("dns", "10.1.0.4", 53, protocol="UDP")],
            [pod("p", "m", containers=[{"name": "c", "image": "x", "ports": [{"containerPort": 8888}]}]),
             pod("q", "m", ready=False, containers=[{"name": "c", "image": "x", "ports": [{"containerPort": 1}]}])],
        )  # fmt: skip
        self.assertEqual(targets, {
            ("n", "web"): {("10.0.0.1", 80), ("10.1.0.1", 8080)},
            ("n", "headless"): {("10.1.0.3", 80)},
            ("m", "p"): {("10.1.0.9", 8888)},
        })  # fmt: skip


EVENTS = '''
loki.relabel "kubernetes" {
  forward_to = [loki.write.x.receiver]
  %s
  rule {
    target_label = "job"
    replacement = "a } in a text // is no brace"
  }
}
loki.source.kubernetes_events "kubernetes" { forward_to = [loki.relabel.kubernetes.receiver] }
'''
EVENT_RULE = 'rule {\n action = "drop"\n source_labels = ["namespace"]\n regex = "tre|tre-data"\n }'


class AlloyTest(unittest.TestCase):
    def events_kept(self, config, namespace):
        return live_check.alloy_keeps(config, "loki.source.kubernetes_events",
                                      r"forward_to\s*=\s*\[loki\.relabel\.(\w+)\.receiver\]", "loki.relabel",
                                      {"namespace": namespace})  # fmt: skip

    def test_the_rule_for_events(self):
        for namespace, kept in {"tre": [], "tre-data": [], "tre-other": ["kubernetes"], "jupyter": ["kubernetes"]}.items():
            self.assertEqual(self.events_kept(EVENTS % EVENT_RULE, namespace), kept, namespace)

    def test_a_missing_or_disabled_rule_is_noticed(self):
        off = "\n".join(f"// {line}" for line in EVENT_RULE.splitlines())
        keep = EVENT_RULE.replace("drop", "keep")
        for rule in ("", off, f"/* {EVENT_RULE} */", keep):
            self.assertEqual(self.events_kept(EVENTS % rule, "tre"), ["kubernetes"], rule)

    def test_a_source_around_the_rule_is_noticed(self):
        around = EVENTS % EVENT_RULE + '\nloki.source.kubernetes_events "b" { forward_to = [loki.write.x.receiver] }\n'
        self.assertEqual(self.events_kept(around, "tre"), ["b"])
        self.assertIsNone(self.events_kept("", "tre"))

    def test_the_rule_for_pod_logs_in_the_chart(self):
        config = next(m["data"]["config.alloy"] for m in helm("monitoring", namespace="monitoring")
                      if "config.alloy" in m.get("data", {}))  # fmt: skip
        database = pod("tre-postgres-0", "tre-data", labels={"app": "tre-postgres"})
        hub = pod("hub", labels={"app": "jupyterhub", "component": "hub"})
        for subject, dropped in ((pod(), True), (database, True), (hub, False), (pod(namespace="jupyter"), False)):
            kept = live_check.alloy_keeps(config, "loki.source.kubernetes",
                                          r"targets\s*=\s*discovery\.relabel\.(\w+)\.output", "discovery.relabel",
                                          live_check.pod_meta_labels(subject))  # fmt: skip
            self.assertEqual(kept == [], dropped, subject["metadata"])


class ContractTest(unittest.TestCase):
    def test_the_policies_are_those_of_the_chart(self):
        rendered = {namespace: set() for namespace in POLICIES}
        for manifest in render(VALID_VALUES):
            if manifest["kind"] == "CiliumNetworkPolicy":
                rendered[manifest["metadata"]["namespace"]].add(manifest["metadata"]["name"])
        self.assertEqual(rendered, POLICIES)

    def test_the_seal_lets_none_of_the_routes_through(self):
        """A route that seal.py lists as open does not belong in ROUTES."""
        seal = (ROOT / "images/tre-desktop/rootfs/opt/tre/seal.py").read_text()
        opened = re.search(r'path not in \(("/api/[^)]*)\)', seal)[1]
        for _, path in live_check.ROUTES:
            self.assertNotIn(f'"/{path}"', opened)


if __name__ == "__main__":
    unittest.main()

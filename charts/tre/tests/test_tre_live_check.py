"""live_check.py without a cluster: its parts, and the whole script on the stand-in of fake_cluster.py."""
import ast
import contextlib
import copy
import functools
import io
import itertools
import json
import os
import pathlib
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import fake_cluster
import live_check
from leaks import without
from live_check import POLICIES, CannotCheck, Report
from test_tre_wiring import ROOT, helm
from tre_render import AIRLOCK, VALID_VALUES, render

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

    def test_what_was_not_shown_is_no_failure_and_does_not_pass(self):
        report = Report()

        def run():
            report.check("one", True)
            report.leave_unseen("the certificate", "nobody knows when")
            return report.finish()

        status, out = printed(run)
        self.assertEqual((status, report.failures, report.passed, report.skipped), (1, [], 1, 0))
        self.assertIn("NOT SHOWN (nobody knows when): the certificate\n", out)
        self.assertIn("INCOMPLETE: no check failed and 1 passed, but not all that was to be shown was shown:\n  not shown: the certificate\n", out)
        self.assertNotIn("OK: all", out)
        # Beside a failure it is said as well.
        report.check("two", False)
        status, out = printed(report.finish)
        self.assertEqual(status, 1)
        self.assertTrue("FAILED: 1 of 2 checks" in out and "  not shown: the certificate\n" in out and "INCOMPLETE" not in out)

    def test_the_result_of_each_mix(self):
        """As docs/tre-hub.md, "Check a deployment", has it: the first line that fits, and the exit status."""
        failed, by_hand, unseen, skipped = (lambda r: r.check("a", False)), (lambda r: r.leave_behind("b")), (lambda r: r.leave_unseen("c", "d")), (lambda r: r.skip("e"))
        for kinds in itertools.product((False, True), repeat=4):
            report = Report()
            printed(lambda: [add(report) for add, there in zip((failed, by_hand, unseen, skipped), kinds) if there])
            status, out = printed(report.finish)
            wanted = ("FAILED", 1) if kinds[0] or kinds[1] else ("INCOMPLETE", 1) if kinds[2] else ("OK", 0)
            [result] = re.findall("^(FAILED|INCOMPLETE|OK): ", out, re.M)
            self.assertEqual((result, status, "  not shown: c\n" in out), (*wanted, kinds[2]), kinds)

    def test_the_result_of_each_mix_with_each_option_and_each_end(self):
        """`conclude` alone decides. The rows of the table of docs/tre-hub.md, from above, the first one that fits."""
        def unsafe(report):
            with contextlib.suppress(live_check.Unsafe):
                report.check("open", False, unsafe=True)

        ways = {"unsafe": unsafe, "failed": lambda r: r.check("a", False), "by hand": lambda r: r.leave_behind("b"), "unseen": lambda r: r.leave_unseen("c", "d"), "skipped": lambda r: r.skip("e")}
        ends = {"it ran to its end": ("", 0), "ended early": ("The checks end here.", 0), "Ctrl-C": ("Stopped.", signal.SIGINT), "SIGTERM": ("Stopped.", signal.SIGTERM), "SIGHUP": ("Stopped.", signal.SIGHUP)}
        results = set()
        # As `main` takes them: the page and the turning off need the programs, and the restore needs the page.
        asked_for = [each for each in itertools.product((False, True), repeat=4) if (each[0] or not any(each)) and (each[1] or not each[3])]
        self.assertEqual(len(asked_for), 7)
        for there in itertools.chain.from_iterable(itertools.combinations(ways, count) for count in range(len(ways) + 1)):
            for (how, end), is_on, slow, (airlock, page, turn_off, restore) in itertools.product(ends.items(), *[(False, True)] * 2, asked_for):
                report = Report()
                printed(lambda: [ways[way](report) for way in there])  # noqa: B023
                status, out = printed(lambda: live_check.conclude(report, mock.Mock(slow=slow, airlock=airlock, page=page, turn_off=turn_off, restore=restore), is_on, *end))  # noqa: B023
                missing = [line for line, asked in zip(OPTIONS, (airlock, page, restore, turn_off), strict=True) if is_on and not end[0] and not asked]
                wanted = (("FAILED", 128 + end[1]) if end[1] else ("FAILED", 1) if {"unsafe", "failed", "by hand"} & {*there} or end[0] else ("INCOMPLETE", 1) if "unseen" in there or missing else ("OK", 0))
                [result] = re.findall("^(FAILED|INCOMPLETE|OK): ", out, re.M)
                with self.subTest(there=there, end=how, is_on=is_on, slow=slow, airlock=airlock, page=page, turn_off=turn_off, restore=restore):
                    self.assertEqual((result, status, "\nSTOPPED, " in out), (*wanted, "unsafe" in there))
                    self.assertEqual([line for line in out.splitlines() if line.startswith("NOT SHOWN")], missing)
                results.add((result, status))
        self.assertEqual(results, {("OK", 0), ("INCOMPLETE", 1), ("FAILED", 1), ("FAILED", 130), ("FAILED", 143), ("FAILED", 129)})

    def test_nothing_goes_around_the_one_that_decides(self):
        """`finish` is called once, by `conclude`, and that once, by the only return of `main`."""
        tree = ast.parse(pathlib.Path(live_check.__file__).read_text())
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}

        def calls(name):
            return [where for where, node in functions.items() for call in ast.walk(node) if isinstance(call, ast.Call) and getattr(call.func, "attr", getattr(call.func, "id", "")) == name]

        self.assertEqual((set(calls("finish")), calls("conclude"), calls("exit")), ({"conclude"}, ["main"], ["main"] * 3))
        returns = [node for node in ast.walk(functions["main"]) if isinstance(node, ast.Return)]
        self.assertEqual([ast.unparse(node) for node in returns], ["return conclude(report, args, is_on, ended, number)"])
        for other in ("live_airlock.py", "live_page.py"):
            self.assertNotRegex((pathlib.Path(live_check.__file__).parent / other).read_text(), r"\.finish\(|sys\.exit|SystemExit")

    def test_a_good_result_without_its_control_is_skipped_and_a_bad_one_still_fails(self):
        report = Report()
        _, out = printed(lambda: [report.check(what, result, unless="no control") for what, result in (("good", True), ("bad", False))])
        self.assertEqual(out.splitlines(), ["SKIP (no control): good", "FAIL bad"])
        self.assertEqual((report.passed, report.failures), (0, ["bad"]))

    def test_the_password_is_never_printed(self):
        report = Report()
        report.secrets.add("PLAINTEXT-session")
        _, out = printed(lambda: report.check("x", False, "server said PLAINTEXT-session"))
        without(self, out, ("PLAINTEXT", "session"))
        # Not only of the end of a check: also what is left to do, and the result.
        def every_way():
            report.check("PLAINTEXT-session", False, "PLAINTEXT-session")
            for say in (report.leave_behind, functools.partial(report.leave, where="PLAINTEXT-session"), functools.partial(report.skip, reason="PLAINTEXT-session"),
                        functools.partial(report.leave_unseen, why="PLAINTEXT-session")):  # fmt: skip
                say("PLAINTEXT-session")
            report.finish()

        _, out = printed(every_way)
        without(self, out, ("PLAINTEXT", "session"))
        self.assertGreater(out.count("FAIL"), 1)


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
                     "names": [], "database": server.getsockname(), "timeout": 1, "parallel": 2}  # fmt: skip
            done = subprocess.run([sys.executable, "-I", "-c", live_check.NETWORK], input=json.dumps(given),
                                  capture_output=True, text=True, check=False)  # fmt: skip
        answer = live_check.probe_answer(done.returncode, done.stdout, done.stderr)
        self.assertEqual(answer["tcp"], ["open", "ECONNREFUSED"])
        self.assertFalse(live_check.was_blocked(answer["dns"][0]))
        self.assertEqual(answer["database"], "open")
        self.assertIsInstance(answer["nameservers"], list)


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
        host = "tre.example.org"
        page = f"https://{host}/user/alice/"
        for location in ("/hub/login?next=%2Fhub%2F", "/hub/api/oauth2/authorize?client_id=x", f"https://{host}:443/hub/login",
                         "../../hub/login"):  # fmt: skip
            self.assertTrue(live_check.to_login(302, location, page), location)
        for status, location in ((200, None), (302, "/user/alice/"), (302, None), (302, "/hub/login/../../user/alice/"),
                                 (200, "/hub/login"), (302, "hub/login"),
                                 (302, "https://unrelated.invalid/hub/login"), (302, "//unrelated.invalid/hub/login"),
                                 (302, f"http://{host}/hub/login"), (302, f"https://{host}:8443/hub/login")):  # fmt: skip
            self.assertFalse(live_check.to_login(status, location, page), (status, location))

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
    def test_what_a_node_serves(self):
        nodes = [{"status": {"addresses": [{"type": "InternalIP", "address": "192.0.2.1"}, {"type": "Hostname", "address": "n1"}]}}]
        services = [{"spec": {"ports": [{"port": 80, "nodePort": 30080}, {"port": 53, "nodePort": 30053, "protocol": "UDP"}]}}]
        host_port = pod("p", "m", containers=[{"name": "c", "image": "x", "ports": [{"containerPort": 1, "hostPort": 9100}]}])
        host_port["status"]["hostIP"] = "192.0.2.1"
        self.assertEqual(live_check.node_targets(nodes, services, [host_port]),
                         {("192.0.2.1", port) for port in (22, 10250, 30080, 9100)})  # fmt: skip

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


FILE_SOURCE = 'loki.source.file "leak" {\n targets = %s\n forward_to = [loki.process.common.receiver]\n}\n'
POD_FILES = '[{__path__ = "/var/log/pods/*/*/*.log"}]'
# The rule drops nothing: files have a path and no labels of Kubernetes.
MATCHED_FILES = """
local.file_match "pods" { path_targets = %s }
discovery.relabel "files" {
  targets = local.file_match.pods.targets
  rule {
    action = "drop"
    source_labels = ["__meta_kubernetes_namespace"]
    regex = "tre|tre-data"
  }
}
""" % POD_FILES + FILE_SOURCE % "discovery.relabel.files.output"
FILELOG = 'otelcol.receiver.filelog "pods" { include = ["/var/log/pods/*/*/*.log"] }\n'
POD_SOURCE = """discovery.kubernetes "pods" { role = "pod" }
loki.source.kubernetes "pod"{
  targets = discovery.kubernetes.pods.targets
  forward_to = [loki.write.x.receiver]
}
"""
DROP_PODS = 'action = "drop"\n    source_labels = ["__meta_kubernetes_namespace", "__meta_kubernetes_pod_label_component"]'


class AlloyTest(unittest.TestCase):
    """The shipped configuration and no other."""

    def setUp(self):
        [self.config] = [m["data"]["config.alloy"] for m in helm("monitoring", namespace="monitoring")
                         if "config.alloy" in (m.get("data") or {})]  # fmt: skip

    def test_the_configuration_of_the_chart(self):
        self.assertEqual(live_check.alloy_differences(self.config), [])
        without_comments = "\n".join(line for line in self.config.splitlines() if not line.strip().startswith("//"))
        self.assertEqual(live_check.alloy_differences(without_comments.replace("  ", "\t")), [])

    def test_each_shipped_block_is_compared(self):
        for head in live_check.ALLOY_SHIPPED:
            for changed in (f"{head} {{ x = 1", f"{head}_2 {{"):
                config = self.config.replace(f"{head} {{", changed)
                self.assertNotEqual(config, self.config)
                self.assertTrue([d for d in live_check.alloy_differences(config) if head in d], changed)

    def test_what_is_not_shipped_is_not_understood(self):
        for more in (*(FILE_SOURCE % targets for targets in (
                         POD_FILES, '[{__path__ = "/var/log/audit/audit.log"}]', "local.file_match.x.targets")),
                     MATCHED_FILES, FILELOG, POD_SOURCE, "remotecfg { url = \"x\" }", 'import.git "x" { }', 'declare "x" { }',
                     'loki.source.podlogs "x" { }', "loki.source.file { }", "a = 1"):  # fmt: skip
            try:
                self.assertTrue(live_check.alloy_differences(self.config + more), more)
            except CannotCheck:
                pass
        for broken in ("}", "loki.write {", '"'):
            with self.assertRaises(CannotCheck, msg=broken):
                live_check.alloy_blocks(self.config + broken)

    def test_a_configuration_is_found_wherever_it_is(self):
        def found(key, text):
            return bool(live_check.alloy_config_maps([{"metadata": {"namespace": "n", "name": "m"}, "data": {key: text}}]))

        for text in (FILELOG, POD_SOURCE, 'import.git "x"\n{', "remotecfg {", 'declare "x" {', 'loki.source.kubernetes"pod"{'):
            self.assertTrue(found("any", text), text)
        self.assertTrue(found("extra.alloy", ""))
        for text in ("div.header {", '{"expr": "loki.source.file"}', "server { listen 80; }", "tre.example.org {"):
            self.assertFalse(found("any", text), text)


class GrafanaAuthTest(unittest.TestCase):
    BASE = (
        "[auth]\n"
        "disable_login_form = true\n"
        "[auth.basic]\n"
        "enabled = false\n"
        "[auth.github]\n"
        "enabled = true\n"
        "skip_org_role_sync = false\n"
        "org_mapping =\n"
        "role_attribute_strict = true\n"
        "role_attribute_path = contains(`[\"ops\"]`, login) && 'Admin' || ''\n"
    )

    def test_operator_only_config_passes(self):
        self.assertEqual(live_check.grafana_operator_only(self.BASE, []), [])

    def test_bypass_settings_produce_specific_problems(self):
        for ini, expected in (
            (self.BASE.replace("disable_login_form = true", "disable_login_form = false"), "auth.disable_login_form is not true"),
            (self.BASE.replace("[auth.basic]\nenabled = false\n", ""), "auth.basic is not disabled"),
            (self.BASE.replace("[auth.basic]\nenabled = false\n", "[auth.basic]\nenabled = true\n"), "auth.basic is enabled"),
            (self.BASE.replace("[auth.basic]\nenabled = false\n", "[auth.basic]\n"), "auth.basic is enabled"),
            (self.BASE.replace("skip_org_role_sync = false", "skip_org_role_sync = true"), "skip_org_role_sync"),
            (self.BASE.replace("skip_org_role_sync = false", "skip_org_role_sync = on"), "skip_org_role_sync"),
            (self.BASE.replace("org_mapping =", "org_mapping = *:1:Viewer"), "org_mapping"),
            (self.BASE.replace('["ops"]', '[""]'), "role_attribute_path is not operator-only"),
            (self.BASE + "[auth.anonymous]\nenabled = on\n", "auth.anonymous is enabled"),
            (self.BASE + "[auth.anonymous]\nenabled = true ; comment\n", "auth.anonymous is enabled"),
            (self.BASE + "[auth.proxy]\nenabled = true\n", "auth.proxy is enabled"),
            (self.BASE + "[auth.google]\nenabled = true\n", "auth.google is enabled"),
            (self.BASE + "[auth.jwt]\nenabled = true\n", "auth.jwt is enabled"),
            (self.BASE + "[users]\nallow_sign_up = on\n", "users.allow_sign_up is enabled"),
        ):
            with self.subTest(expected=expected):
                problems = live_check.grafana_operator_only(ini, [])
                self.assertTrue(any(expected in p for p in problems), problems)


def change(value, **more):
    """A change to a cluster: sets attributes or items, whichever it has."""
    def apply(cluster):
        target = value(cluster)
        target.update(more) if isinstance(target, dict) else vars(target).update(more)

    return apply


def status_of(pod, container, kind="containerStatuses"):
    return next(s for s in pod["status"][kind] if s["name"] == container)


def second_proxy(cluster):
    """The password is in the log of the first replica, and the second one comes after it."""
    cluster.logs["tre/proxy-1/chp"] = fake_cluster.PASSWORD
    cluster.add(fake_cluster.pod("tre", "proxy-2", cluster.proxy["metadata"]["labels"], "chp", ip="10.1.0.33", port=8000))


def one_container_restarted(cluster):
    """Its own earlier log has the password, and the other container of the pod has no earlier log."""
    cluster.database["spec"]["containers"].append({"name": "sidecar", "image": f"x{DIGEST}"})
    cluster.database["status"]["containerStatuses"].append(status_of(cluster.database, "postgres") | {"name": "sidecar"})
    status_of(cluster.database, "postgres")["restartCount"] = 1
    cluster.logs |= {"tre-data/tre-postgres-0/sidecar": "x", "tre-data/tre-postgres-0/postgres previous": fake_cluster.PASSWORD}


def audit_fails(what):
    """`kubectl exec` ends with status 1 of its own when the search for this text begins."""
    def apply(cluster):
        run = cluster.kubectl

        def kubectl(args, stdin=None):
            if stdin and what in stdin and "grep" in " ".join(args):
                return 1, "", "error: unable to upgrade connection: Unauthorized"
            return run(args, stdin)

        cluster.kubectl = kubectl

    return apply


def password_beside_the_role(cluster):
    """In the file that was closed just before the pod began."""
    path = cluster.folder / "audit" / "audit-old.log"
    path.write_text(path.read_text() + fake_cluster.PASSWORD)
    os.utime(path, (fake_cluster.ISSUED, fake_cluster.ISSUED))


def another_rule(name, namespace="tre", direction="ingress", **rule):
    return lambda cluster: cluster.policy(name, namespace)["spec"][direction].append(rule)


def no_policy_status(*names):
    def apply(cluster):
        for policy in cluster.objects["ciliumnetworkpolicies"]:
            if not names or policy["metadata"]["name"] in names:
                del policy["status"]

    return apply


def cluster_policy(selector, **spec):
    spec = {"ingress": [{"fromEntities": ["cluster"]}]} | spec
    return lambda cluster: cluster.objects["ciliumclusterwidenetworkpolicies"].append(
        {"metadata": {"name": "wide"}, "spec": {"endpointSelector": selector} | spec})  # fmt: skip


def container(cluster, name):
    return next(c for _, c in live_check.containers(cluster.session) if c["name"] == name)


def a_third_container(cluster):
    cluster.session["spec"]["containers"].append({"name": "third", "image": f"x{DIGEST}", "volumeMounts": [
        {"name": "workspace", "mountPath": "/w"}]})  # fmt: skip


def dual_stack(cluster):
    cluster.session["status"]["podIPs"].append({"ip": "fd00::9"})
    cluster.routes |= {("fd00::9", method, path): "ECONNREFUSED" for method, path in (
        ("GET", ""), ("GET", "api/websockets"), *live_check.ROUTES)}  # fmt: skip


def open_port(address, port, *protocol, outcome="open"):
    return lambda cluster: cluster.open.update({(address, port, *protocol): outcome})


def database_exporter(cluster):
    """A second port of the database's Service, which a session has no reason to reach."""
    for kind, value in (("services", lambda o: o["spec"]), ("endpointslices", lambda o: o)):
        for each in cluster.objects[kind]:
            if each["metadata"]["namespace"] == "tre-data":
                value(each)["ports"].append({"port": 9187})
    cluster.open["10.1.0.5", 9187] = "open"


def dns_by_label(cluster):
    """The DNS server has another name than kube-dns, and answers."""
    for kind in ("services", "endpointslices"):
        cluster.objects[kind] = [o for o in cluster.objects[kind] if "kube-dns" not in o["metadata"]["name"]]
    for protocol in ("TCP", "UDP"):
        cluster.service("kube-system", "coredns", "10.0.0.11", 53, "10.1.0.11", protocol=protocol, labels={"k8s-app": "kube-dns"})
    cluster.open["10.1.0.11", 53, "udp"] = "open"


def alloy(edit):
    def apply(cluster):
        data = cluster.config_map()["data"]
        changed = edit(data["config.alloy"])
        assert changed != data["config.alloy"]
        data["config.alloy"] = changed

    return apply


def alloy_and(more):
    return alloy(lambda text: text + more)


def another_config(text, key="config", name="logs", namespace="team"):
    return lambda cluster: cluster.objects["configmaps"].append({"metadata": {"name": name, "namespace": namespace}, "data": {key: text}})


def grafana_ini(edit):
    def apply(cluster):
        data = cluster.config_map("grafana.ini")["data"]
        changed = edit(data["grafana.ini"])
        assert changed != data["grafana.ini"]
        data["grafana.ini"] = changed

    return apply


def grafana_container(cluster):
    return next(c for c in cluster.grafana["spec"]["containers"] if c["name"] == "grafana")


def alloy_runs(volume=None, mount=None, **container):
    """The container of Alloy with one more volume and mount, or other arguments. The reviewed ConfigMap stays mounted."""
    def apply(cluster):
        spec = cluster.alloy["spec"]
        if volume:
            spec["volumes"].append({"name": "other"} | volume)
            spec["containers"][0]["volumeMounts"].append({"name": "other"} | mount)
        spec["containers"][0].update(container)

    return apply


def session_env(**values):
    def apply(cluster):
        for item in container(cluster, "desktop")["env"]:
            item["value"] = values.get(item["name"], item.get("value"))

    return apply


def another_database(cluster):
    """The hub gives the session the address of a database that is none of the TRE's, and the way there is open."""
    cluster.add(fake_cluster.pod("omop", "omop-0", {"app": "omop"}, "postgres", ip="10.1.0.77", port=5432))
    cluster.service("omop", "omop", "10.0.0.77", 5432, "10.1.0.77")
    session_env(PGHOST="10.0.0.77")(cluster)
    cluster.open["10.0.0.77", 5432] = "open"


def database_service_leads_elsewhere(cluster):
    cluster.add(fake_cluster.pod("tre-data", "other", {"app": "other"}, "x", ip="10.1.0.78", port=5432))
    [part] = [o for o in cluster.objects["endpointslices"] if o["metadata"]["namespace"] == "tre-data"]
    part["endpoints"] = [{"addresses": ["10.1.0.78"], "conditions": {"ready": True}}]


def second_database(cluster):
    """Another pod with the label of the database, behind its Service. The way there is open, as the policies see the label."""
    cluster.add(fake_cluster.pod("tre-data", "tre-postgres-1", {"app": "tre-postgres"}, "postgres", ip="10.1.0.79", port=5432))
    [part] = [o for o in cluster.objects["endpointslices"] if o["metadata"]["namespace"] == "tre-data"]
    part["endpoints"].append({"addresses": ["10.1.0.79"], "conditions": {"ready": True}})
    cluster.open["10.1.0.79", 5432] = "open"


def only_endpoints_of_the_database(cluster):
    """The Service is gone, its EndpointSlice is not, and the session has the address of the pod."""
    cluster.objects["services"] = [o for o in cluster.objects["services"] if o["metadata"]["namespace"] != "tre-data"]
    session_env(PGHOST="10.1.0.5")(cluster)


def statement_ended(pid, *processes):
    """The hub has cancelled the statement of --slow. The server has these processes, which cannot be read."""
    def apply(cluster):
        seconds = 1830
        cluster.statement = {"pid": pid, "seconds": seconds, "error": "ERROR:  57014: canceling statement due to user request"}
        cluster.logs["tre/hub-1/hub"] += f"TRE statement cancelled, it or its transaction is older than 30min: role={fake_cluster.ROLE} pid={pid}\n"
        for process in processes:
            cluster.server_process(process, None)

    return apply


def no_service(namespace, name):
    def apply(cluster):
        for kind in ("services", "endpointslices"):
            cluster.objects[kind] = [o for o in cluster.objects[kind] if (
                o["metadata"]["namespace"], o["metadata"]["name"].removesuffix("-1")) != (namespace, name)]  # fmt: skip

    return apply


def identity_labels(**labels):
    """What the policy `hub` admits in the namespace of the identity provider."""
    def apply(cluster):
        for rule in cluster.policy("hub")["spec"]["egress"]:
            for peer in rule.get("toEndpoints", ()):
                if peer["matchLabels"].get(live_check.NAMESPACE) == "jupyter":
                    peer["matchLabels"] = labels | {live_check.NAMESPACE: "jupyter"}

    return apply


def service_of_the_whole_installation(cluster):
    """The Service of the identity provider selects by `release` alone, and so more than the pods that the policy admits."""
    cluster.find("services", "jupyter", "hub")["spec"]["selector"] = {"release": "jupyter"}


def policy_for_one_of_two_providers(cluster):
    """A second pod of the identity provider's Service lacks a label that the policy asks for."""
    identity_labels(**live_check.HUB, **{"app.kubernetes.io/name": "jupyterhub"})(cluster)
    labels = cluster.find("services", "jupyter", "hub")["spec"]["selector"]
    cluster.add(fake_cluster.pod("jupyter", "hub-2", dict(labels), "hub", ip="10.1.0.23", port=8081))


def one_namespace_hides_the_other(cluster):
    """Two pods with one name. The log of the second is clean."""
    cluster.logs["tre/proxy-1/chp"] = fake_cluster.PASSWORD
    cluster.add(fake_cluster.pod("tre-data", "proxy-1", {"app": "x"}, "chp", ip="10.1.0.34", port=8000))


def lifetime(expires):
    return lambda cluster: cluster.answers.update({"rolconnlimit": {"out": f"5|{expires}|{fake_cluster.NOW}"}})


def change_sql(cluster, text, record):
    """A statement with this text, which ends in the marker's kind and a quote, leaves this record in place of its own."""
    run = cluster.sql

    def sql(statement, env):
        if text in statement and (marker := re.search(r"tre-live-check-\w+", statement)):
            cluster.audit("audit-new.log", f"role={fake_cluster.ROLE} db=tre " + record.format(marker[0] + text.strip("'")))
        return run(statement, env)

    cluster.sql = sql


CREDENTIAL = {"name": "JUPYTERHUB_API_TOKEN", "value": "x"}
WIDE = {"fromEntities": ["all"]}
PLAIN = "plain HTTP serves nothing"
POLICIES_OF = "{} has the {} network policies of the contract"
OWN_POD = "the gateway refuses its own pod"
RUNNING_SECTION = "all checks of this section ran"
ALLOY = "the configuration of Alloy in monitoring/monitoring-alloy/config.alloy"
TIED = "each running Alloy has its configuration"
GRAFANA = "Grafana restricts login to operators"
IDENTITY = "the hub reaches only the identity provider"
DATABASE = "the address that the session has for its database"
SHIPPED_ARGS = ["run", "/etc/alloy/config.alloy", "--storage.path=/tmp/alloy"]
SESSION_PAGE = fake_cluster.BASE

# {what is wrong: (the change that makes it so, how the failed line begins)}
BROKEN = {
    # Gate and login
    "the login is served over HTTP": (lambda c: c.web.update({
        ("http", "GET", "/"): (404, None), ("http", "GET", "/hub/login"): (200, None),
        ("http", "GET", SESSION_PAGE): (404, None)}), PLAIN),
    "HTTP reaches the gate": (lambda c: c.web.update({
        ("http", "GET", "/"): (404, None), ("http", "GET", "/hub/login"): (404, None),
        ("http", "GET", SESSION_PAGE): (302, "/hub/api/oauth2/authorize")}), PLAIN),
    "HTTP sends to another host": (lambda c: c.web.update({("http", "GET", "/"): (301, "https://unrelated.invalid/")}), PLAIN),
    "HTTP cannot be tried": (lambda c: c.web.update({("http", "GET", "/"): ConnectionResetError("reset")}), PLAIN),
    "the login goes over HTTP": (
        lambda c: c.web.update({("https", "GET", "/hub/"): (302, "http://tre.example.org" + fake_cluster.LOGIN)}),
        "a stranger ends up at the login of the hub"),
    "the session page sends to another host": (
        lambda c: c.web.update({("https", "GET", SESSION_PAGE): (302, "https://unrelated.invalid/hub/login")}),
        "a stranger is refused the session page"),
    "the login is served over HTTP, and the session page does not answer": (lambda c: c.web.update({
        ("http", "GET", "/hub/login"): (200, None),
        ("http", "GET", SESSION_PAGE): live_check.NoConnection("port 80 does not answer")}), PLAIN),
    "the hub page is served, with a Location that no browser follows": (
        lambda c: c.web.update({("https", "GET", "/hub/"): (200, fake_cluster.LOGIN)}), "a stranger ends up at the login of the hub"),
    # Network policies
    **{f"the policy {name} admits everyone": (another_rule(name, namespace, **WIDE), POLICIES_OF.format(namespace, count))
       for namespace, name, count in (("tre", "session", 6), ("tre", "hub-proxy", 6), ("tre", "gate", 6), ("tre", "default-deny", 6),
                                      ("tre-data", "postgres", 3))},
    "the policy session lets everything out": (
        another_rule("session", direction="egress", toEntities=["world"]), POLICIES_OF.format("tre", 6)),
    "a policy selects other pods": (change(lambda c: c.policy("session")["spec"], endpointSelector={"matchLabels": {"app": "x"}}),
                                    POLICIES_OF.format("tre", 6)),
    "a policy has a second list of rules": (
        change(lambda c: c.policy("session"), specs=[{"endpointSelector": {}, "ingress": [WIDE]}]), POLICIES_OF.format("tre", 6)),
    "the gate admits any namespace": (
        lambda c: c.policy("gate")["spec"]["ingress"][0]["fromEndpoints"][0]["matchLabels"].pop(live_check.NAMESPACE),
        POLICIES_OF.format("tre", 6)),
    "the gate admits a namespace without Traefik": (
        lambda c: [c.policy(name)["spec"]["ingress"][0]["fromEndpoints"][0]["matchLabels"].update({live_check.NAMESPACE: "jupyter"})
                   for name in ("gate", "acme-http01-solver")], "Traefik runs in the namespace that the gate admits (jupyter)"),
    "there is no policy": (change(lambda c: c.objects, ciliumnetworkpolicies=[]), "Cilium accepts all of these policies"),
    "one policy has no status": (no_policy_status("session"), "Cilium accepts all of these policies"),
    "Cilium refuses a policy": (change(lambda c: c.policy("hub"), status={"conditions": [{"type": "Valid", "status": "False"}]}),
                                "Cilium accepts all of these policies"),
    "a cluster-wide policy for every pod": (cluster_policy({}), "no cluster-wide policy adds a path to or from tre:"),
    "a cluster-wide policy for tre-data": (cluster_policy({"matchLabels": {live_check.NAMESPACE: "tre-data"}}),
                                           "no cluster-wide policy adds a path to or from tre-data"),
    "a cluster-wide policy for sessions": (
        cluster_policy({"matchExpressions": [{"key": "component", "operator": "In", "values": ["singleuser-server"]}]}),
        "no cluster-wide policy adds a path to or from tre:"),
    "a cluster-wide policy without a selector": (
        lambda c: c.objects["ciliumclusterwidenetworkpolicies"].append({"metadata": {"name": "wide"}, "spec": {"ingress": [WIDE]}}),
        "no cluster-wide policy adds a path to or from tre:"),
    "the hub reaches every pod of the other hub": (identity_labels(app="jupyterhub"), "the hub reaches only the identity provider"),
    "the hub reaches other pods than those of the identity provider": (
        identity_labels(app="jupyterhub", component="singleuser-server"), "the hub reaches only the identity provider"),
    "the identity provider has no Service": (no_service("jupyter", "hub"), "the hub reaches only the identity provider"),
    "the policy hub names no pods of the identity provider": (identity_labels(), IDENTITY),
    "the Service of the identity provider selects by its installation alone": (service_of_the_whole_installation, IDENTITY),
    "the hub reaches one of two pods of the identity provider": (policy_for_one_of_two_providers, IDENTITY),
    "a NetworkPolicy beside the others": (
        lambda c: c.objects["networkpolicies"].append({"metadata": {"name": "x", "namespace": "tre"}}), "tre has no other policy"),
    # Log pipeline
    "an earlier rule hides the namespace of a pod": (alloy(lambda text: text.replace(
        "targets = discovery.kubernetes.pods.targets", "targets = discovery.kubernetes.pods.targets\n"
        'rule {\n target_label = "__meta_kubernetes_namespace"\n replacement = "other"\n}')), ALLOY),
    "no rule drops the pods": (alloy(lambda text: text.replace(DROP_PODS, DROP_PODS.replace("drop", "keep"))), ALLOY),
    "the rule for the pods is a comment": (alloy(lambda text: text.replace(DROP_PODS, f"/* {DROP_PODS} */")), ALLOY),
    "only the pod of the database is dropped": (alloy(lambda text: text.replace("tre-data;.*", "tre-data;database")), ALLOY),
    "no rule drops the events": (alloy(lambda text: text.replace('regex = "tre|tre-data|', 'regex = "tre|')), ALLOY),
    **{f"the pods of {name} are not dropped": (alloy(lambda text, name=name: text.replace(f"{name};.*|", "")), ALLOY)
       for name in ("tre-airlock", "tre-run")},
    "the events of the airlock are not dropped": (alloy(lambda text: text.replace("|tre-airlock|tre-run", "")), ALLOY),
    "an earlier rule hides the namespace of an event": (alloy(lambda text: text.replace(
        "forward_to = [loki.relabel.job.receiver]\n  // The events", "forward_to = [loki.relabel.job.receiver]\n"
        'rule {\n target_label = "namespace"\n replacement = "other"\n}\n// The events')), ALLOY),
    "a source of events goes around the rule": (alloy(lambda text: re.sub(
        r'(kubernetes_events "kubernetes") \{.*', r'\1\n{ forward_to = [loki.write.cluster.receiver] }', text)), ALLOY),
    "a source reads the files of all pods": (
        alloy(lambda text: text.replace("/var/log/audit/audit.log", "/var/log/pods/*/*/*.log")), ALLOY),
    "a rule about labels that files do not have": (alloy_and(MATCHED_FILES), ALLOY),
    **{f"a source reads the files of all pods at {path}": (alloy_and(FILE_SOURCE % f"[{{__path__ = {path}}}]"), ALLOY) for path in (
        '"/var/log/" + "pods/*/*/*.log"', '"/var/log//pods/*/*/*.log"', '"/var/log/./pods/*/*/*.log"',
        '"/var/log/audit/../pods/*/*/*.log"', '"/var/log/{pods,audit}/**/*.log"')},
    "a second Alloy in another namespace": (another_config(POD_SOURCE), "the configuration of Alloy in team/logs/config"),
    "a second Alloy with a source of another kind": (another_config(FILELOG), "the configuration of Alloy in team/logs/config"),
    "a second Alloy that loads its configuration": (
        another_config('import.git "x" { }\nloki.write "x" { }'), "the configuration of Alloy in team/logs/config"),
    "a second key of the ConfigMap": (lambda c: c.config_map()["data"].update({"extra.alloy": FILELOG}),
                                      "the configuration of Alloy in monitoring/monitoring-alloy/extra.alloy"),
    "Alloy runs with a Secret, beside the ConfigMap": (
        alloy_runs({"secret": {"secretName": "x"}}, {"mountPath": "/etc/other"}, args=["run", "/etc/other/config.alloy"]), TIED),
    "a Secret covers the file in the ConfigMap": (
        alloy_runs({"secret": {"secretName": "x"}}, {"mountPath": "/etc/alloy/config.alloy", "subPath": "config.alloy"}), TIED),
    "Alloy runs with another key, which is not a configuration": (
        lambda c: (alloy_runs(args=["run", "/etc/alloy/other"])(c), c.config_map()["data"].update(other="x")), TIED),
    "Alloy runs with the default file of its image": (alloy_runs(args=[]), TIED),
    "a file of the ConfigMap has the name of another key": (
        lambda c: c.alloy["spec"]["volumes"][0]["configMap"].update(items=[{"key": "other", "path": "config.alloy"}]), TIED),
    "an Alloy with a configuration from elsewhere": (
        lambda c: c.alloy["spec"].update(volumes=[{"name": "config", "secret": {"secretName": "x"}}]), TIED),
    "a shell runs Alloy with another file, and has the shipped arguments": (
        alloy_runs(command=["/bin/sh", "-c", "exec /bin/alloy run /etc/alternate/config.alloy"]), TIED),
    "a variable in the argument of Alloy leads to another file": (
        alloy_runs({"secret": {"secretName": "x"}}, {"mountPath": "/alternate"}, env=[{"name": "ROOT", "value": "alternate/etc"}],
                   args=["run", "/$(ROOT)/../etc/alloy/config.alloy", *SHIPPED_ARGS[2:]]), TIED),
    "the argument of Alloy is not a plain path": (alloy_runs(args=["run", "/etc/alloy/../alloy/config.alloy", *SHIPPED_ARGS[2:]]), TIED),
    "a flag has Alloy read its file in another way": (alloy_runs(args=[*SHIPPED_ARGS, "--config.format=prometheus"]), TIED),
    **{f"a Secret is mounted at {path}": (alloy_runs({"secret": {"secretName": "x"}}, {"mountPath": path, **more}), TIED)
       for path, more in {"/etc/alloy//config.alloy": {"subPath": "config.alloy"}, "/etc/alloy/": {}, "//etc/alloy": {},
                          "/etc/alloy/..data": {}}.items()},
    "a second source reads the journal": (
        alloy_and('loki.source.journal "all" {\n path = "/var/log/pods"\n forward_to = [loki.write.cluster.receiver]\n}\n'), ALLOY),
    "Grafana does not enforce strict role mapping": (
        grafana_ini(lambda text: text.replace("role_attribute_strict = true", "role_attribute_strict = false")), GRAFANA),
    "Grafana falls back to Viewer": (
        grafana_ini(lambda text: text.replace("|| ''", "|| 'Viewer'")), GRAFANA),
    "Grafana skips org role sync": (
        grafana_ini(lambda text: text.replace("skip_org_role_sync = false", "skip_org_role_sync = true")), GRAFANA),
    "Grafana maps orgs to Viewer": (
        grafana_ini(lambda text: text.replace("org_mapping =", "org_mapping = *:1:Viewer")), GRAFANA),
    "Grafana enables auth.basic": (
        grafana_ini(lambda text: text.replace("[auth.basic]\nenabled = false", "[auth.basic]\nenabled = true")), GRAFANA),
    "Grafana omits auth.basic": (
        grafana_ini(lambda text: text.replace("[auth.basic]\nenabled = false\n", "")), GRAFANA),
    "Grafana enables login form": (
        grafana_ini(lambda text: text.replace("disable_login_form = true", "disable_login_form = false")), GRAFANA),
    "Grafana enables anonymous auth": (
        grafana_ini(lambda text: text + "\n[auth.anonymous]\nenabled = true\n"), GRAFANA),
    "Grafana enables anonymous auth with on": (
        grafana_ini(lambda text: text + "\n[auth.anonymous]\nenabled = on\n"), GRAFANA),
    "Grafana enables anonymous auth with inline comment": (
        grafana_ini(lambda text: text + "\n[auth.anonymous]\nenabled = true ; allow\n"), GRAFANA),
    "Grafana enables auth.proxy": (
        grafana_ini(lambda text: text + "\n[auth.proxy]\nenabled = true\n"), GRAFANA),
    "Grafana enables auth.google": (
        grafana_ini(lambda text: text + "\n[auth.google]\nenabled = true\n"), GRAFANA),
    "Grafana enables auth.jwt": (
        grafana_ini(lambda text: text + "\n[auth.jwt]\nenabled = true\n"), GRAFANA),
    "Grafana overrides auth via env": (
        lambda c: grafana_container(c)["env"].append({"name": "GF_AUTH_GITHUB_ROLE_ATTRIBUTE_STRICT", "value": "false"}), GRAFANA),
    "Grafana runs with a custom command": (
        lambda c: grafana_container(c).update(command=["/bin/sh", "-c", "grafana server"]), GRAFANA),
    "Grafana ConfigMap is missing": (
        lambda c: c.objects["configmaps"].remove(c.config_map("grafana.ini")), GRAFANA),
    "Grafana is not running": (
        lambda c: c.objects["pods"].remove(c.grafana), GRAFANA),
    "Grafana started before its ConfigMap changed": (
        lambda c: status_of(c.grafana, "grafana")["state"]["running"].update(startedAt="2020-01-01T00:00:00Z"),
        "each running Grafana started after"),
    "Grafana ConfigMap has no managedFields timestamp": (
        lambda c: c.config_map("grafana.ini")["metadata"].pop("managedFields"),
        "each running Grafana started after"),
    # Network
    "the kubelet answers": (open_port(fake_cluster.NODE_IP, 10250), "no connection to any node"),
    "a nodePort answers": (open_port(fake_cluster.NODE_IP, 30443, outcome="ECONNREFUSED"), "no connection to any node"),
    "another port of the database is open": (database_exporter, "no connection to any other service or pod"),
    "the session has the address of another database": (another_database, "the address that the session has for its database"),
    "the way to another database is open": (another_database, "no connection to any other service or pod"),
    "the session has another port of the database": (
        lambda c: (database_exporter(c), session_env(PGPORT="9187")(c)), "the address that the session has for its database"),
    "the Service of the database leads to another pod": (
        database_service_leads_elsewhere, "the address that the session has for its database"),
    "a second pod is behind the Service of the database": (second_database, DATABASE),
    "the pod of the database has lost the label that the policies select": (
        lambda c: c.database["metadata"]["labels"].update(app="postgres"), DATABASE),
    "the database has endpoints and no Service": (only_endpoints_of_the_database, DATABASE),
    "the session goes to the pod of the database, not to the Service": (session_env(PGHOST="10.1.0.5"), DATABASE),
    "the API of the proxy is open": (open_port("10.1.0.3", 8001), "no connection to the API of the TRE proxy"),
    "the API of the proxy cannot be found": (no_service("tre", "proxy-api"), "no connection to the API of the TRE proxy"),
    "the internet answers over IPv6": (
        lambda c: (dual_stack(c), open_port("2606:4700:4700::1111", 443)(c)), "no connection to the internet"),
    "a DNS server answers over IPv6": (
        lambda c: (dual_stack(c), open_port("2606:4700:4700::1111", 53, "udp")(c)), "no answer from a DNS server"),
    "a DNS server with another name answers": (dns_by_label, "no answer from a DNS server"),
    "the endpoint of the DNS server answers": (open_port("10.1.0.10", 53, "udp"), "no answer from a DNS server"),
    "a probe with no results for DNS": (change(lambda c: c.network, dns=[]), RUNNING_SECTION),
    "a resolver says that a name does not exist": (
        change(lambda c: c.network, names=dict.fromkeys(("example.org", "tre.example.org", "kubernetes.default.svc.cluster.local",
                                                         "tre-postgres.tre-data.svc.cluster.local"), "EAI_NONAME")),
        "no name resolves"),
    "the session has a DNS server": (change(lambda c: c.network, nameservers=["10.0.0.10"]), "the only DNS server"),
    # Credentials, privileges, stream
    "the gateway has a hub token": (lambda c: container(c, "gateway")["env"].append(CREDENTIAL), "no container of the pod is given"),
    "a container has a whole Secret": (lambda c: container(c, "desktop").update(envFrom=[{"secretRef": {"name": "x"}}]),
                                       "no container of the pod is given"),
    "a container has a key of a Secret": (
        lambda c: container(c, "gateway")["env"].append({"name": "X", "valueFrom": {"secretKeyRef": {"name": "x", "key": "y"}}}),
        "no container of the pod is given"),
    "a third container": (a_third_container, "the session pod has the containers gateway and desktop"),
    "a third container mounts the workspace": (a_third_container, "only desktop mounts the workspace"),
    "a debug container": (lambda c: c.session["spec"].update(ephemeralContainers=[{"name": "debug", "image": f"x{DIGEST}"}]),
                          "the session pod has the containers gateway and desktop"),
    "only one port was tried": (change(lambda c: c.inside, bind={"80/ipv4": "EACCES"}), "desktop cannot bind ports below 1024"),
    "a process hides its environment": (change(lambda c: c.inside, hidden=["agent: EACCES"]), "no hub variable or token in the environ"),
    **{f"desktop has {name} {value}": (lambda c, n=name, v=value: c.inside.update(status=live_check.SEALED | {n: v}), "desktop runs without")
       for name, value in {"CapBnd": "00000000a80425fb", "CapPrm": "0000000000000400", "Seccomp": "0"}.items()},
    "the gateway serves its own pod at its address": (
        lambda c: c.routes.update({(fake_cluster.SESSION_IP, "GET", ""): 200}), OWN_POD),
    "the gateway gives its own pod the stream": (
        lambda c: c.routes.update({(fake_cluster.SESSION_IP, "GET", "api/websockets"): 101}), OWN_POD),
    "the gateway looks at the path first": (lambda c: c.routes.update({("127.0.0.1", "POST", "api/upload"): 405}), OWN_POD),
    "the X server has an abstract socket": (
        change(lambda c: c.inside, x11_names=["/tmp/.X11-unix/X20", "@/tmp/.X11-unix/X20"]), "the X11 socket has its path"),
    "the X server listens on TCP": (change(lambda c: c.inside, listeners=[[80, 0], [6020, 0]]), "the gateway listens on no other"),
    # Database
    "the role outlives the session": (lifetime(fake_cluster.NOW + 11 * 3600 + 1800), "the role expires with the session"),
    "the role never expires": (lifetime(""), "the role expires with the session"),
    "the pod has no deadline": (lambda c: c.session["spec"].pop("activeDeadlineSeconds"), "the role expires with the session"),
    "the role can write elsewhere": (
        lambda c: c.answers.update({"WITH schemas": {"out": '{"tables": 9, "database": false, "schemas": [], "write": ["vocab.concept"]}'}}),
        "the role can write to no schema"),
    "the rights cannot be read": (lambda c: c.answers.update({"WITH schemas": {"out": "", "error": "ERROR:  42501: x"}}),
                                  "the role can write to no schema"),
    "a marker statement fails, and its error is in the log": (
        lambda c: (c.answers.update({"-plain'": {"error": "ERROR:  57014: canceled"}}),
                   change_sql(c, "-plain'", "ERROR:  canceling statement\nSTATEMENT:  SELECT '{}'")),
        "the audit log has a statement under the role"),
    "only the error of a nested statement is in the log": (
        lambda c: (setattr(c, "unaudited", ("nested",)), change_sql(c, "-nested'", "ERROR:  x\nCONTEXT:  SQL statement \"SELECT '{}'\"")),
        "the audit log has a statement that a function runs"),
    # The password
    "the audit log cannot be searched for the password": (audit_fails(fake_cluster.PASSWORD), "the password is in no audit file"),
    "the password is in the file from before the pod": (password_beside_the_role, "the password is in no audit file"),
    "the statement that issued the role is in no file": (
        lambda c: (c.folder / "audit" / "audit-old.log").unlink(), "the audit files searched"),
    "the password is in the log of the first of two proxies": (second_proxy, "the password is in no log of"),
    "the password is in the log of one of two pods with the same name": (one_namespace_hides_the_other, "the password is in no log of"),
    "the password is in the log before a restart": (one_container_restarted, "the password is in no log of"),
    "the password is in the log of the session": (
        lambda c: c.logs.update({"tre/jupyter-alice/gateway": fake_cluster.PASSWORD}), "the password is in no log of"),
    "a log cannot be read": (lambda c: c.logs.update({"tre/tre-gate-1/gate": "ERROR no connection"}), "every container log"),
    "a log from before a restart cannot be read": (
        lambda c: (status_of(c.proxy, "chp").update(restartCount=1), c.logs.update({"tre/proxy-1/chp previous": "ERROR no connection"})),
        "every container log"),
}  # fmt: skip

# The same, with --slow.
SERVER_FREE = "the server does not run the statement any more"
BROKEN_SLOW = {
    "the server process of the statement cannot be read": (statement_ended("77", 77), SERVER_FREE),
    "a server process cannot be read, and which one ran the statement is not known": (statement_ended("", 78), SERVER_FREE),
}


# The same, with the airlock on.
SUBMIT = "INSERT INTO airlock.submission (entrypoint, purpose, code) VALUES"
WRITE_CHECK = "the role can write to no schema"


# All that the contract gives a session in the schema `airlock`, and not what the script thinks that this is.
RIGHTS_TO_SUBMIT = ["schema USAGE", "submission.entrypoint INSERT", "submission.purpose INSERT", "submission.code INSERT"]


def allowed(text):
    return lambda c: c.answers.update({text: {"out": "1"}})


def writes(*tables):
    return lambda c: c.answers.update({"WITH schemas": {"out": json.dumps({"tables": 9, "database": False, "schemas": [], "write": tables})}})


def holds(*more, without=()):
    rights = [right for right in RIGHTS_TO_SUBMIT if right not in without] + list(more)
    return lambda c: c.answers.update({"WITH things": {"out": json.dumps(rights)}})


def drain_entries(*entries):
    """In place of the one variable that says whether the controller drains."""
    def change(cluster):
        [deployment] = [d for d in cluster.objects["deployments"] if d["metadata"]["name"] == "airlock-controller"]
        [container] = deployment["spec"]["template"]["spec"]["containers"]
        container["env"] = [e for e in container["env"] if e["name"] != "AIRLOCK_DRAIN"] + [{"name": "AIRLOCK_DRAIN"} | entry for entry in entries]
    return change


def inserts(answers, **more):
    """What some inserts say, by their number. The first is the probe, 2 uses the budget up, 3 is refused, and the rest wait."""
    def change(cluster):
        cluster.instead = answers
        vars(cluster).update(more)
    return change


# What a run without options leaves open while the airlock is on.
OPTIONS = [f"NOT SHOWN (run with --airlock and --page): {what}" for what in (
    "what a run and its logs may show and reach (docs/tre-airlock.md, tests 2, 4 to 8 and 14 to 17)",
    "what three people see and may do on the page of the airlock (docs/tre-airlock.md, tests 1 and 9 to 13)")] + [
    f"NOT SHOWN (run with {options}, {live_check.DISPOSABLE}): {what}" for options, what in (
        ("--airlock, --page and --restore", "the newest backup restored, and no old approval good after it (docs/tre-airlock.md, test 18)"),
        ("--airlock and --turn-off", "the airlock turned off during a run, and on again (docs/tre-airlock.md, test 19)"))]
SUBMITS, RIGHTS, DRAIN = "the session inserts into airlock.submission", "the session may insert three columns", "the controller is told once whether to drain"
NEXT_FAILS, BACK = "after the budget is used up with undone inserts, the next one fails", "and it works again within two minutes"
USED_UP = {"error": "ERROR:  2200H: nextval: reached maximum value", "status": 0, "out": ""}
KILLED, NO_CONNECTION = {"status": -9, "out": "", "error": ""}, {"status": 2, "out": "", "error": "psql: error: connection to server failed"}
OTHER_ERROR = {"status": 0, "out": "", "error": "ERROR:  57014: canceling statement due to statement timeout"}
SPENT = {"budget": 0, "used_up": 0}

SOME_ID = "00000000-0000-4000-8000-000000000000"
READY, ISSUED = "the certificate of the page is ready, and its namespace enforces `restricted` now", "cert-manager issued the certificate that the page serves while its namespace enforced `restricted`"
STRANGER = "the page sends a stranger to the login of the hub, from each of its paths"


def of_the_page(method, path, answer, scheme="https"):
    return lambda cluster: cluster.web.update({(scheme, method, f"{AIRLOCK['domain']}{path}"): answer})


def certificate_is(status):
    return lambda cluster: cluster.find("certificates", "tre-airlock", "airlock-web-tls")["status"]["conditions"][0].update(status=status)


BROKEN_AIRLOCK = {
    "the session cannot submit": (lambda c: c.answers.update({SUBMIT: {"error": "ERROR:  42501: x"}}), SUBMITS),
    "the first insert is killed": (inserts({1: KILLED}), SUBMITS), "it has no connection": (inserts({1: NO_CONNECTION}), SUBMITS),
    "the budget was used up before, and is not set back": (inserts({}, **SPENT, reset_after=1000), SUBMITS),
    "it was used up before, and the insert after that is killed": (inserts({5: KILLED}, **SPENT), SUBMITS),
    "using the budget up fails for another reason": (inserts({2: OTHER_ERROR, 3: USED_UP}), NEXT_FAILS), "it is killed": (inserts({2: KILLED, 3: USED_UP}), NEXT_FAILS),
    "the insert after it fails for another reason": (inserts({3: OTHER_ERROR}), NEXT_FAILS), "that one is killed": (inserts({3: KILLED}), NEXT_FAILS),
    "that one has the right error and is killed": (inserts({3: USED_UP | {"status": -9}}), NEXT_FAILS),
    "the budget is back too late": (inserts({}, reset_after=121, insert_takes=3), BACK),
    "an insert during the wait has no connection": (inserts({5: NO_CONNECTION}), BACK), "one is killed": (inserts({5: KILLED}), BACK),
    "one fails for another reason": (inserts({5: OTHER_ERROR}), BACK),
    **{f"the drain of the controller is {what}": (drain_entries(*entries), DRAIN) for what, entries in {
        "missing": (), "empty": ({"value": ""},), "another word": ({"value": "False"},), "from elsewhere": ({"valueFrom": {}},),
        "there twice": ({"value": "false"}, {"value": "false"}), "both": ({"value": "false"}, {"value": "true"})}.items()},
    **{f"the session has the right {right}": (holds(right), RIGHTS) for right in (
        "submission TRUNCATE", "submission.code UPDATE", "submission.budget INSERT", "submission.id SELECT", "submission.code INSERT WITH GRANT OPTION",
        "submission_budget_seq USAGE", "budget_reset_at SELECT", "reset_budget EXECUTE", "schema CREATE")},
    "the session lacks a right": (holds(without=["submission.code INSERT"]), RIGHTS), "the session has no right": (lambda c: c.answers.update({"WITH things": {"out": ""}}), RIGHTS),
    "the rights cannot be read": (lambda c: c.answers.update({"WITH things": {"status": 2, "out": json.dumps(RIGHTS_TO_SUBMIT)}}), RIGHTS),
    "a refusal that is a lost connection": (lambda c: c.answers.update({"DELETE FROM airlock": {"status": 2, "error": "ERROR:  42501: x"}}), "refused: the session may not delete one"),
    "the session was started before the airlock was on": (writes(), WRITE_CHECK),
    "the session can write to another table": (writes("airlock.submission", "vocab.concept"), WRITE_CHECK),
    **{f"the session can: {what}": (allowed(text), f"refused: the session may not {what}") for what, text in {
        "read the submissions": "SELECT count(*) FROM airlock.submission", "read its own": "session_role = current_user", "get the id back": "RETURNING",
        "set id": "code, id)", "set session_role": "code, session_role)", "set submitted_at": "code, submitted_at)", "change one": "UPDATE airlock",
        "delete one": "DELETE FROM airlock", "lock the table": "LOCK TABLE airlock", "set the budget back": "reset_budget",
        "read when the budget was set back": "budget_reset", "create a table in the schema": "CREATE TABLE airlock", "become tre_submitter": "SET ROLE tre_submitter"}.items()},
    "undone inserts do not count": (lambda c: setattr(c, "spend", lambda attempts: True), NEXT_FAILS),
    "nothing sets the budget back": (lambda c: setattr(c, "reset_after", 1000), BACK),
    **{f"the database does not admit {who}": (
        lambda c, place=place: c.policy("postgres", "tre-data")["spec"]["ingress"][0]["fromEndpoints"].pop(place), POLICIES_OF.format("tre-data", 3))
        for who, place in {"the controller": -2, "the runs": -1}.items()},
    "the hub does not admit the page": (lambda c: c.policy("hub", "tre")["spec"]["ingress"][0]["fromEndpoints"].pop(), POLICIES_OF.format("tre", 6)),
    "the name of the controller's pod resolves in the session": (change(lambda c: c.network, names={"10-1-0-30.tre-airlock.pod.cluster.local": "resolved: 10.1.0.30"}), "no name resolves"),
    "the page is open to the session": (open_port("10.0.0.32", 8080), "no connection to any other service or pod"),
    "the pod of the page is open to the session": (open_port("10.1.0.32", 8080), "no connection to any other service or pod"),
    "the records are open to the session": (open_port("10.0.0.31", 5432), "no connection to any other service or pod"),
    # The page as a stranger sees it, and test 20.
    "the certificate of the page was not issued": (certificate_is("False"), READY),
    "nobody knows whether it was": (lambda c: c.find("certificates", "tre-airlock", "airlock-web-tls").pop("status"), READY),
    "the namespace of the page enforces less": (lambda c: c.find("namespaces", "tre", "tre-airlock")["metadata"]["labels"].update({"pod-security.kubernetes.io/enforce": "baseline"}), READY),
    "the namespace of the page enforces nothing": (lambda c: c.find("namespaces", "tre", "tre-airlock")["metadata"]["labels"].pop("pod-security.kubernetes.io/enforce"), READY),
    **{f"a stranger sees {path}": (of_the_page("GET", path, (200, None)), STRANGER) for path in ("/exports", f"/exports/{SOME_ID}", f"/views/{SOME_ID}")},
    **{f"a stranger is sent {where}": (of_the_page("GET", "/exports", (302, url)), STRANGER) for where, url in {
        "to another host": "https://other.example.org/hub/api/oauth2/authorize", "to a login without TLS": "http://tre.example.org/hub/api/oauth2/authorize",
        "to another path": "https://tre.example.org/hub/login", "to the page itself": "/hub/api/oauth2/authorize"}.items()},
    "a stranger can open a view": (of_the_page("POST", f"/reviews/{SOME_ID}", (303, f"/views/{SOME_ID}")), "a stranger is refused a review, a decision and a download"),
    "a stranger can decide": (of_the_page("POST", f"/views/{SOME_ID}/reject", (303, f"/views/{SOME_ID}")), "a stranger is refused a review, a decision and a download"),
    "a stranger can approve": (of_the_page("POST", f"/views/{SOME_ID}/approve", (303, f"/views/{SOME_ID}")), "a stranger is refused a review, a decision and a download"),
    "a stranger can download": (of_the_page("POST", f"/exports/{SOME_ID}/files/1", (200, None)), "a stranger is refused a review, a decision and a download"),
    "the page has no download": (of_the_page("POST", f"/exports/{SOME_ID}/files/1", (404, None)), "a stranger is refused a review, a decision and a download"),
    "the page has a link to a file": (of_the_page("GET", f"/exports/{SOME_ID}/files/1", (302, "/x")), "no link leads to a download"),
    "the page speaks plain HTTP": (of_the_page("GET", "/exports", (200, None), "http"), "plain HTTP serves nothing of the page"),
    "it sends its login over plain HTTP": (of_the_page("GET", "/oauth_callback", (302, "http://tre-airlock.example.org/exports"), "http"), "plain HTTP serves nothing of the page"),
}  # fmt: skip


class ClusterTest(unittest.TestCase):
    """The whole script on a cluster that keeps the contract, and on one that breaks it in one place."""

    def check(self, change=lambda cluster: None, *options, **airlock):
        with tempfile.TemporaryDirectory() as folder:
            cluster = fake_cluster.Cluster(folder, **airlock)
            change(cluster)
            status, out = cluster.check(live_check, *options)
        without(self, out, (fake_cluster.PASSWORD, "PLAINTEXT"))
        return status, out.splitlines()

    def test_a_cluster_that_keeps_the_contract(self):
        # With --slow, another process that cannot be read does not matter when the one of the statement is known.
        for given in ((), (statement_ended("77", 78), "--slow")):
            status, lines = self.check(*given)
            self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
            self.assertEqual(status, 0)

    def test_each_way_to_break_it_is_a_failure(self):
        cases = [(what, case, ()) for what, case in BROKEN.items()] + [(what, case, ("--slow",)) for what, case in BROKEN_SLOW.items()]
        for what, (change, line), options in cases:
            with self.subTest(what):
                status, lines = self.check(change, *options)
                self.assertEqual(status, 1)
                self.assertTrue([got for got in lines if got.startswith(f"FAIL {line}")], [got for got in lines if got[:4] == "FAIL"])
                self.assertFalse([got for got in lines if got.startswith(f"ok   {line}")])

    def test_a_cluster_with_the_airlock_on(self):
        """Test 3 of docs/tre-airlock.md, and what the airlock adds to the checks of the hub."""
        status, lines = self.check(enabled=True)
        self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
        # What only --airlock and --page can show is not shown, and nothing else.
        self.assertEqual((status, [line for line in lines if line.startswith("NOT SHOWN")]), (1, OPTIONS))
        for line in ("ok   the role can write to no schema and to no table but airlock.submission", "ok   the session inserts into airlock.submission",
                     "ok   after the budget is used up with undone inserts, the next one fails", "ok   and it works again within two minutes (61 s)",
                     f"ok   {DRAIN}", f"ok   {RIGHTS} of airlock.submission, and has no other right in the schema"):  # fmt: skip
            self.assertIn(line, lines)

    def test_each_way_to_break_the_airlock_is_a_failure(self):
        for what, (change, line) in BROKEN_AIRLOCK.items():
            with self.subTest(what):
                status, lines = self.check(change, enabled=True)
                self.assertEqual(status, 1)
                self.assertTrue([got for got in lines if got.startswith(f"FAIL {line}")], [got for got in lines if got[:4] == "FAIL"])
                # A session that has more than the contract gives it ends the checks, and that comes first in the result.
                stops = what.startswith(("the session has the right ", "the session can: ", "a refusal that is a lost connection"))
                self.assertEqual("The checks end here." in lines, stops)
                self.assertEqual(sum(got.startswith("STOPPED, and nothing more was sent, because this is not so: " + line) for got in lines), int(stops))
                self.assertEqual(any(got.startswith("Workspace (test 8)") for got in lines), not stops)
                self.assertFalse([got for got in lines if got.startswith(f"ok   {line}")])

    def test_when_nothing_says_that_the_certificate_was_issued_under_the_label(self):
        """All is as it should be now, and the solver may never have run under `restricted`. That is no failure, and it is not shown."""
        def namespace(cluster):
            return cluster.find("namespaces", "tre", "tre-airlock")["metadata"]

        def label_came_later(cluster):
            namespace(cluster)["managedFields"][0]["time"] = fake_cluster.when(fake_cluster.CREATED - 6000)

        def two_writers(cluster):
            """The one who set it last does not matter: the other one has set the same before."""
            namespace(cluster)["managedFields"].append(namespace(cluster)["managedFields"][0] | {"manager": "another", "time": fake_cluster.when(fake_cluster.CREATED)})

        for what, change, reason in (
            ("another one is served", lambda c: setattr(c, "served", b"a temporary one"), "cert-manager has no request with that certificate"),
            ("the request is gone", lambda c: c.objects["certificaterequests"].pop(0), "cert-manager has no request with that certificate"),
            ("it was asked for before the label", label_came_later, "it was asked for at "),
            ("in the same second", lambda c: namespace(c)["managedFields"][0].update(time=fake_cluster.when(fake_cluster.CREATED - 7000)), "it was asked for at "),
            ("in the second in which the namespace was made", lambda c: c.objects["certificaterequests"][0]["metadata"].update(creationTimestamp=namespace(c)["creationTimestamp"]), "it was asked for at "),
            ("nobody says who set the label", lambda c: namespace(c).pop("managedFields"), "the API server does not say since when"),
            ("another label only", lambda c: namespace(c)["managedFields"].pop(0), "the API server does not say since when"),
        ):  # fmt: skip
            with self.subTest(what):
                status, lines = self.check(change, enabled=True)
                self.assertEqual((status, [line for line in lines if line.startswith("FAIL")]), (1, []))
                self.assertEqual([line.startswith(f"NOT SHOWN ({reason}") for line in lines if line.endswith(ISSUED) and "NOT SHOWN" in line], [True], lines)
                self.assertNotIn(f"ok   {ISSUED}", lines)
        for change in (lambda c: None, two_writers):
            _, lines = self.check(change, enabled=True)
            self.assertEqual((lines.count(f"ok   {ISSUED}"), [line for line in lines if line.startswith("NOT SHOWN")]), (1, OPTIONS))

    def test_nothing_that_could_change_the_budget_is_sent_unless_the_airlock_works(self):
        """Also with rights that the session should not have: a rollback undoes neither an attempt nor a reset."""
        def sent(*changes, **airlock):
            def change(cluster):
                clusters.append(cluster)
                for each in changes:
                    each(cluster)

            clusters = []
            status, lines = self.check(change, enabled=True, **airlock)
            of_the_airlock = [text for text in clusters[0].statements if "airlock." in text]
            return status, lines, of_the_airlock, [text for text in of_the_airlock if re.search(r"INSERT\s+INTO|COPY|reset_budget\s*\(|(next|set)val\s*\(", text, re.I)]

        drifted = (holds("submission.id INSERT", "submission.session_role INSERT", "submission.submitted_at INSERT", "submission.id SELECT", "reset_budget EXECUTE"),
                   *(allowed(text) for text in ("code, id)", "code, session_role)", "code, submitted_at)", "RETURNING", "reset_budget")))  # fmt: skip
        not_known, unclear = "whether the airlock drains is not known", drain_entries({"value": "maybe"})
        self.assertGreater(len(sent()[3]), 6)
        for what, changes, airlock, why in (
            ("draining", (), {"drain": True}, "the airlock drains, so nothing sets the budget back"),
            ("missing", (drain_entries(),), {}, not_known), ("unclear", (unclear,), {}, not_known),
        ):  # fmt: skip
            for rights in ((), drifted):
                with self.subTest(what, drifted=bool(rights)):
                    status, lines, statements, changing = sent(*changes, *rights, **airlock)
                    self.assertEqual(changing, [])
                    if rights:
                        # Nothing at all is sent once a session has a right too many.
                        self.assertEqual((status, statements, "The checks end here." in lines), (1, [], True))
                        self.assertTrue([line for line in lines if line.startswith(f"FAIL {RIGHTS}")])
                        continue
                    # The rest is asked all the same.
                    self.assertGreater(len(statements), 5)
                    self.assertFalse([line for line in lines if line.startswith(f"FAIL {RIGHTS}")])
                    self.assertEqual((status, bool([line for line in lines if line.startswith("FAIL")])), (1, bool(changes)))
                    # That something works can be left out, and that something is refused cannot.
                    for word, skipped in (("SKIP", SUBMITS), ("SKIP", "the budget of submissions is used up, and is back within two minutes"),
                                          *(("NOT SHOWN", f"refused: the session may not {it}") for it in ("get the id back", "set id", "set session_role", "set submitted_at", "set the budget back"))):  # fmt: skip
                        self.assertIn(f"{word} ({why}): {skipped}", lines)
                        self.assertFalse([line for line in lines if line.startswith(f"ok   {skipped}")])

    def test_a_hub_and_a_cluster_that_do_not_agree_on_the_airlock(self):
        """No end with 0, and what the airlock needs is asked for, with any options."""
        def without_a_page(cluster):
            settings = cluster.find("configmaps", "tre", "tre-hub")["data"]
            settings["config.json"] = json.dumps({key: value for key, value in json.loads(settings["config.json"]).items() if key != "airlock"})

        def with_a_page_that_is_empty(cluster):
            settings = cluster.find("configmaps", "tre", "tre-hub")["data"]
            settings["config.json"] = json.dumps(json.loads(settings["config.json"]) | {"airlock": {}})

        def without_a_controller(cluster):
            cluster.objects["deployments"] = [each for each in cluster.objects["deployments"] if each["metadata"]["name"] != "airlock-controller"]

        agree = "the hub has a page of the airlock when the controller of the airlock is there, and only then"
        for what, change, why in (("no page", without_a_page, "there is no page in the configuration of the hub"), ("a page without a host", with_a_page_that_is_empty, "there is no page in the configuration of the hub"),
                                  ("no controller", without_a_controller, "there is no controller")):  # fmt: skip
            for options in ((), ("--airlock", "bob")):
                with self.subTest(what, options=options):
                    status, lines = self.check(change, *options, enabled=True)
                    self.assertEqual((status, lines.count(f"FAIL {agree}: {why}")), (1, 1))
                    self.assertEqual([line for line in lines if line.startswith("NOT SHOWN (run")], [] if "--airlock" in options else OPTIONS)
        for enabled in (True, False):
            self.assertIn(f"ok   {agree}", self.check(enabled=enabled)[1])

    def test_a_signal_goes_before_all_that_was_found(self):
        """The result is there all the same, with what was found until then."""
        def stopped(number):
            def section(report, *_):
                report.check("something before it", False)
                raise live_check.Signalled(number)

            return section

        for number, status in ((signal.SIGINT, 130), (signal.SIGTERM, 143), (signal.SIGHUP, 129)):
            with mock.patch.object(live_check, "check_deployment", stopped(number)):
                found, lines = self.check()
            self.assertEqual((found, lines.count("  something before it"), lines.count("  the checks ran to their end")), (status, 1, 1))
            self.assertIn("The checks end here: they were stopped.", lines)

    def test_a_signal_before_or_after_the_central_checks_still_prints_the_summary(self):
        """Ctrl-C before the central checks (e.g. reading pods or Session) or after them (during conclude) still prints the FAILED summary."""
        real_get = live_check.get

        def interrupted_pods(*args):
            if args == ("pods", "-A"):
                raise live_check.Signalled(signal.SIGINT)
            return real_get(*args)

        for label, target, side_effect in (
            ("while reading pods", "get", interrupted_pods),
            ("while building Session", "Session", live_check.Signalled(signal.SIGINT)),
            ("during conclude", "MANUAL", None),
        ):
            with self.subTest(label):
                if target == "MANUAL":
                    with mock.patch.object(live_check.Report, "leave", side_effect=live_check.Signalled(signal.SIGINT)):
                        found, lines = self.check()
                else:
                    with mock.patch.object(live_check, target, side_effect=side_effect):
                        found, lines = self.check()
                self.assertEqual((found, lines.count("  the checks ran to their end")), (130, 1), lines)
                self.assertIn("The checks end here: they were stopped.", lines)
                self.assertTrue(any(line.startswith("FAILED: ") for line in lines), lines)

        # Real OS SIGINT sent to the script as a subprocess during the initial `kubectl get pods -A` (before the old central try).
        with tempfile.TemporaryDirectory() as folder:
            cluster, host = fake_cluster.Cluster(folder), "tre.invalid"
            settings = cluster.config_map("config.json")["data"]
            settings["config.json"] = settings["config.json"].replace("tre.example.org", host)
            path = cluster.save()
            waiting = pathlib.Path(folder) / "waiting"
            kubectl = path / "kubectl"
            real_kubectl = kubectl.read_text()
            kubectl.write_text(f'#!/bin/sh\nif [ "$1" = "get" ] && [ "$2" = "pods" ]; then touch "{waiting}"; sleep 30; fi\n' + real_kubectl.partition("\n")[2])
            kubectl.chmod(0o755)
            process = subprocess.Popen(
                [sys.executable, live_check.__file__, host, fake_cluster.USER], text=True,
                env=os.environ | {"PATH": f"{path}:{os.environ['PATH']}"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)  # fmt: skip
            try:
                deadline = time.monotonic() + 30
                while not waiting.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(waiting.exists())
                process.send_signal(signal.SIGINT)
                out, _ = process.communicate(timeout=30)
            finally:
                process.kill()
            self.assertEqual(process.returncode, 130, out)
            self.assertIn("\nThe checks end here: they were stopped.\n", out)
            self.assertRegex(out, r"\nFAILED: \d+ of \d+ checks\n(?:  .*\n)*  the checks ran to their end\n")

        # Real OS SIGINT delivered via the CLI signal mask during conclude (Report.leave and Report.finish),
        # and verify the caller's signal mask is restored after main(unblock=before).
        for hook in ("leave", "finish"):
            with self.subTest("real_signal_during_conclude", hook=hook), tempfile.TemporaryDirectory() as folder:
                waiting = pathlib.Path(folder) / "waiting"
                script = f"""
import pathlib, signal, sys, time
from unittest import mock
sys.path.insert(0, {str(pathlib.Path(live_check.__file__).parent)!r})
import fake_cluster, live_check
cluster = fake_cluster.Cluster({folder!r})
real = getattr(live_check.Report, {hook!r})
fired = False
def slow(self, *args, **kwargs):
    global fired
    if not fired:
        fired = True
        pathlib.Path({str(waiting)!r}).write_text("ready")
        time.sleep(10)
    return real(self, *args, **kwargs)
before = signal.pthread_sigmask(signal.SIG_BLOCK, live_check.SIGNALS)
live_check.exit_on_signals()
with (mock.patch.object(live_check.Report, {hook!r}, slow),
      mock.patch.object(live_check.subprocess, "run", cluster.run),
      mock.patch.object(live_check.shutil, "which", return_value="kubectl"),
      mock.patch.object(live_check.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("203.0.113.1", 443))]),
      mock.patch.object(live_check.Outside, "ask", lambda outside, *a, **k: cluster.ask(*a, **k, host=outside.host)),
      mock.patch.object(live_check.Outside, "certificate_days", return_value=60),
      mock.patch.object(live_check.Outside, "certificate", lambda _: cluster.served),
      mock.patch.object(sys, "argv", ["live_check.py", fake_cluster.HOST, fake_cluster.USER])):
    status = live_check.main(unblock=before)
assert signal.pthread_sigmask(signal.SIG_BLOCK, []) == before, "signal mask not restored"
sys.exit(status)
"""
                process = subprocess.Popen([sys.executable, "-c", script], text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                try:
                    deadline = time.monotonic() + 30
                    while not waiting.exists() and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertTrue(waiting.exists())
                    process.send_signal(signal.SIGINT)
                    out, _ = process.communicate(timeout=30)
                finally:
                    process.kill()
                self.assertEqual(process.returncode, 130, out)
                self.assertIn("\nThe checks end here: they were stopped.\n", out)
                self.assertRegex(out, r"\nFAILED: \d+ of \d+ checks\n(?:  .*\n)*  the checks ran to their end\n")

        # Real pending SIGINT arriving after conclude()'s initial sigpending() check and delivered right at SIG_UNBLOCK.
        with self.subTest("pending_signal_at_conclude_unblock"), tempfile.TemporaryDirectory() as folder:
            script = f"""
import os, signal, sys
from unittest import mock
sys.path.insert(0, {str(pathlib.Path(live_check.__file__).parent)!r})
import fake_cluster, live_check
cluster = fake_cluster.Cluster({folder!r})
before = signal.pthread_sigmask(signal.SIG_BLOCK, live_check.SIGNALS)
live_check.exit_on_signals()
real_getsignal = signal.getsignal
sent = False
def send_before_unblock(sig):
    global sent
    if not sent:
        sent = True
        os.kill(os.getpid(), signal.SIGINT)
    return real_getsignal(sig)
real_conclude = live_check.conclude
def conclude_with_left_behind(report, *args, **kwargs):
    report.leave_behind("undo this by hand")
    with mock.patch.object(signal, "getsignal", send_before_unblock):
        return real_conclude(report, *args, **kwargs)
with (mock.patch.object(live_check, "conclude", conclude_with_left_behind),
      mock.patch.object(live_check.subprocess, "run", cluster.run),
      mock.patch.object(live_check.shutil, "which", return_value="kubectl"),
      mock.patch.object(live_check.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("203.0.113.1", 443))]),
      mock.patch.object(live_check.Outside, "ask", lambda outside, *a, **k: cluster.ask(*a, **k, host=outside.host)),
      mock.patch.object(live_check.Outside, "certificate_days", return_value=60),
      mock.patch.object(live_check.Outside, "certificate", lambda _: cluster.served),
      mock.patch.object(sys, "argv", ["live_check.py", fake_cluster.HOST, fake_cluster.USER])):
    status = live_check.main(unblock=before)
assert signal.pthread_sigmask(signal.SIG_BLOCK, []) == before, "signal mask not restored"
sys.exit(status)
"""
            done = subprocess.run([sys.executable, "-c", script], text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30, check=False)
            self.assertEqual(done.returncode, 130, done.stdout)
            self.assertIn("\nThe checks end here: they were stopped.\n", done.stdout)
            self.assertRegex(done.stdout, r"\nFAILED: \d+ of \d+ checks\n(?:  .*\n)*  the checks ran to their end\n")
            self.assertEqual(done.stdout.count("TO DO BY HAND: undo this by hand"), 2, done.stdout)

        # Also verify main(unblock=before) restores the caller's signal mask on a normal run.
        before = signal.pthread_sigmask(signal.SIG_BLOCK, live_check.SIGNALS)
        try:
            cluster = fake_cluster.Cluster(tempfile.mkdtemp())
            try:
                with (mock.patch.object(live_check.subprocess, "run", cluster.run),
                      mock.patch.object(live_check.shutil, "which", return_value="kubectl"),
                      mock.patch.object(live_check.time, "sleep", cluster.sleep),
                      mock.patch.object(live_check.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("203.0.113.1", 443))]),
                      mock.patch.object(live_check.Outside, "ask", lambda outside, *a, **k: cluster.ask(*a, **k, host=outside.host)),
                      mock.patch.object(live_check.Outside, "certificate_days", return_value=60),
                      mock.patch.object(live_check.Outside, "certificate", lambda _: cluster.served),
                      mock.patch.object(sys, "argv", ["live_check.py", fake_cluster.HOST, fake_cluster.USER]),
                      contextlib.redirect_stdout(io.StringIO())):
                    live_check.main(unblock=before)
                self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []), before)
            finally:
                shutil.rmtree(cluster.folder, ignore_errors=True)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, before)

    def test_a_budget_that_was_used_up_before_proves_nothing_until_an_insert_works(self):
        _, lines = self.check(inserts({}, **SPENT), enabled=True)
        self.assertEqual([line for line in lines if line.startswith(("FAIL", "NOT SHOWN"))], OPTIONS)
        first = next(i for i, line in enumerate(lines) if line.startswith("SKIP (inconclusive: the budget was used up before this check"))
        self.assertLess(first, lines.index(f"ok   {SUBMITS}"))
        # And where it does not come back, no insert is called a good one.
        lines = self.check(inserts({}, **SPENT, reset_after=1000), enabled=True)[1]
        self.assertFalse([line for line in lines if line.startswith((f"ok   {SUBMITS}", f"ok   {NEXT_FAILS}", f"ok   {BACK}"))])

    def test_the_budget_may_come_back_while_it_is_used_up(self):
        """Between the batch and the insert after it, so the insert works, and the script tries again."""
        _, lines = self.check(inserts({3: {"status": 0, "out": "", "error": ""}}), enabled=True)
        self.assertEqual([line for line in lines if line.startswith(("FAIL", "NOT SHOWN"))], OPTIONS)

    def test_a_submission_that_is_kept_is_a_failure(self):
        sql = live_check.Session.sql
        for kept in ({"rollback": False}, {"semicolon": False}):
            def keeps(session, *statements, **more):
                return sql(session, *statements, **more | (kept if statements[0].startswith(SUBMIT) else {}))

            with self.subTest(kept), mock.patch.object(live_check.Session, "sql", keeps):
                status, lines = self.check(enabled=True)
                self.assertEqual(status, 1)
                self.assertTrue([line for line in lines if line.startswith("FAIL") and "not rolled back" in line], lines)

    def test_psql_gets_each_statement_between_begin_and_rollback(self):
        """The program that runs in the session, with a psql that writes down what it reads."""
        with tempfile.TemporaryDirectory() as folder:
            psql = pathlib.Path(folder, "psql")
            psql.write_text(f'#!/bin/sh\ncat >> "{folder}/read"; echo end >> "{folder}/read"; echo said; echo wrong >&2; exit 3\n')
            psql.chmod(0o755)
            queries = [{"sql": sql, "env": {}, "rollback": True, "semicolon": True} for sql in ("INSERT 1", "INSERT 2")]
            done = subprocess.run([sys.executable, "-I", "-c", live_check.SQL], input=json.dumps(queries), text=True, capture_output=True,
                                  env=os.environ | {"PATH": f"{folder}:{os.environ['PATH']}"}, check=True)  # fmt: skip
            self.assertEqual(pathlib.Path(folder, "read").read_text(), "BEGIN;\nINSERT 1;\nROLLBACK;\nend\nBEGIN;\nINSERT 2;\nROLLBACK;\nend\n")
        self.assertEqual(json.loads(done.stdout), [{"status": 3, "out": "said", "error": "wrong"}] * 2)

    def test_without_the_airlock_its_test_is_skipped(self):
        self.assertIn("SKIP (the airlock is off): the session can submit to the airlock, and nothing else there", self.check()[1])

    def test_what_cannot_be_seen_is_skipped_with_the_reason(self):
        def another_session(cluster):
            other = fake_cluster.pod("tre", "jupyter-bob", dict(live_check.SESSION_LABELS), "desktop", ip="10.1.0.99")
            cluster.add(other)
            cluster.logs["tre/jupyter-bob/desktop"] = "ERROR nobody may read this"

        def restarted(cluster):
            status_of(cluster.proxy, "chp")["restartCount"] = 1

        def pending(cluster):
            new = fake_cluster.pod("tre", "hub-2", cluster.hub["metadata"]["labels"], "hub", ip="10.1.0.98")
            new["status"] = {"phase": "Pending"}
            cluster.objects["pods"].append(new)

        def old_alloy(cluster):
            status_of(cluster.alloy, "alloy")["state"]["running"].update(startedAt="2020-01-01T00:00:00Z")

        # A restart shows it, so it is no matter of this cluster.
        status, lines = self.check(old_alloy)
        self.assertEqual((status, [line.partition(";")[0] for line in lines if line.startswith(("FAIL", "NOT SHOWN"))]), (1, ["NOT SHOWN (not known for monitoring/monitoring-alloy-1/alloy"]))
        for change, reason, what in (
            (no_policy_status(), "Cilium publishes no status", "Cilium accepts all of these policies"),
            (lambda c: c.web.update({("http", "GET", "/"): live_check.NoConnection("port 80 does not answer")}),
             "port 80 does not answer from here", "plain HTTP serves nothing"),
            (lambda c: c.objects["pods"].remove(c.alloy), "no running container has an image named alloy", TIED),
            (another_session, "not read: they are of other researchers", "the password is in no log of the 1 other sessions"),
            (restarted, "removed by the kubelet", "the password is in no log of tre/proxy-1/chp before its restart"),
            (pending, "not started", "the password is in no log of tre/hub-2/hub"),
        ):  # fmt: skip
            with self.subTest(what):
                status, lines = self.check(change)
                self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
                self.assertEqual(status, 0)
                self.assertTrue([got for got in lines if got.startswith(f"SKIP ({reason}") and what in got], lines)
                self.assertFalse([got for got in lines if got.startswith(f"ok   {what}")])

    def test_partial_pod_logs_cannot_make_the_password_check_pass(self):
        """Partial output from failed/timed-out kubectl logs is searched for the password, but never counts as a read log proving absence; --previous stdout is captured too."""
        # 1. Every kubectl logs call fails, one with benign partial stdout: must FAIL, not pass as "ok ... any container".
        def all_logs_fail_with_benign_partial(cluster):
            real = cluster.run

            def run(cmd, **kwargs):
                if cmd[:2] == ["kubectl", "logs"]:
                    return subprocess.CompletedProcess(cmd, 1, "benign prefix\n" if "hub-1" in cmd else "", "connection reset")
                return real(cmd, **kwargs)

            cluster.run = run

        with self.subTest("all_fail_benign_partial"):
            status, lines = self.check(all_logs_fail_with_benign_partial)
            self.assertEqual(status, 1)
            self.assertTrue(any(line.startswith("FAIL the password is in no log of any container") for line in lines), lines)
            self.assertFalse(any(line.startswith("ok   the password is in no log of") for line in lines), lines)

        # 2. Failed or timed-out read with password in partial stdout reports FAIL naming that container.
        for kind in ("nonzero", "timeout"):
            def one_log_leaks_partial(cluster, kind=kind):
                real = cluster.run

                def run(cmd, **kwargs):
                    if cmd[:2] == ["kubectl", "logs"] and "proxy-1" in cmd:
                        if kind == "timeout":
                            raise subprocess.TimeoutExpired(cmd, 300, output=f"leaked {fake_cluster.PASSWORD}\n".encode())
                        return subprocess.CompletedProcess(cmd, 1, f"leaked {fake_cluster.PASSWORD}\n", "connection reset")
                    return real(cmd, **kwargs)

                cluster.run = run

            with self.subTest("partial_leak", kind=kind):
                status, lines = self.check(one_log_leaks_partial)
                self.assertEqual(status, 1)
                self.assertTrue(any(line.startswith("FAIL the password is in no log of") and "tre/proxy-1/chp" in line for line in lines), lines)

        # 3. --previous returns "previous terminated container ... not found" on stderr alongside password on stdout: must still catch the password.
        def previous_leaks_stdout(cluster):
            status_of(cluster.proxy, "chp")["restartCount"] = 1
            real = cluster.run

            def run(cmd, **kwargs):
                if cmd[:2] == ["kubectl", "logs"] and "--previous" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, f"leaked {fake_cluster.PASSWORD}\n", "Error from server (BadRequest): previous terminated container \"chp\" in pod \"proxy-1\" not found")
                return real(cmd, **kwargs)

            cluster.run = run

        with self.subTest("previous_stdout_leak"):
            status, lines = self.check(previous_leaks_stdout)
            self.assertEqual(status, 1)
            self.assertTrue(any(line.startswith("FAIL the password is in no log of") and "tre/proxy-1/chp before its restart" in line for line in lines), lines)

    def test_what_can_be_skipped_in_a_run_that_ends_with_0(self):
        """docs/tre-hub.md has a list of it. {a word of its item: (how, options, {the reasons that the script prints})}"""
        def nothing(cluster):
            pass

        def pending(cluster):
            new = fake_cluster.pod("tre", "hub-2", cluster.hub["metadata"]["labels"], "hub", ip="10.1.0.98")
            cluster.objects["pods"].append(new | {"status": {"phase": "Pending"}})

        def restarted(cluster):
            status_of(cluster.proxy, "chp")["restartCount"] = 1

        def without(namespace, *names):
            """Neither the Services nor the pods of these."""
            def apply(cluster):
                for name in names:
                    no_service(namespace, name)(cluster)
                cluster.objects["pods"] = [pod for pod in cluster.objects["pods"] if (pod["metadata"]["namespace"], re.sub("-[01]$", "", pod["metadata"]["name"])) not in [(namespace, name.partition("-")[0]) for name in names]]

            return apply

        cases = {
            "no IPv6 address": (nothing, {}, "the session has no IPv6 address): no connection to the internet over IPv6"),
            "no other hub": (without("jupyter", "hub"), {}, "not in this cluster): no connection to the other hub"),
            "no proxy of it": (without("jupyter", "proxy-public", "proxy-api"), {}, "not in this cluster): no connection to the proxy of the other hub"),
            "no log store": (without("monitoring", "loki"), {}, "not in this cluster): no connection to the log store"),
            "port 80 of a public host": (lambda c: c.web.update({("http", "GET", "/"): live_check.NoConnection("port 80 does not answer")}), {}, "port 80 does not answer from here"),
            "no Alloy runs": (lambda c: c.objects["pods"].remove(c.alloy), {}, "no running container has an image named alloy): each running Alloy has its configuration"),
            "Cilium publishes no status": (no_policy_status(), {}, "Cilium publishes no status for them here"),
            "has not started": (pending, {}, "not started): the password is in no log of tre/hub-2/hub"), "no earlier log": (restarted, {}, "removed by the kubelet): the password is in no log of"),
            "budget of submissions was used up": (inserts({}, **SPENT), {"enabled": True}, "inconclusive: the budget was used up before this check, which now waits for it): the first insert works"),
            "the airlock is off": (nothing, {}, "the airlock is off): the session can submit to the airlock, and nothing else there"),
            "`--slow` is missing": (nothing, {}, "run with --slow): a statement past the limit is cancelled"),
        }  # fmt: skip
        page = " ".join((ROOT / "docs/tre-hub.md").read_text().split("can be skipped in a run that ends with 0,")[1].split("With the airlock on, only")[0].split())
        for word, (change, airlock, reason) in cases.items():
            with self.subTest(word):
                self.assertIn(word, page)
                status, lines = self.check(change, **airlock)
                # With the airlock on, only what the options would show keeps it from ending with 0.
                kept = OPTIONS if airlock else []
                bad = [line for line in lines if line.startswith(("FAIL ", "NOT SHOWN"))]
                if word == "no other hub":
                    # Here it is the identity provider as well, which another cluster can have elsewhere.
                    bad = [line for line in bad if not line.startswith("FAIL the hub reaches only the identity provider in jupyter, at the pods of its Service hub: ")]
                    status = 0
                self.assertEqual((status, bad), (int(bool(kept)), kept))
                self.assertTrue([line for line in lines if line.startswith(f"SKIP ({reason}")], [line for line in lines if line.startswith("SKIP")])
        # The configuration of Alloy is needed also when none runs.
        status, lines = self.check(lambda c: (c.objects["pods"].remove(c.alloy), c.objects["configmaps"].remove(c.config_map())))
        self.assertEqual((status, [line for line in lines if line.startswith("FAIL ")]), (1, ["FAIL a ConfigMap has the configuration of Alloy: none does"]))
        # Whoever adds one says there whether a run with it can end with 0. The others stand beside a FAIL or a NOT SHOWN.
        self.assertEqual(len(re.findall(r"\breport\.skip\(", pathlib.Path(live_check.__file__).read_text())), 13)

    def test_without_its_control_a_check_prints_no_ok(self):
        for broken, rests, still_fails in (
            (lambda c: (c.network.update(database="timeout"), open_port("10.0.0.2", 8081)(c)),
             ("no connection to", "no answer from a DNS server", "no name resolves"), "no connection to the TRE hub"),
            (lambda c: (alloy_runs(args=["run", "/etc/other"])(c), another_config(POD_SOURCE)(c)),
             ("the configuration of Alloy in", "each running Alloy"), "the configuration of Alloy in team/logs/config"),
            (identity_labels(app="jupyterhub"), ("tre has the 6 network policies",), "the hub reaches only the identity provider"),
            (change(lambda c: c.inside, bind_any="EACCES"), ("desktop cannot bind",), "desktop can bind a port at all"),
            (lambda c: status_of(c.grafana, "grafana")["state"]["running"].update(startedAt="2020-01-01T00:00:00Z"),
             (GRAFANA,), "each running Grafana started after"),
        ):  # fmt: skip
            status, lines = self.check(broken)
            self.assertEqual(status, 1)
            self.assertEqual([line for line in lines if line.startswith(tuple(f"ok   {what}" for what in rests))], [])
            self.assertTrue([line for line in lines if line.startswith(f"FAIL {still_fails}")], lines)

    def test_an_identity_provider_with_labels_of_its_own(self):
        """podLabels may say more than the Service, and leave out which installation it is."""
        for labels in ({"app": "jupyterhub", "component": "hub", "release": "jupyter"},
                       {"app": "jupyterhub", "component": "hub", "app.kubernetes.io/name": "jupyterhub"}):  # fmt: skip
            self.assertEqual(self.check(identity_labels(**labels))[0], 0, labels)

    def test_a_policy_for_other_pods_is_none_of_the_tre(self):
        for selector, more in (({"matchLabels": {"k8s-app": "kube-dns"}}, {}), ({"matchLabels": {live_check.NAMESPACE: "jupyter"}}, {}),
                               ({}, {"ingress": [{}]})):  # fmt: skip
            self.assertEqual(self.check(cluster_policy(selector, **more))[0], 0, selector)

    def test_a_session_without_a_password_stops_no_other_check(self):
        def change(cluster):
            desktop = container(cluster, "desktop")
            desktop["env"] = [item for item in desktop["env"] if item["name"] != "PGPASSWORD"]

        status, lines = self.check(change)
        self.assertEqual(status, 1)
        self.assertTrue([line for line in lines if "the session pod has no value for PGPASSWORD" in line])
        for line in ("ok   a stranger is refused the stream", "ok   a ConfigMap has the configuration of Alloy", "ok   the file is gone again"):
            self.assertIn(line, lines)

    def test_a_session_with_other_containers_stops_no_check_that_needs_none(self):
        status, lines = self.check(lambda c: c.session["spec"].update(initContainers=[]))
        self.assertEqual(status, 1)
        self.assertIn("SKIP (no session): Database (test 6)", lines)
        self.assertIn("ok   a ConfigMap has the configuration of Alloy", lines)


class InsideTest(unittest.TestCase):
    """The functions of the program INSIDE, run here."""

    def program(self):
        names = {}
        with mock.patch.object(sys, "stdin", io.StringIO(json.dumps({"secret_name": live_check.SECRET_NAME}))):
            exec(live_check.INSIDE.split("\nstatus = dict(")[0], names)  # noqa: S102
        return names

    def test_a_process_that_hides_all_is_still_reported(self):
        denied = mock.Mock(side_effect=PermissionError(1, "Operation not permitted"))
        with mock.patch.object(pathlib.Path, "read_text", denied):
            _, hidden = self.program()["variables"]()
        self.assertIn(f"process {os.getpid()}, a command that is hidden too: EPERM", hidden)

    def test_a_process_that_has_ended_is_not(self):
        with mock.patch.object(pathlib.Path, "read_text", mock.Mock(side_effect=FileNotFoundError)):
            self.assertEqual(self.program()["variables"]()[1], [])

    def test_a_token_is_found_in_a_file_of_any_size(self):
        token = "export JUPYTERHUB_API_TOKEN=0123456789abcdef0123\n"
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, HOME=folder):
            path = pathlib.Path(folder) / ".bashrc"
            find = self.program()["files_with_hub_tokens"]
            # The second one lies across the border of two pieces.
            for before in (0, (1 << 20) - 20, 3 << 20):
                path.write_text("#" * before + "\n" + token)
                self.assertIn(str(path), find(), before)
            path.write_text("#" * (3 << 20))
            self.assertNotIn(str(path), find())


class CleanupTest(unittest.TestCase):
    def test_a_signal_during_the_cleanup_waits_for_its_end(self):
        done = []

        def cleanup():
            os.kill(os.getpid(), signal.SIGTERM)
            done.append("cleanup")

        before = signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        self.addCleanup(signal.signal, signal.SIGTERM, before)
        with self.assertRaises(SystemExit):
            live_check.with_cleanup(lambda: done.append("work"), cleanup)
        self.assertEqual(done, ["work", "cleanup"])

    def test_a_signal_during_the_work_starts_the_cleanup(self):
        done = []
        before = signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        self.addCleanup(signal.signal, signal.SIGTERM, before)
        with self.assertRaises(SystemExit):
            live_check.with_cleanup(lambda: (os.kill(os.getpid(), signal.SIGTERM), time.sleep(5), done.append("work")),
                                    lambda: done.append("cleanup"))  # fmt: skip
        self.assertEqual(done, ["cleanup"])


class StatementLimitTest(unittest.TestCase):
    LIMITS = {"statementTimeout": "60s"}
    CANCELLED = {"seconds": 90, "pid": "77", "error": "ERROR:  57014: canceling statement due to user request"}
    PROCESS_GONE = "the process of the statement and its file are gone"

    def check(self, result, hub_log="", stop=None, serving=()):
        """check_time_limit with this answer to `look`. Returns the output and what was asked of the session.

        `serving` has the processes of the server for this role after the worker has ended, or an exception.
        """
        asked = []

        def run(program, given, timeout=0):
            asked.append(given["do"])
            if given["do"] == "stop":
                return stop() if stop else {"left": [], "pid": (result or {}).get("pid", "")}
            return result if given["do"] == "look" else None

        def in_database_pod(script, role):
            if isinstance(serving, Exception):
                raise serving
            titles = ["12 postgres: checkpointer ", *(f"{pid} postgres: {role} tre 10.1.0.9(4711) SELECT" for pid in serving)]
            return mock.Mock(returncode=0, stdout="".join(f"{title}\n" for title in titles))

        session = mock.Mock(run=run, variable=lambda name: "tre_s_x", env={"PGUSER": "tre_s_x"})
        clock = iter(range(0, 10**6, 30))
        report = Report()

        def check():
            with contextlib.suppress(KeyboardInterrupt), report.section("limit"):
                live_check.check_time_limit(report, session, self.LIMITS, "marker")

        with (mock.patch.object(live_check.time, "sleep"), mock.patch.object(live_check.time, "monotonic", lambda: next(clock)),
              mock.patch.object(live_check, "in_database_pod", in_database_pod),
              mock.patch.object(live_check, "kubectl", return_value=mock.Mock(stdout=hub_log))):  # fmt: skip
            return printed(check)[1], asked

    def test_the_line_of_the_hub_is_about_this_statement(self):
        # As tre_db.py writes it, which test_tre_hub_files.py checks.
        line = "TRE statement cancelled, it or its transaction is older than 60s: role=tre_s_x pid={}\n"
        out, _ = self.check(self.CANCELLED, line.format(77))
        self.assertNotIn("FAIL", out)
        out, _ = self.check(self.CANCELLED, line.format(78))
        self.assertIn("FAIL the hub log has the line", out)

    def test_a_statement_that_the_server_still_runs_is_reported(self):
        """The client is gone in each case, which ends nothing in the server."""
        for result, serving in ((self.CANCELLED, ["77", "80"]), ({"pid": "77"}, ["77"]), (None, ["80"]),
                                (self.CANCELLED, CannotCheck("connection lost"))):  # fmt: skip
            out, _ = self.check(result, serving=serving)
            self.assertIn(f"ok   {self.PROCESS_GONE}", out)
            self.assertIn(f"FAIL {SERVER_FREE}: could not verify it", out)

    def test_another_connection_of_the_researcher_is_none_of_the_statement(self):
        self.assertIn(f"ok   {SERVER_FREE}", self.check(self.CANCELLED, serving=["80"])[0])
        self.assertIn(f"ok   {SERVER_FREE}", self.check(None)[0])

    def test_a_stop_that_fails_once_is_tried_again(self):
        out, asked = self.check(self.CANCELLED, stop=mock.Mock(side_effect=[CannotCheck("connection lost"), {"left": [], "pid": "77"}]))
        self.assertEqual(asked[-2:], ["stop", "stop"])
        self.assertIn(f"ok   {self.PROCESS_GONE}", out)

    def test_a_process_that_stays_is_reported(self):
        out, _ = self.check(self.CANCELLED, stop=lambda: {"left": [5], "pid": "77"})
        self.assertIn(f"FAIL {self.PROCESS_GONE}", out)

    def test_the_processes_of_the_server(self):
        """The shell script, on a copy of what /proc has there."""
        with tempfile.TemporaryDirectory() as folder:
            cluster = fake_cluster.Cluster(folder)
            cluster.server_process(77, "tre_s_x tre 10.1.0.9(4711) SELECT")
            cluster.server_process(78, "tre_s_xy tre 10.1.0.9(4712) idle")
            with mock.patch.object(live_check.subprocess, "run", cluster.run):
                self.assertEqual(live_check.server_processes("tre_s_x"), ({"77"}, set()))
                cluster.server_process(79, None)
                self.assertEqual(live_check.server_processes("tre_s_x"), ({"77"}, {"79"}))
                # One that ends while the script looks at the others is gone, not unreadable.
                cluster.server_process(80, "autovacuum worker")
                (path := pathlib.Path(folder) / "bin").mkdir()
                (path / "tr").write_text(f'#!/bin/sh\nrm -rf {folder}/proc/80\nexec {shutil.which("tr")} "$@"\n')
                (path / "tr").chmod(0o755)
                with mock.patch.dict(os.environ, PATH=f"{path}:{os.environ['PATH']}"):
                    self.assertEqual(live_check.server_processes("tre_s_x"), ({"77"}, {"79"}))
                shutil.rmtree(pathlib.Path(folder) / "proc" / "12")
                with self.assertRaisesRegex(CannotCheck, "cannot be listed"):
                    live_check.server_processes("tre_s_x")

    def test_a_signal_stops_the_process(self):
        """The script as a program, with a kubectl on the PATH."""
        with tempfile.TemporaryDirectory() as folder:
            cluster, host = fake_cluster.Cluster(folder), "tre.invalid"  # No such name, so nothing outside is asked.
            settings = cluster.config_map("config.json")["data"]
            settings["config.json"] = settings["config.json"].replace("tre.example.org", host)
            path, asked = cluster.save(), pathlib.Path(folder) / "slow.txt"
            process = subprocess.Popen(
                [sys.executable, live_check.__file__, host, fake_cluster.USER, "--slow"], text=True,
                env=os.environ | {"PATH": f"{path}:{os.environ['PATH']}"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT)  # fmt: skip
            try:
                deadline = time.monotonic() + 60
                while not asked.exists() and time.monotonic() < deadline:
                    time.sleep(0.1)
                self.assertEqual(asked.read_text().split(), ["start"])
                process.send_signal(signal.SIGTERM)
                out, _ = process.communicate(timeout=60)
            finally:
                process.kill()
            self.assertEqual(asked.read_text().split(), ["start", "stop"])
            self.assertIn(f"ok   {self.PROCESS_GONE}", out)
            self.assertIn(f"ok   {SERVER_FREE}", out)
            self.assertEqual(process.returncode, 128 + signal.SIGTERM)
            self.assertIn("\nThe checks end here: they were stopped.\n", out)
            self.assertRegex(out, r"\nFAILED: \d+ of \d+ checks\n(?:  .*\n)*  the checks ran to their end\n")


class WorkerTest(unittest.TestCase):
    """The program SLOW itself, run here with a psql that only waits, and says who it is before it changes its command line."""

    PSQL = "#!/bin/sh\necho $$ > {folder}/child\n{trap}\necho 4711\nexec sleep 60\n"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        self.psql()
        self.marker = f"tre-live-check-{secrets.token_hex(8)}"
        self.given = {"path": f"{self.folder}/{self.marker}", "marker": self.marker, "sql": f"SELECT /* {self.marker}-slow */ 1",
                      "lifetime": 60, "keep": 60}  # fmt: skip
        self.addCleanup(self.ask, "stop")

    def psql(self, trap=""):
        path = self.folder / "psql"
        path.write_text(self.PSQL.format(folder=self.folder, trap=trap))
        path.chmod(0o755)

    def ask(self, do, **more):
        done = subprocess.run([sys.executable, "-I", "-c", live_check.SLOW], input=json.dumps(self.given | {"do": do} | more), text=True,
                              capture_output=True, check=True, env=os.environ | {"PATH": f"{self.folder}:{os.environ['PATH']}"})
        return json.loads(done.stdout)

    def started(self):
        """The process of psql, from psql itself, after a worker has begun."""
        self.ask("start")
        self.assertEqual(self.wait(lambda: self.ask("look")), {"pid": "4711"})
        child = (self.folder / "child").read_text().strip()
        self.assertTrue(self.alive(child))
        self.addCleanup(lambda: self.alive(child) and os.kill(int(child), signal.SIGKILL))
        return child

    @staticmethod
    def alive(process):
        """Whether it runs. One that has ended may wait for its parent."""
        try:
            return pathlib.Path(f"/proc/{process}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
        except OSError:
            return False

    def wait(self, condition):
        deadline = time.monotonic() + 20
        while not (found := condition()) and time.monotonic() < deadline:
            time.sleep(0.05)
        return found

    def test_stop_ends_the_worker_and_its_psql(self):
        child = self.started()
        self.assertEqual(self.ask("stop"), {"pid": "4711", "left": []})
        self.assertFalse(self.alive(child))
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ["child", "psql"])

    def test_stop_asks_psql_to_cancel_first(self):
        """It is psql that asks the server, so it must get the signal for that and the time."""
        self.psql(f"trap 'echo cancelled > {self.folder}/asked; exit' INT\necho 4711\nwhile :; do sleep 0.1; done")
        self.started()
        self.assertEqual(self.ask("stop")["left"], [])
        self.assertEqual((self.folder / "asked").read_text(), "cancelled\n")

    def test_stop_ends_a_psql_that_does_not_listen(self):
        self.psql("trap '' INT TERM")
        child = self.started()
        self.assertEqual(self.ask("stop")["left"], [])
        self.assertFalse(self.alive(child))

    def test_stop_leaves_the_process_that_now_has_an_old_number(self):
        with subprocess.Popen(["sleep", "60"], start_new_session=True) as other:
            self.ask("stop", pid=other.pid)
            self.assertIsNone(other.poll())
            other.kill()

    def test_the_worker_ends_by_itself_and_leaves_no_file(self):
        self.ask("start", lifetime=1, keep=1)
        result = self.wait(lambda: "error" in (answer := self.ask("look") or {}) and answer)
        self.assertIn("lifetime", result["error"])
        self.assertFalse(self.alive((self.folder / "child").read_text().strip()))
        self.assertTrue(self.wait(lambda: sorted(p.name for p in self.folder.iterdir()) == ["child", "psql"]))


    def test_a_psql_that_does_not_say_its_process_ends_too(self):
        """It has begun a line, which is no process ID yet."""
        self.psql("printf 47; exec sleep 60")
        self.ask("start", lifetime=1)
        result = self.wait(lambda: "error" in (answer := self.ask("look") or {}) and answer)
        self.assertTrue(result, "the worker still waits")
        self.assertEqual(result["pid"], "")
        self.assertFalse(self.alive((self.folder / "child").read_text().strip()))


class ContractTest(unittest.TestCase):
    def test_the_policies_are_those_of_the_chart(self):
        """Rule by rule, for each kind of identity provider."""
        outside = {"tokenUrl": "https://login.example.org/token", "userdataUrl": "https://api.example.org:8443/user"}
        inside = {"podLabels": {"app": "keycloak"}, "tokenUrl": "http://keycloak.login.svc.cluster.local/token",
                  "userdataUrl": "http://keycloak.login.svc.cluster.local/user"}  # fmt: skip
        for provider, airlock in (({}, False), (outside, False), (inside, False), ({}, True)):
            manifests = render(VALID_VALUES | {"airlock": AIRLOCK | {"enabled": airlock}, "identityProvider": VALID_VALUES["identityProvider"] | provider,
                                               "ingress": {"controllerNamespace": "edge"}})  # fmt: skip
            [hub] = [m for m in manifests if m["kind"] == "ConfigMap" and m["metadata"]["name"] == "tre-hub"]
            live = {namespace: {} for namespace in POLICIES}
            for manifest in manifests:
                if manifest["kind"] == "CiliumNetworkPolicy" and manifest["metadata"]["namespace"] in live:
                    live[manifest["metadata"]["namespace"]][manifest["metadata"]["name"]] = manifest
            self.assertEqual({namespace: set(found) for namespace, found in live.items()}, POLICIES)
            providers = live_check.identity_providers(json.loads(hub["data"]["config.json"]))
            expected = live_check.expected_policies(
                live_check.ingress_namespace(live["tre"]), providers, live_check.identity_labels(live["tre"], providers), airlock)  # fmt: skip
            for namespace, found in live.items():
                for name, policy in found.items():
                    self.assertEqual(live_check.policy_differences(policy, expected[namespace][name]), [], name)

    def test_the_manual_list_is_the_one_of_the_documentation(self):
        """Item for item. The script prints them, and the page says why each is left."""
        page = (ROOT / "docs/tre-hub.md").read_text().split("### Check a deployment\n")[1].split("\n## ")[0]
        items = [" ".join(item.split()) for item in re.findall(r"^- ((?:Test \d|Storage): .*(?:\n  .*)*)", page, re.M)]
        self.assertEqual(items, [f"{where[0].upper()}{where[1:]}: {what}." for where, what in live_check.MANUAL])

    def test_the_statement_that_issues_a_role(self):
        """check_password looks for it in the audit log, as the control of its search."""
        source = (ROOT / "charts/tre/files/tre_db.py").read_text()
        self.assertIn('"ALTER ROLE {} WITH LOGIN CONNECTION LIMIT', source)
        self.assertIn("name = sql.Identifier(role)", source)

    def test_the_seal_lets_none_of_the_routes_through(self):
        """A route that seal.py lists as open does not belong in ROUTES."""
        seal = (ROOT / "images/tre-desktop/rootfs/opt/tre/seal.py").read_text()
        opened = re.search(r'path not in \(("/api/[^)]*)\)', seal)[1]
        for _, path in live_check.ROUTES:
            self.assertNotIn(f'"/{path}"', opened)

    def test_check_password_checks_the_second_session_in_shared_logs_and_audit(self):
        """When a second session is supplied, its password is checked in shared container logs and audit files."""
        second_pw = "PLAINTEXT-second-session-0123456789"
        for where in ("log", "audit"):
            with self.subTest(where), tempfile.TemporaryDirectory() as folder:
                cluster = fake_cluster.Cluster(folder, enabled=True)
                other_pod = copy.deepcopy(cluster.session)
                other_pod["metadata"] |= {"name": "jupyter-bob", "annotations": {live_check.USERNAME: "bob"}}
                for c in other_pod["spec"]["containers"]:
                    for e in c.get("env") or []:
                        if e["name"] == "PGPASSWORD":
                            e["value"] = second_pw
                cluster.add(other_pod)
                if where == "log":
                    cluster.logs["tre/hub-1/hub"] = cluster.logs.get("tre/hub-1/hub", "") + f"\nleaked {second_pw}\n"
                else:
                    cluster.audit("audit-new.log", f"leaked {second_pw}")
                report = live_check.Report()
                report.secrets.update({fake_cluster.PASSWORD, second_pw})
                with mock.patch.object(live_check.subprocess, "run", cluster.run), contextlib.redirect_stdout(io.StringIO()):
                    live_check.check_password(report, live_check.Session(cluster.session), fake_cluster.USER, live_check.Session(other_pod))
                wanted = "the password is in no log of" if where == "log" else "the password is in no audit file"
                self.assertTrue(any(f.startswith(wanted) for f in report.failures), report.failures)

    def test_sql_probe_refuses_a_replaced_session_pod(self):
        """live_check.SQL exits non-zero before running psql if the live pod's PGUSER or PGDATABASE changed."""
        given = [{"sql": "SELECT 1", "env": {}, "rollback": False, "semicolon": True,
                  "expect": {"PGUSER": "tre_s_expected", "PGDATABASE": "tre"}}]
        for bad_env in ({"PGUSER": "tre_s_other", "PGDATABASE": "tre"}, {"PGUSER": "tre_s_expected", "PGDATABASE": "otherdb"}):
            done = subprocess.run([sys.executable, "-I", "-c", live_check.SQL], input=json.dumps(given),
                                  env={"PATH": os.environ["PATH"], **bad_env}, capture_output=True, text=True, check=False, timeout=30)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("session pod changed", done.stderr)


if __name__ == "__main__":
    unittest.main()

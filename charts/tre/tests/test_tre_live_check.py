"""live_check.py without a cluster: its parts, and the whole script on the stand-in of fake_cluster.py."""
import contextlib
import io
import json
import os
import pathlib
import re
import secrets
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
        for location in ("/hub/login?next=%2Fhub%2F", "/hub/api/oauth2/authorize?client_id=x", f"https://{host}:443/hub/login"):
            self.assertTrue(live_check.to_login(302, location, host), location)
        for status, location in ((200, None), (302, "/user/alice/"), (302, None), (302, "/hub/login/../../user/alice/"),
                                 (302, "https://unrelated.invalid/hub/login"), (302, "//unrelated.invalid/hub/login"),
                                 (302, f"http://{host}/hub/login"), (302, f"https://{host}:8443/hub/login")):  # fmt: skip
            self.assertFalse(live_check.to_login(status, location, host), (status, location))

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


EVENTS = """
loki.relabel "kubernetes" {
  forward_to = [loki.write.x.receiver]
  %s
  rule {
    target_label = "job"
    replacement = "a } in a text // is no brace"
  }
}
loki.write "x" { endpoint { url = "http://loki" } }
loki.source.kubernetes_events "kubernetes" { forward_to = [loki.relabel.kubernetes.receiver] }
"""
EVENT_RULE = 'rule {\n action = "drop"\n source_labels = ["namespace"]\n regex = "tre|tre-data"\n }'
PODS = """
discovery.kubernetes "pods" { role = "pod" }
discovery.relabel "pods" {
  targets = discovery.kubernetes.pods.targets
  %s
}
loki.source.kubernetes "pod" {
  targets = discovery.relabel.pods.output
  forward_to = [loki.write.x.receiver]
}
"""


def alloy_rule(action, *labels, **more):
    lines = [f'action = "{action}"', f"source_labels = {json.dumps(labels)}", *(f"{k} = {json.dumps(v)}" for k, v in more.items())]
    return "rule {\n" + "\n".join(lines) + "\n}\n"


class AlloyTest(unittest.TestCase):
    def leaks(self, config, namespace):
        return live_check.Alloy(config).events(namespace)[1]

    def test_the_rule_for_events(self):
        source = ["loki.source.kubernetes_events.kubernetes"]
        for namespace, kept in {"tre": [], "tre-data": [], "tre-other": source, "jupyter": source}.items():
            self.assertEqual(self.leaks(EVENTS % EVENT_RULE, namespace), kept, namespace)

    def test_a_missing_or_disabled_rule_is_noticed(self):
        off = "\n".join(f"// {line}" for line in EVENT_RULE.splitlines())
        for rule in ("", off, f"/* {EVENT_RULE} */", EVENT_RULE.replace("tre|tre-data", "jupyter")):
            self.assertEqual(self.leaks(EVENTS % rule, "tre"), ["loki.source.kubernetes_events.kubernetes"], rule)

    def test_a_source_around_the_rule_is_noticed(self):
        around = EVENTS % EVENT_RULE + '\nloki.source.kubernetes_events "b" { forward_to = [loki.write.x.receiver] }\n'
        self.assertEqual(self.leaks(around, "tre"), ["loki.source.kubernetes_events.b"])
        both = (EVENTS % EVENT_RULE).replace("kubernetes.receiver]", "kubernetes.receiver, loki.write.x.receiver]")
        self.assertEqual(self.leaks(both, "tre"), ["loki.source.kubernetes_events.kubernetes"])
        self.assertEqual(live_check.Alloy("").events("tre"), (0, []))

    def test_a_brace_on_the_next_line_hides_no_source(self):
        config = (EVENTS % "").replace('loki.source.kubernetes_events "kubernetes" {', 'loki.source.kubernetes_events "kubernetes"\n{')
        self.assertEqual(live_check.Alloy(config).events("tre")[0], 1)

    def test_the_rules_for_pods_apply_in_their_order(self):
        labels = live_check.pod_meta_labels(pod())
        namespace = "__meta_kubernetes_namespace"
        drop = alloy_rule("drop", namespace, regex="tre")
        other = alloy_rule("replace", regex=".*", replacement="other", target_label=namespace)
        moved = alloy_rule("replace", namespace, target_label="ns") + alloy_rule("drop", "ns", regex="tre")
        for rules, dropped in {
            drop: True, drop + other: True, other + drop: False, moved: True, "": False,
            alloy_rule("keep", namespace, regex="jupyter"): True, alloy_rule("keep", namespace, regex="tre"): False,
            alloy_rule("labeldrop", regex=namespace) + drop: False,
            # The node is unknown here, so no rule about it proves a drop.
            alloy_rule("drop", "__meta_kubernetes_pod_node_name", regex=".*"): False,
            alloy_rule("keep", "__meta_kubernetes_pod_node_name", regex="x"): False,
            alloy_rule("replace", "__meta_kubernetes_pod_node_name", target_label=namespace) + drop: False,
            # What is not modelled proves none either, unless the pod was dropped before.
            alloy_rule("hashmod", namespace, modulus="2", target_label=namespace) + drop: False,
            alloy_rule("labelmap", regex="(.*)") + drop: False, drop + alloy_rule("labelmap", regex="(.*)"): True,
            alloy_rule("drop", namespace, regex="(?<name>tre)"): False,
        }.items():  # fmt: skip
            count, leaks = live_check.Alloy(PODS % rules).pod_logs(labels)
            self.assertEqual((count, not leaks), (1, dropped), (rules, leaks))

    def test_other_ways_to_the_logs_of_pods(self):
        labels = live_check.pod_meta_labels(pod())
        for source, dropped in {
            'loki.source.file "a" { targets = [{__path__ = "/var/log/audit/audit.log"}] }': True,
            'loki.source.file "a" { targets = [{__path__ = "/var/log/*.log"}, {__path__ = "/var/log/pods/*/*/*.log"}] }': False,
            'loki.source.file "a" { targets = [{__path__ = "/var/log/**/*.log"}] }': False,
            'local.file_match "f" { path_targets = [{"__path__" = "/var/*/containers/*.log"}] }\n'
            'loki.source.file "a" { targets = local.file_match.f.targets }': False,
            'loki.source.file "a" { targets = array.concat(discovery.relabel.pods.output) }': False,
            'loki.source.podlogs "a" { forward_to = [] }': False,
        }.items():  # fmt: skip
            count, leaks = live_check.Alloy(source).pod_logs(labels)
            self.assertEqual((count, not leaks), (1, dropped), (source, leaks))

    def test_what_is_not_understood_is_an_error(self):
        for config in ('import.git "x" { }', 'declare "x" { }', 'loki.write "x" {', "loki.write } {", "a = 1\n= 2"):
            with self.assertRaises(CannotCheck, msg=config):
                live_check.Alloy(config)

    def test_the_configuration_of_the_chart(self):
        config = next(m["data"]["config.alloy"] for m in helm("monitoring", namespace="monitoring")
                      if "config.alloy" in m.get("data", {}))  # fmt: skip
        alloy = live_check.Alloy(config)
        database = pod("tre-postgres-0", "tre-data", labels={"app": "tre-postgres"})
        hub = pod("hub", labels={"app": "jupyterhub", "component": "hub"})
        for subject, dropped in ((pod(), True), (database, True), (hub, False), (pod(namespace="jupyter"), False)):
            self.assertEqual(not alloy.pod_logs(live_check.pod_meta_labels(subject))[1], dropped, subject["metadata"])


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


def another_alloy(cluster):
    """In a namespace of its own, with no rule."""
    cluster.objects["configmaps"].append({"metadata": {"name": "logs", "namespace": "team"}, "data": {"config": PODS % ""}})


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
RUNNING_SECTION = "the checks of this section could run"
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
    "a NetworkPolicy beside the others": (
        lambda c: c.objects["networkpolicies"].append({"metadata": {"name": "x", "namespace": "tre"}}), "tre has no other policy"),
    # Log pipeline
    "an earlier rule hides the namespace of a pod": (alloy(lambda text: text.replace(
        "targets = discovery.kubernetes.pods.targets", "targets = discovery.kubernetes.pods.targets\n" + alloy_rule(
            "replace", regex=".*", replacement="other", target_label="__meta_kubernetes_namespace"))),
        "Alloy drops the logs of session pods"),
    "an earlier rule hides the namespace of an event": (alloy(lambda text: text.replace(
        'loki.relabel "kubernetes" {', 'loki.relabel "kubernetes" {\n' + alloy_rule(
            "replace", regex=".*", replacement="other", target_label="namespace"))), "Alloy drops the events of tre"),
    "a source of events with its brace on the next line": (alloy(lambda text: re.sub(
        r'(kubernetes_events "kubernetes") \{.*', r'\1\n{ forward_to = [loki.write.cluster.receiver] }', text)),
        "Alloy drops the events of tre"),
    "a second Alloy in another namespace": (another_alloy, "Alloy drops the logs of session pods"),
    "a source reads the files of all pods": (alloy(lambda text: text.replace("/var/log/audit/audit.log", "/var/log/pods/*/*/*.log")),
                                             "Alloy drops the logs of every pod of tre-data"),
    "only the pod of the database is dropped": (
        lambda c: (alloy(lambda text: text.replace("tre-data;.*", "tre-data;database"))(c),
                   c.database["metadata"]["labels"].update(component="database"),
                   c.add(fake_cluster.pod("tre-data", "tre-load", {"app": "tre-load-job"}, "load", ip="10.1.0.55"))),
        "Alloy drops the logs of every pod of tre-data"),
    "an Alloy with a configuration from elsewhere": (
        lambda c: c.alloy["spec"].update(volumes=[{"name": "config", "secret": {"secretName": "x"}}]),
        "each Alloy pod (1) has its configuration from one of these ConfigMaps"),
    # Network
    "the kubelet answers": (open_port(fake_cluster.NODE_IP, 10250), "no connection to any node"),
    "a nodePort answers": (open_port(fake_cluster.NODE_IP, 30443, outcome="ECONNREFUSED"), "no connection to any node"),
    "another port of the database is open": (database_exporter, "no connection to any other service or pod"),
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
    "the password is in the log before a restart": (one_container_restarted, "the password is in no log of"),
    "the password is in the log of the session": (
        lambda c: c.logs.update({"tre/jupyter-alice/gateway": fake_cluster.PASSWORD}), "the password is in no log of"),
    "a log cannot be read": (lambda c: c.logs.update({"tre/tre-gate-1/gate": "ERROR no connection"}), "every container log"),
    "a log from before a restart cannot be read": (
        lambda c: (status_of(c.proxy, "chp").update(restartCount=1), c.logs.update({"tre/proxy-1/chp previous": "ERROR no connection"})),
        "every container log"),
}  # fmt: skip


class ClusterTest(unittest.TestCase):
    """The whole script on a cluster that keeps the contract, and on one that breaks it in one place."""

    def check(self, change=lambda cluster: None, *options):
        with tempfile.TemporaryDirectory() as folder:
            cluster = fake_cluster.Cluster(folder)
            change(cluster)
            status, out = cluster.check(live_check, *options)
        self.assertNotIn(fake_cluster.PASSWORD, out)
        return status, out.splitlines()

    def test_a_cluster_that_keeps_the_contract(self):
        status, lines = self.check()
        self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
        self.assertEqual(status, 0)

    def test_each_way_to_break_it_is_a_failure(self):
        for what, (change, line) in BROKEN.items():
            with self.subTest(what):
                status, lines = self.check(change)
                self.assertEqual(status, 1)
                self.assertTrue([got for got in lines if got.startswith(f"FAIL {line}")], [got for got in lines if got[:4] == "FAIL"])
                self.assertFalse([got for got in lines if got.startswith(f"ok   {line}")])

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

        for change, reason, what in (
            (no_policy_status(), "Cilium publishes no status", "Cilium accepts all of these policies"),
            (lambda c: c.web.update({("http", "GET", "/"): live_check.NoConnection("port 80 does not answer")}),
             "port 80 does not answer from here", "plain HTTP serves nothing"),
            (alloy(lambda text: re.sub(r"loki\.source\.kubernetes_events .*", "", text)),
             "no configuration has a loki.source.kubernetes_events", "Alloy drops the events of tre-data"),
            (lambda c: status_of(c.alloy, "alloy")["state"]["running"].update(startedAt="2020-01-01T00:00:00Z"),
             "not known for monitoring/monitor-alloy-1", "each Alloy pod started after"),
            (another_session, "not read: they are of other researchers", "the password is in no log of the 1 other sessions"),
            (restarted, "removed by the kubelet", "the password is in no log of proxy-1/chp before its restart"),
            (pending, "not started", "the password is in no log of hub-2/hub"),
        ):  # fmt: skip
            with self.subTest(what):
                status, lines = self.check(change)
                self.assertEqual([line for line in lines if line.startswith("FAIL")], [])
                self.assertEqual(status, 0)
                self.assertTrue([got for got in lines if got.startswith(f"SKIP ({reason}") and what in got], lines)
                self.assertFalse([got for got in lines if got.startswith(f"ok   {what}")])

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
        for line in ("ok   a stranger is refused the stream", "ok   Alloy drops the events of tre", "ok   the file is gone again"):
            self.assertIn(line, lines)

    def test_a_session_with_other_containers_stops_no_check_that_needs_none(self):
        status, lines = self.check(lambda c: c.session["spec"].update(initContainers=[]))
        self.assertEqual(status, 1)
        self.assertIn("SKIP (no session): Database (test 6)", lines)
        self.assertIn("ok   Alloy drops the events of tre", lines)


class StatementLimitTest(unittest.TestCase):
    LIMITS = {"statementTimeout": "60s"}

    def check(self, result, hub_log="", stop=None, cancel=None):
        """check_time_limit with this answer to `look`. Returns the output and what was asked of the session."""
        asked = []

        def run(program, given, timeout=0):
            asked.append(given["do"])
            if given["do"] == "stop":
                return stop() if stop else {"left": []}
            return result if given["do"] == "look" else None

        def sql(*statements, **_):
            asked.append("cancel")
            return cancel() if cancel else [{"out": "1", "error": "", "status": 0}]

        session = mock.Mock(run=run, sql=sql, variable=lambda name: "tre_s_x", env={"PGUSER": "tre_s_x"})
        clock = iter(range(0, 10**6, 30))
        report = Report()

        def check():
            with contextlib.suppress(KeyboardInterrupt), report.section("limit"):
                live_check.check_time_limit(report, session, self.LIMITS, "marker")

        with (mock.patch.object(live_check.time, "sleep"), mock.patch.object(live_check.time, "monotonic", lambda: next(clock)),
              mock.patch.object(live_check, "kubectl", return_value=mock.Mock(stdout=hub_log))):
            return printed(check)[1], asked

    CANCELLED = {"seconds": 90, "pid": "77", "error": "ERROR:  57014: canceling statement due to user request"}

    def test_the_line_of_the_hub_is_about_this_statement(self):
        line = "TRE statement cancelled: role=tre_s_x pid={} ran longer than 60s"
        out, _ = self.check(self.CANCELLED, line.format(77))
        self.assertNotIn("FAIL", out)
        out, _ = self.check(self.CANCELLED, line.format(78))
        self.assertIn("FAIL the hub log has the line", out)

    def test_the_process_is_stopped_also_when_the_statement_cannot_be_cancelled(self):
        out, asked = self.check(None, cancel=mock.Mock(side_effect=CannotCheck("connection lost")))
        self.assertEqual(asked[-1], "stop")
        self.assertIn("FAIL the statement, its process and its file are gone", out)

    def test_a_stop_that_fails_once_is_tried_again(self):
        out, asked = self.check(self.CANCELLED, "", stop=mock.Mock(side_effect=[CannotCheck("connection lost"), {"left": []}]))
        self.assertEqual(asked[-2:], ["stop", "stop"])
        self.assertIn("ok   the statement, its process and its file are gone", out)

    def test_an_interrupted_cancellation_leaves_no_process(self):
        out, asked = self.check(None, cancel=mock.Mock(side_effect=KeyboardInterrupt))
        self.assertEqual(asked[-1], "stop")
        self.assertIn("FAIL the statement, its process and its file are gone: interrupted", out)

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
            self.assertIn("ok   the statement, its process and its file are gone", out)
            self.assertEqual(process.returncode, 128 + signal.SIGTERM)


class WorkerTest(unittest.TestCase):
    """The program SLOW itself, run here with a psql that only waits."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        psql = self.folder / "psql"
        psql.write_text("#!/bin/sh\necho 4711\nexec sleep 60\n")
        psql.chmod(0o755)
        self.marker = f"tre-live-check-{secrets.token_hex(8)}"
        self.given = {"path": f"{self.folder}/{self.marker}", "marker": self.marker, "sql": f"SELECT /* {self.marker}-slow */ 1",
                      "lifetime": 60, "keep": 60}  # fmt: skip
        self.addCleanup(self.ask, "stop")

    def ask(self, do, **more):
        done = subprocess.run([sys.executable, "-I", "-c", live_check.SLOW], input=json.dumps(self.given | {"do": do} | more), text=True,
                              capture_output=True, check=True, env=os.environ | {"PATH": f"{self.folder}:{os.environ['PATH']}"})
        return json.loads(done.stdout)

    def processes(self):
        found = []
        for path in pathlib.Path("/proc").glob("[0-9]*/cmdline"):
            with contextlib.suppress(OSError):
                if self.marker.encode() in path.read_bytes():
                    found.append(path.parent.name)
        return found

    def wait(self, condition):
        deadline = time.monotonic() + 20
        while not (found := condition()) and time.monotonic() < deadline:
            time.sleep(0.05)
        return found

    def test_stop_ends_the_worker_and_its_psql(self):
        self.ask("start")
        self.assertTrue(self.wait(lambda: self.processes()))
        self.assertEqual(self.ask("stop"), {"left": []})
        self.assertEqual(self.processes(), [])

    def test_stop_leaves_the_process_that_now_has_an_old_number(self):
        with subprocess.Popen(["sleep", "60"], start_new_session=True) as other:
            self.ask("stop", pid=other.pid)
            self.assertIsNone(other.poll())
            other.kill()

    def test_the_worker_ends_by_itself_and_leaves_no_file(self):
        self.ask("start", lifetime=1, keep=1)
        result = self.wait(lambda: self.ask("look"))
        self.assertIn("lifetime", result["error"])
        self.wait(lambda: not self.processes())
        self.assertEqual(self.processes(), [])
        self.assertEqual([p.name for p in self.folder.iterdir()], ["psql"])


class ContractTest(unittest.TestCase):
    def test_the_policies_are_those_of_the_chart(self):
        """Rule by rule, for each kind of identity provider."""
        outside = {"tokenUrl": "https://login.example.org/token", "userdataUrl": "https://api.example.org:8443/user"}
        inside = {"podLabels": {"app": "keycloak"}, "tokenUrl": "http://keycloak.login.svc.cluster.local/token",
                  "userdataUrl": "http://keycloak.login.svc.cluster.local/user"}  # fmt: skip
        for provider in ({}, outside, inside):
            manifests = render(VALID_VALUES | {"identityProvider": VALID_VALUES["identityProvider"] | provider,
                                               "ingress": {"controllerNamespace": "edge"}})  # fmt: skip
            [hub] = [m for m in manifests if m["kind"] == "ConfigMap" and m["metadata"]["name"] == "tre-hub"]
            live = {namespace: {} for namespace in POLICIES}
            for manifest in manifests:
                if manifest["kind"] == "CiliumNetworkPolicy":
                    live[manifest["metadata"]["namespace"]][manifest["metadata"]["name"]] = manifest
            self.assertEqual({namespace: set(found) for namespace, found in live.items()}, POLICIES)
            providers = live_check.identity_providers(json.loads(hub["data"]["config.json"]))
            expected = live_check.expected_policies(
                live_check.ingress_namespace(live["tre"]), providers, live_check.identity_labels(live["tre"], providers))  # fmt: skip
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


if __name__ == "__main__":
    unittest.main()

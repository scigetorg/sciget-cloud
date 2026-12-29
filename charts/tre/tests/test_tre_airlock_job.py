"""What a run of the airlock is, and the program that collects its outputs: unit 4b of docs/tre-airlock.md.

verify_airlock_job.py asks an API server what the policies admit, and runs both programs.
"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import leaks
import yaml
from test_tre_airlock_records import ON, SOPS_VALUES
from test_tre_airlock_submission import CONTRACT, by_place, evidence, execution
from test_tre_render import IN_DATA, PROTECTED, expect, read_policy
from tre_render import CHART, render

LAUNCHER = (CHART / "files/airlock_launcher.sh").read_text()
COLLECTOR = (CHART / "files/airlock_collector.py").read_text()
RUN = {"maxSeconds": 1200, "resources": {"requests": {"cpu": "500m", "memory": "2Gi"}, "limits": {"cpu": "2", "memory": "3Gi", "ephemeral-storage": "4Gi"}}}
VALUES = SOPS_VALUES | ON | {"airlock": ON["airlock"] | {"run": RUN}, "session": {"nodeSelector": {"pool": "sessions"}}}
ANNOTATIONS = {"database", "generation", "reader", "reader-password", "writer", "writer-password", "entrypoint", "code"}
OF_A_JOB = {"controller-uid", "job-name", "batch.kubernetes.io/controller-uid", "batch.kubernetes.io/job-name"}


def variables(**annotations):
    """What both containers have, and these names from annotations."""
    fixed = {"PGPORT": "5432", "PGDATABASE": "tre", "PGSSLMODE": "require", "PGCHANNELBINDING": "require"}
    fields = {name: f"metadata.annotations['tre-airlock/{annotation}']" for name, annotation in annotations.items()}
    fields |= {"PGHOST": "metadata.annotations['tre-airlock/database']", "TRE_POD_UID": "metadata.uid"}
    return fixed | {name: {"fieldRef": {"apiVersion": "v1", "fieldPath": path}} for name, path in fields.items()}


class RunRenderTest(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.on, cls.off = by_place(render(VALUES)), by_place(render(VALUES | {"airlock": {"enabled": False}}))
        cls.template = cls.on["PodTemplate", "tre-run", "tre-run"]["template"]
        cls.pod = cls.template["spec"]
        [cls.code], [cls.collect] = cls.pod["initContainers"], cls.pod["containers"]

    def test_the_whole_pod(self):
        """Without images, commands and variables, which have a test each."""
        locked = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
        small = {"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "64Mi"}
        other = ("image", "command", "env")
        self.assertEqual(self.template, {"metadata": {"labels": {"app": "tre-run"}}, "spec": {
            "restartPolicy": "Never", "activeDeadlineSeconds": 1200, "terminationGracePeriodSeconds": 5,
            "serviceAccountName": "tre-run", "automountServiceAccountToken": False, "enableServiceLinks": False,
            "priority": 0, "preemptionPolicy": "PreemptLowerPriority",
            "tolerations": [{"key": f"node.kubernetes.io/{what}", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300} for what in ("not-ready", "unreachable")],
            "dnsPolicy": "None", "dnsConfig": {"nameservers": ["127.0.0.1"]}, "nodeSelector": {"pool": "sessions"},
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 100, "seccompProfile": {"type": "RuntimeDefault"}},
            "initContainers": [{name: self.code[name] for name in other} | {
                "name": "run", "imagePullPolicy": "IfNotPresent", "securityContext": locked,
                "resources": {"requests": {"cpu": "500m", "memory": "2Gi", "ephemeral-storage": "4Gi"}, "limits": RUN["resources"]["limits"]},
                "volumeMounts": [{"name": "out", "mountPath": "/out"}, {"name": "tmp", "mountPath": "/tmp"}, {"name": "home", "mountPath": "/home/jovyan"}],
            }],
            "containers": [{name: self.collect[name] for name in other} | {
                "name": "collect", "imagePullPolicy": "IfNotPresent", "securityContext": locked, "resources": {"requests": small, "limits": small},
                "volumeMounts": [{"name": "out", "mountPath": "/out", "readOnly": True}],
            }],
            "volumes": [{"name": "out", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}}, {"name": "tmp", "emptyDir": {}}, {"name": "home", "emptyDir": {}}],
        }})  # fmt: skip

    def test_the_images_have_a_digest(self):
        hub = yaml.safe_load((CHART / "values.yaml").read_text())["jupyterhub"]["hub"]["image"]
        self.assertEqual((self.code["image"], self.collect["image"]), (VALUES["image"], f"{hub['name']}:{hub['tag']}"))
        for container in (self.code, self.collect):
            self.assertRegex(container["image"], r"@sha256:[a-f0-9]{64}$")

    def test_the_commands_are_the_two_texts(self):
        self.assertEqual(self.code["command"], ["/bin/sh", "-c", LAUNCHER])
        self.assertEqual(self.collect["command"], ["python3", "-I", "-c", COLLECTOR])
        # Kubernetes replaces the first form, and makes one dollar sign of the second.
        for text in (LAUNCHER, COLLECTOR):
            self.assertNotIn("$(", text)
            self.assertNotIn("$$", text)

    def test_the_launcher_is_that_of_the_contract(self):
        [text] = re.findall(r"\*\*The launcher\*\*, in full:\n\n```sh\n(.*?)```", CONTRACT, re.S)
        self.assertEqual(LAUNCHER, text)

    def test_each_container_gets_only_its_own_login(self):
        for container, expected in (
            (self.code, variables(PGUSER="reader", PGPASSWORD="reader-password", TRE_CODE="code", TRE_ENTRYPOINT="entrypoint", TRE_GENERATION="generation") | {"TRE_OUT": "/out"}),
            (self.collect, variables(PGUSER="writer", PGPASSWORD="writer-password")),
        ):  # fmt: skip
            self.assertEqual({entry["name"]: entry.get("value", entry.get("valueFrom")) for entry in container["env"]}, expected)
            self.assertEqual(len(container["env"]), len(expected))

    def test_the_policies(self):
        for kind, rule in (
            ("jobs", {"apiGroups": ["batch"], "resources": ["jobs"]}), ("pods", {"apiGroups": [""], "resources": ["pods", "pods/ephemeralcontainers", "pods/resize"]}),
        ):  # fmt: skip
            with self.subTest(kind=kind):
                spec = self.on["ValidatingAdmissionPolicy", None, f"tre-run-{kind}"]["spec"]
                validations = spec.pop("validations")
                self.assertEqual(spec, {
                    "failurePolicy": "Fail", "paramKind": {"apiVersion": "v1", "kind": "PodTemplate"},
                    "matchConstraints": {
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "tre-run"}},
                        "resourceRules": [rule | {"apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"]}],
                    },
                })  # fmt: skip
                # A message with a value of the object would put a password into an answer and an event.
                self.assertTrue(all(set(validation) == {"expression", "message"} for validation in validations))
                text = "\n".join(validation["expression"] for validation in validations)
                self.assertEqual(set(re.findall(r"tre-airlock/([\w-]+)", text)), ANNOTATIONS | {"execution"})
                self.assertLess({"app", "tre-airlock/execution", *OF_A_JOB}, set(re.findall(r"[\"']([^\"']+)[\"']", text)))
                self.assertEqual(re.findall(r"activeDeadlineSeconds == (\d+)", text), ["2100"] if kind == "jobs" else [])
                self.assertEqual(self.on["ValidatingAdmissionPolicyBinding", None, f"tre-run-{kind}"]["spec"], {
                    "policyName": f"tre-run-{kind}", "validationActions": ["Deny"],
                    "paramRef": {"name": "tre-run", "namespace": "tre-run", "parameterNotFoundAction": "Deny"},
                })  # fmt: skip

    def test_the_policy_is_the_row_of_the_contract(self):
        [row] = [[cell.strip() for cell in line.strip("|").split("|")] for line in CONTRACT.splitlines() if line.startswith("| run, which is every pod")]
        self.assertEqual(row[1:], ["`run`", "`tre-run`", "nothing", "Postgres, TCP 5432 (nothing else, and no DNS)"])
        found = read_policy(self.on["CiliumNetworkPolicy", "tre-run", "run"])
        self.assertEqual(found, ({}, set(), expect((IN_DATA | {"app": "tre-postgres"}, "5432/TCP"))))
        self.assertEqual({name for kind, namespace, name in self.on if (kind, namespace) == ("CiliumNetworkPolicy", "tre-run")}, {"default-deny", "run"})

    def test_what_is_in_the_namespace_of_the_runs(self):
        here = {(kind, name) for kind, namespace, name in self.on if namespace == "tre-run"}
        self.assertEqual(here, {("CiliumNetworkPolicy", "default-deny"), ("CiliumNetworkPolicy", "run"), ("ResourceQuota", "tre-run"),
                                ("ServiceAccount", "tre-run"), ("PodTemplate", "tre-run"), ("Role", "airlock-controller"), ("RoleBinding", "airlock-controller")})  # fmt: skip
        self.assertEqual(self.on["ServiceAccount", "tre-run", "tre-run"]["automountServiceAccountToken"], False)

    def test_the_quota_is_for_exactly_the_pods_of_the_contract(self):
        most = int(re.search(r"\| Runs at the same time \| 1 for a user, (\d+) in all \|", CONTRACT)[1])
        jobs = re.search(r"the pods that \[Limits\]\(#limits\) allows at the same time, (\d+) Jobs", CONTRACT)[1]
        self.assertEqual((execution.MOST_RUNS, most), (4, 4))
        nothing = {"secrets": "0", "persistentvolumeclaims": "0"}

        def hard(**airlock):
            return by_place(render(VALUES | {"airlock": VALUES["airlock"] | airlock}))["ResourceQuota", "tre-run", "tre-run"]["spec"]

        def total(run, collect, unit):
            return max(run, collect) * most, unit

        def read(text):
            """In millicores or Mi."""
            number, unit = re.fullmatch(r"(\d+)(|m|Mi|Gi|Ti)", text).groups()
            return int(number) * {"": 1000, "m": 1, "Mi": 1, "Gi": 1024, "Ti": 1024**2}[unit], "m" if unit in ("", "m") else "Mi"

        totals = {"requests.cpu": "2", "requests.memory": "8Gi", "requests.ephemeral-storage": "16Gi", "limits.cpu": "8", "limits.memory": "12Gi", "limits.ephemeral-storage": "16Gi"}
        self.assertEqual(hard(), {"hard": {"pods": str(most), "count/jobs.batch": jobs} | nothing | totals})
        # Zero pods and Jobs, whatever they ask for.
        self.assertEqual(hard(drain=True), {"hard": {"pods": "0", "count/jobs.batch": "0"} | nothing | totals})
        # A program that gets less than the collector: the pod needs what the larger one has.
        small = {"requests": {"cpu": "50m", "memory": "100Mi", "ephemeral-storage": "1Mi"}, "limits": {"cpu": "1300m", "memory": "129Mi", "ephemeral-storage": "63Mi"}}
        found = {name: read(value) for name, value in hard(run=RUN | {"resources": small})["hard"].items() if "." in name and "/" not in name}
        self.assertEqual(found, {
            "requests.cpu": total(50, 100, "m"), "requests.memory": total(100, 128, "Mi"), "requests.ephemeral-storage": total(1, 64, "Mi"),
            "limits.cpu": total(1300, 100, "m"), "limits.memory": total(129, 128, "Mi"), "limits.ephemeral-storage": total(63, 64, "Mi"),
        })  # fmt: skip
        # Numbers instead of text, and the largest that the guard lets through.
        large = {"requests": {"cpu": 1, "memory": "999999Mi"}, "limits": {"cpu": 999999, "memory": "999999Gi", "ephemeral-storage": "1Mi"}}
        self.assertEqual({name: value for name, value in hard(run=RUN | {"resources": large})["hard"].items() if "." in name and "/" not in name}, {
            "requests.cpu": "4", "requests.memory": "3999996Mi", "requests.ephemeral-storage": "256Mi",
            "limits.cpu": "3999996", "limits.memory": "3999996Gi", "limits.ephemeral-storage": "256Mi",
        })  # fmt: skip

    def test_the_pod_has_no_secret(self):
        text = json.dumps([manifest for (_, _, name), manifest in self.on.items() if name.startswith("tre-run")])
        leaks.without(self, text, ("PLAINTEXT", "secretKeyRef", "secretName", "JUPYTERHUB", "KUBERNETES_", "serviceAccountToken", "hostPath"))

    def test_what_stays_when_the_airlock_is_off(self):
        """The way to the database goes. What says no stays."""
        added = {place: manifest["metadata"].get("annotations", {}) for place, manifest in self.on.items() if place not in self.off and "tre-run" in (place[1], place[2][:7])}
        stays = {place for place, annotations in added.items() if annotations.get("argocd.argoproj.io/sync-options") == PROTECTED}
        self.assertEqual(stays, {
            ("Namespace", None, "tre-run"), ("CiliumNetworkPolicy", "tre-run", "default-deny"), ("ResourceQuota", "tre-run", "tre-run"), ("PodTemplate", "tre-run", "tre-run"),
            ("ValidatingAdmissionPolicy", None, "tre-run-jobs"), ("ValidatingAdmissionPolicyBinding", None, "tre-run-jobs"),
            ("ValidatingAdmissionPolicy", None, "tre-run-pods"), ("ValidatingAdmissionPolicyBinding", None, "tre-run-pods"),
        })  # fmt: skip
        goes = {("CiliumNetworkPolicy", "tre-run", "run"), ("ServiceAccount", "tre-run", "tre-run"), ("Role", "tre-run", "airlock-controller"), ("RoleBinding", "tre-run", "airlock-controller")}
        self.assertEqual(set(added), stays | goes)
        for place in goes:
            self.assertNotIn("argocd.argoproj.io/sync-options", added[place])
        # The right to start a run comes after what says no to other ones.
        self.assertEqual({place[0] for place, annotations in added.items() if int(annotations["argocd.argoproj.io/sync-wave"]) > -2}, {"Role", "RoleBinding"})


class Stop(Exception):
    """Instead of waiting for a signal."""


def collector(connect):
    """The program with this in place of psycopg2.connect."""
    spec = importlib.util.spec_from_file_location("airlock_collector", CHART / "files/airlock_collector.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, psycopg2=mock.Mock(connect=connect, spec=["connect"])):
        spec.loader.exec_module(module)
    return module


class Database:
    """Takes what the collector sends, and fails at the statement with this number."""

    def __init__(self, fail_at=None):
        self.sent, self.copied, self.opened, self.closed, self.fail_at, self.autocommit = [], [], [], 0, fail_at, False

    def connect(self, *args, **options):
        self.opened.append((args, options))
        if self.fail_at == 0:
            raise OSError(leaks.MARKER)
        return self

    def cursor(self):
        return contextlib.nullcontext(mock.Mock(execute=self.take, copy_expert=self.copy, spec=["execute", "copy_expert"]))

    def take(self, statement):
        assert self.autocommit, "psycopg2 would send a BEGIN of its own"
        self.sent.append(statement)
        if len(self.sent) == self.fail_at:
            raise OSError(leaks.MARKER)

    def copy(self, statement, file):
        self.take(statement)
        self.copied.append(file.read())

    def close(self):
        self.closed += 1


class CollectorTest(unittest.TestCase):
    UID = "0123abcd-0123-0123-0123-0123456789ab"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = pathlib.Path(directory.name)

    def collect(self, database):
        """(exit status or "waits", what it printed)"""
        module, said = collector(database.connect), io.StringIO()
        # So that a collector that waits for the other end of a pipe fails the test.
        signal.alarm(20)
        self.addCleanup(signal.alarm, 0)
        descriptors = os.listdir("/proc/self/fd")
        with (mock.patch.object(module, "OUT", self.out), mock.patch.dict(os.environ, TRE_POD_UID=self.UID), mock.patch.object(module.signal, "pause", side_effect=[None, Stop]),
              contextlib.redirect_stdout(said), contextlib.redirect_stderr(said)):  # fmt: skip
            try:
                module.main()
            except SystemExit as end:
                return end.code, said.getvalue()
            except Stop:
                # A signal that it can catch does not end it, so it paused twice.
                return "waits", said.getvalue()
            finally:
                self.assertEqual(os.listdir("/proc/self/fd"), descriptors, "a file is left open")

    def test_what_it_sends_is_what_the_parser_accepts(self):
        every = bytes(range(256))
        (self.out / "b.json").write_bytes(every)
        (self.out / "a_-0.csv").write_text("n\n1\n")
        database = Database()
        self.assertEqual(self.collect(database), ("waits", ""))
        self.assertEqual((database.opened, database.closed), ([(("",), {})], 1))
        begin, insert, copy, commit = database.sent
        self.assertEqual((begin, copy, commit), ("BEGIN", evidence.OUTPUTS, "COMMIT"))
        self.assertEqual(evidence.COLLECTION.fullmatch(insert).groups(), (self.UID, "2"))
        # As COPY reads it: a tab between the two, and a backslash is written twice.
        self.assertEqual(database.copied, [f"a_-0.csv\t\\\\x{b'n\n1\n'.hex()}\nb.json\t\\\\x{every.hex()}\n"])

    def test_the_limits_are_those_of_the_contract(self):
        module = collector(None)
        [(most, kib)] = re.findall(r"\| Outputs \| 1 to (\d+) files, (\d+) KiB together \|", CONTRACT)
        self.assertEqual((module.MOST_FILES, module.MOST_BYTES), (int(most), int(kib) * 1024))
        self.assertIn(f"`{module.NAME.pattern}`", CONTRACT)

    def test_exactly_the_limits(self):
        files = {f"{number}.csv": f"{number}".encode() for number in range(9)} | {f"{'a' * 64}.json": b"x" * (262144 - 9)}
        for name, content in files.items():
            (self.out / name).write_bytes(content)
        database = Database()
        self.assertEqual(self.collect(database), ("waits", ""))
        [copied] = database.copied
        self.assertEqual(dict(line.split("\t") for line in copied.splitlines()), {name: f"\\\\x{content.hex()}" for name, content in files.items()})

    def refused(self, what):
        with self.subTest(what=what):
            database = Database()
            self.assertEqual(self.collect(database), (3, ""))
            self.assertEqual(database.opened, [], "it connected")
        for path in self.out.iterdir():
            path.rmdir() if path.is_dir() and not path.is_symlink() else path.unlink()

    def test_what_is_not_allowed(self):
        self.refused("nothing")
        for number in range(11):
            (self.out / f"{number}.csv").write_text("x")
        self.refused("eleven files")
        for name in ("x.txt", "x", "X.csv", ".csv", "-x.csv", "_x.csv", ".x.csv", "x.csv\n", "x\n.csv", "x\t.csv", "x.csv.gz", "x.CSV", "x y.csv", "x.y.csv", "\u0661.csv", "é.csv", "a" * 65 + ".csv", b"\xff.csv"):
            (self.out / "a.csv").write_text("x")
            pathlib.Path(os.fsdecode(os.path.join(os.fsencode(self.out), os.fsencode(name)))).write_text("x")
            self.refused(f"the name {name!r}")
        place = self.out / "x.csv"
        place.symlink_to("/etc/passwd")
        self.refused("a link")
        place.symlink_to(self.out)
        self.refused("a link to a directory")
        for first in ("x.csv", "outside"):
            other = self.out.parent / f"{self.out.name}-outside" if first == "outside" else self.out / "a.csv"
            other.write_text("x")
            place.hardlink_to(other)
            self.refused(f"a file with a second name, {first}")
            other.unlink(missing_ok=True)
        os.mkfifo(place)
        self.refused("a pipe, which has no other end")
        place.mkdir()
        self.refused("a directory")
        with socket.socket(socket.AF_UNIX) as opened:
            opened.bind(str(place))
            self.refused("a socket")
        for sizes in ((0,), (1, 0), (262145,), (262144, 1), (131072, 131073)):
            for number, size in enumerate(sizes):
                (self.out / f"{number}.csv").write_bytes(b"x" * size)
            self.refused(f"files of {sizes} bytes")
        if os.getuid():  # root reads it all the same
            place.write_text("x")
            place.chmod(0)
            self.refused("a file without read permission")

    def test_it_reads_no_more_than_a_byte_beyond_the_limit(self):
        """Where the descriptor stands says what was read of the file, also by a buffer."""
        with (self.out / "b.csv").open("wb") as hole:
            hole.truncate(1 << 40)
        for first, rest in ((100, 262045), (262143, 2), (262144, 1)):
            with self.subTest(first=first):
                (self.out / "a.csv").write_bytes(b"x" * first)
                module, read = collector(None), []

                def opening(*args, **options):
                    opened = open(*args, **options)
                    close = opened.close

                    def closing():
                        if not opened.closed:
                            read.append(os.lseek(opened.fileno(), 0, os.SEEK_CUR))  # noqa: B023
                        close()

                    opened.close = closing
                    return opened

                with mock.patch.object(module, "open", opening, create=True), self.assertRaises(module.NotAllowed):
                    module.read_outputs(self.out)
                self.assertEqual(read, [first, rest])

    def test_a_read_that_returns_less_is_not_the_end(self):
        content = bytes(range(256)) * 4
        (self.out / "x.csv").write_bytes(content)
        module = collector(None)

        class Slow(io.FileIO):
            def read(self, size):
                return super().read(min(size, 100))

        def opening(name, mode, buffering, opener):
            self.assertEqual((mode, buffering), ("rb", 0))
            return Slow(name, opener=opener)

        with mock.patch.object(module, "open", opening, create=True):
            self.assertEqual(module.read_outputs(self.out), {"x.csv": content})

    def test_any_other_error_is_another_status_and_no_second_try(self):
        (self.out / "x.csv").write_text("x")
        for number in range(5):
            with self.subTest(statement=number):
                database = Database(fail_at=number)
                status, said = self.collect(database)
                leaks.without(self, said)
                if not isinstance(status, int):
                    leaks.without(self, str(status))
                self.assertTrue(status == 1 and len(said) == 0, f"unexpected status type={type(status).__name__} output_len={len(said)}")
                self.assertEqual((len(database.opened), len(database.sent)), (1, number))

    def test_it_says_nothing_even_when_a_library_does(self):
        """As the container starts it, but with another psycopg2."""
        (self.out / "x.csv").write_text(leaks.MARKER)
        text = COLLECTOR.replace('OUT = "/out"', f"OUT = {str(self.out)!r}")
        # It leaves a note of which files are open, so that a program that never came so far does not count.
        note = self.out.parent / f"{self.out.name}-note"
        self.addCleanup(note.unlink, missing_ok=True)
        fake = (f"import os, sys, types\ndef connect(_):\n    os.write(1, {leaks.MARKER.encode()!r})\n    os.write(2, {leaks.MARKER.encode()!r})\n"
                "    links = {name: os.readlink('/proc/self/fd/' + name) for name in os.listdir('/proc/self/fd') if os.path.exists('/proc/self/fd/' + name)}\n"
                f"    open({str(note)!r}, 'w').write(repr(links))\n    raise RuntimeError({leaks.MARKER!r})\n"
                "sys.modules['psycopg2'] = types.SimpleNamespace(connect=connect)\nexec(sys.argv[1])")  # fmt: skip
        done = leaks.run_apart(sys.executable, "-I", "-c", fake, text, env={"TRE_POD_UID": self.UID})
        leaks.without(self, done.stdout + done.stderr)
        self.assertEqual((done.returncode, len(done.stdout), len(done.stderr)), (1, 0, 0))
        self.assertTrue(note.exists(), "the library was not asked for a connection")
        self.assertEqual(note.read_text(), repr(dict.fromkeys("012", "/dev/null")))

    def test_a_directory_that_is_not_there(self):
        self.out = self.out / "gone"
        database = Database()
        self.assertEqual((self.collect(database), database.opened), ((1, ""), []))


if __name__ == "__main__":
    unittest.main()

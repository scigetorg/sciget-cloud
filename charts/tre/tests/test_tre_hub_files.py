"""The hub's Python (charts/tre/files) without a cluster, a hub or a database.

The libraries are stubs here. verify_hub.py and verify_postgres.py run the same
code with the real ones.
"""
import asyncio
import base64
import collections
import contextlib
import datetime
import hashlib
import hmac
import importlib
import importlib.util
import io
import json
import logging
import pathlib
import signal
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

from tre_render import AIRLOCK, VALID_VALUES, render

FILES = pathlib.Path(__file__).resolve().parents[1] / "files"


class Record:
    """Keeps keyword arguments as attributes, like a Kubernetes model."""

    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class FakeKubeSpawner:
    async def get_pod_manifest(self):
        # Things KubeSpawner adds, and one that a wrong setting could.
        container = {"name": "notebook", "env": [{"name": "JUPYTERHUB_API_TOKEN", "value": "t"}]}
        return Record(spec=Record(
            node_selector={"pool": "tre"}, affinity="affinity", tolerations=["toleration"],
            containers=[container], volumes=[{"hostPath": {"path": "/"}}], service_account_name="hub",
        ), metadata=Record(labels={
            "app": "jupyterhub", "component": "singleuser-server",
            "hub.jupyter.org/network-access-hub": "true", "hub.jupyter.org/username": "alice",
        }))  # fmt: skip

    async def _start(self):
        return await self.base_start()

    async def poll(self):
        return self.base_status


class ApiException(Exception):
    def __init__(self, status):
        super().__init__(status)
        self.status = status


class HTTPClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class FakeProxy:
    log = logging.getLogger("JupyterHub")

    async def get_all_routes(self, client=None):
        if self.code != 200:
            raise HTTPClientError(self.code)
        return {}


class FakeAuthenticator:
    def add_user(self, user):
        self.added = user.name


def load():
    """Import the hub files with stubs that are gone again afterwards."""
    def module(name, **attributes):
        result = types.ModuleType(name)
        result.__dict__.update(attributes)
        return result

    class InternalError_(Exception):
        """With the text of the server where psycopg2 has it."""
        diag = property(lambda self: types.SimpleNamespace(message_primary=str(self)))

    class LockNotAvailable(Exception):
        pass

    class QueryCanceled(Exception):
        pass

    psycopg2 = module(
        "psycopg2", sql=module("psycopg2.sql"),
        errors=module("psycopg2.errors", LockNotAvailable=LockNotAvailable, QueryCanceled=QueryCanceled, InternalError_=InternalError_),
    )
    stubs = {
        "psycopg2": psycopg2,
        "psycopg2.sql": psycopg2.sql,
        "kubernetes_asyncio": module("kubernetes_asyncio"),
        "kubernetes_asyncio.client": module("kubernetes_asyncio.client", ApiException=ApiException),
        "kubernetes_asyncio.client.models": module(
            "kubernetes_asyncio.client.models", V1EnvVar=Record, V1PodSpec=Record
        ),
        "kubespawner": module("kubespawner", KubeSpawner=FakeKubeSpawner),
        "kubespawner.clients": module("kubespawner.clients", load_config=None, shared_client=None),
        "jupyterhub": module("jupyterhub"),
        "jupyterhub.proxy": module("jupyterhub.proxy", ConfigurableHTTPProxy=FakeProxy),
        "tornado": module("tornado"),
        "tornado.httpclient": module("tornado.httpclient", HTTPClientError=HTTPClientError),
        "oauthenticator": module("oauthenticator"),
        "oauthenticator.generic": module("oauthenticator.generic", GenericOAuthenticator=FakeAuthenticator),
        "traitlets": module("traitlets", default=lambda name: lambda method: method),
    }
    with mock.patch.dict(sys.modules, stubs), mock.patch.object(sys, "path", [str(FILES), *sys.path]):
        found = [importlib.import_module(n) for n in ("tre_db", "tre_spawner", "tre_reaper", "tre_hub")]
        # With the airlock on, the hub has another copy of tre_hub.py, under this name, behind the script of the airlock.
        spec = importlib.util.spec_from_file_location("tre_hub_base", FILES / "tre_hub.py")
        sys.modules["tre_hub_base"] = base = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(base)
        return [*found, base, importlib.import_module("tre_hub_airlock")]


tre_db, tre_spawner, tre_reaper, tre_hub, tre_hub_base, tre_hub_airlock = load()


MANIFESTS = {(m["kind"], m["metadata"]["name"]): m for m in render(VALID_VALUES)}
SETTINGS = json.loads(MANIFESTS["ConfigMap", "tre-hub"]["data"]["config.json"])
DATABASE = {"host": "192.0.2.7", "port": 5432, "name": "tre", "user": "tre_s_x", "password": "PLAINTEXT-session"}


class SessionPodTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.spawner = tre_spawner.TRESpawner()
        self.spawner.settings = SETTINGS
        self.spawner.server = Record(base_url="/user/alice/")
        self.spawner.pvc_name = "claim-alice"
        self.spawner.user = Record(name="alice")
        self.spawner._database = DATABASE
        self.spawner.max_age_seconds = 7200
        self.pod = await self.spawner.get_pod_manifest()
        self.spec = self.pod.spec

    def test_labels(self):
        """The ones our policies and the reaper select on, and none of upstream's access grants."""
        self.assertEqual(
            self.pod.metadata.labels,
            {"app": "jupyterhub", "component": "singleuser-server", "hub.jupyter.org/username": "alice"},
        )

    def test_the_kubelet_ends_the_session_without_the_hub(self):
        self.assertEqual(self.spec.active_deadline_seconds, 7200)

    def test_there_are_two_containers_from_one_image(self):
        self.assertEqual([c["name"] for c in self.spec.init_containers], ["gateway"])
        self.assertEqual([c["name"] for c in self.spec.containers], ["desktop"])
        for container in self.spec.init_containers + self.spec.containers:
            self.assertEqual(container["image"], VALID_VALUES["image"])
            # The image's entrypoint is its init process.
            self.assertNotIn("command", container)

    def test_gateway(self):
        [gateway] = self.spec.init_containers
        self.assertEqual(gateway["args"], ["/opt/tre/gateway.sh"])
        self.assertEqual(gateway["restartPolicy"], "Always")
        for probe in ("startupProbe", "readinessProbe"):
            self.assertEqual(gateway[probe]["tcpSocket"], {"port": 80})
        self.assertEqual(gateway["env"], [{"name": "TRE_BASE_URL", "value": "/user/alice/"}])
        self.assertEqual(
            gateway["securityContext"],
            {
                "runAsUser": 0, "runAsGroup": 0, "runAsNonRoot": False, "privileged": False,
                "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        )  # fmt: skip

    def test_desktop(self):
        [desktop] = self.spec.containers
        self.assertEqual(desktop["args"], ["/opt/tre/session.sh"])
        self.assertEqual(
            desktop["securityContext"],
            {
                "runAsUser": 1000, "runAsGroup": 100, "runAsNonRoot": True, "privileged": False,
                "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        )  # fmt: skip
        *plain, password = desktop["env"]
        self.assertEqual(
            {e["name"]: e["value"] for e in plain},
            {
                "PGHOST": "192.0.2.7", "PGPORT": "5432", "PGDATABASE": "tre", "PGUSER": "tre_s_x",
                "PGSSLMODE": "require", "PGCHANNELBINDING": "require",
            },  # fmt: skip
        )
        self.assertEqual((password.name, password.value), ("PGPASSWORD", "PLAINTEXT-session"))
        # What KubeSpawner prints when the Kubernetes API refuses the pod.
        self.assertNotIn("PLAINTEXT", str(password.to_dict()))

    def test_mounts(self):
        def mounts(container):
            return {m["mountPath"]: (m["name"], m.get("readOnly", False)) for m in container["volumeMounts"]}

        [gateway], [desktop] = self.spec.init_containers, self.spec.containers
        self.assertEqual(
            mounts(gateway),
            {
                "/tmp/.X11-unix": ("x11", False), "/run/tre": ("gateway-run", False),
                "/tmp": ("gateway-tmp", False),
            },
        )  # fmt: skip
        self.assertEqual(
            mounts(desktop),
            {
                "/tmp/.X11-unix": ("x11", True), "/home/jovyan": ("workspace", False),
                "/dev/shm": ("desktop-shm", False),
            },
        )  # fmt: skip
        volumes = {v["name"]: v for v in self.spec.volumes}
        self.assertEqual(volumes.pop("workspace")["persistentVolumeClaim"], {"claimName": "claim-alice"})
        for name, volume in volumes.items():
            self.assertIn("sizeLimit", volume["emptyDir"], name)
        self.assertEqual(set(volumes), {"x11", "gateway-run", "gateway-tmp", "desktop-shm"})

    def test_pod_settings(self):
        spec = self.spec
        self.assertEqual(
            spec.security_context["sysctls"],
            [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "1024"}],
        )
        self.assertEqual(spec.security_context["seccompProfile"], {"type": "RuntimeDefault"})
        for name in (
            "automount_service_account_token", "enable_service_links", "host_network",
            "host_pid", "host_ipc", "share_process_namespace",
        ):  # fmt: skip
            self.assertIs(getattr(spec, name), False, name)
        self.assertEqual((spec.dns_policy, spec.dns_config), ("None", {"nameservers": ["127.0.0.1"]}))
        # Scheduling is all that KubeSpawner contributes.
        self.assertEqual((spec.node_selector, spec.affinity), ({"pool": "tre"}, "affinity"))
        self.assertFalse(hasattr(spec, "service_account_name"))
        text = str([vars(spec), [vars(e) for e in spec.containers[0]["env"][-1:]]])
        self.assertNotIn("JUPYTERHUB", text)
        self.assertNotIn("hostPath", text)

    def test_no_hub_environment(self):
        self.assertEqual(self.spawner.get_env(), {})

    async def test_start_opens_a_role_and_ignores_options(self):
        broker = mock.AsyncMock()
        broker.open_session.return_value = tre_db.SessionCredentials("tre_s_a", "p")
        self.spawner.broker = broker
        self.spawner.user_options = {"profile": "evil"}
        self.spawner.settings = SETTINGS | {"postgres": {"host": "127.0.0.1", "port": 5432, "database": "tre"}}
        await self.spawner.run_pre_spawn_hook()
        self.assertEqual(self.spawner.user_options, {})
        self.assertEqual(
            self.spawner._database,
            {"host": "127.0.0.1", "port": 5432, "name": "tre", "user": "tre_s_a", "password": "p"},
        )
        await self.spawner.run_post_stop_hook()
        broker.close_session.assert_awaited_once_with("alice")
        self.assertIsNone(self.spawner._database)

    async def test_a_start_is_reported_finished_however_it_ends(self):
        for result in ("http://192.0.2.1:80", RuntimeError("no node"), asyncio.CancelledError()):
            with self.subTest(result=result):
                self.spawner.broker = mock.AsyncMock()
                self.spawner.base_start = mock.AsyncMock(side_effect=[result])
                if isinstance(result, str):
                    self.assertEqual(await self.spawner._start(), result)
                else:
                    with self.assertRaises(type(result)):
                        await self.spawner._start()
                self.spawner.broker.start_finished.assert_awaited_once_with("alice")

    async def test_poll_notices_a_finished_desktop(self):
        def pod(phase, *statuses):
            return {"status": {"phase": phase, "containerStatuses": list(statuses)}}

        ended = {"name": "desktop", "state": {"terminated": {"exitCode": 3}}}
        self.assertIsNone(tre_spawner.finished_exit_code(pod("Running")))
        self.assertIsNone(tre_spawner.finished_exit_code(None))
        self.assertEqual(tre_spawner.finished_exit_code(pod("Failed", ended)), 3)
        self.assertEqual(tre_spawner.finished_exit_code(pod("Failed")), 1)

        self.spawner.namespace, self.spawner.pod_name = "tre", "jupyter-alice"
        self.spawner.base_status, self.spawner.stop = None, mock.AsyncMock()
        self.spawner.pod_reflector = Record(pods={"tre/jupyter-alice": pod("Failed", ended)})
        self.assertEqual(await self.spawner.poll(), 3)
        self.spawner.stop.assert_awaited_once_with(now=True)

    def test_session_url(self):
        for ip, url in (("192.0.2.1", "http://192.0.2.1:80"), ("2001:db8::1", "http://[2001:db8::1]:80")):
            self.assertEqual(tre_spawner.session_url(None, {"status": {"podIP": ip}}), url)


LIMITS = {"connectionLimit": 5, "statementTimeout": "30min", "tempFileLimit": "512MB"}


def fake_database(test, broker, *roles, live=(), spent=(), airlock=False):
    """`roles` are the rows of the reaper's query, `live` one user's roles, `spent` those to drop.
    With the airlock on, the broker may give the group that submits.

    Returns the roles it disables.
    """
    disabled, cursor = [], mock.Mock()

    def rows():
        statement = str(cursor.execute.call_args.args[0])
        if "rolvaliduntil <= now()" in statement:
            return roles
        if "MEMBER WITH ADMIN OPTION" in statement:
            return [("tre_submitter",)] * airlock
        return [(role,) for role in (spent if "NOT rolcanlogin" in statement else live)]

    cursor.fetchall.side_effect = rows
    test.cursor = cursor

    def disable(cursor, role):
        if role == "stuck":
            raise RuntimeError("stuck still has 1 open connections")
        disabled.append(role)

    nothing = mock.AsyncMock(return_value=[])
    for place, name, replacement in (
        (broker, "_run", lambda work: work(cursor)), (tre_db, "disable_role", disable),
        (broker, "cancel_overdue", nothing),
    ):
        patch = mock.patch.object(place, name, replacement)
        patch.start()
        test.addCleanup(patch.stop)
    return disabled


class DatabaseTest(unittest.IsolatedAsyncioTestCase):
    def test_role_names(self):
        self.assertRegex(tre_db.role_prefix("alice@example.org"), r"^tre_s_[0-9a-f]{24}$")
        self.assertNotEqual(tre_db.role_prefix("alice"), tre_db.role_prefix("bob"))

    async def test_every_session_has_a_role_of_its_own(self):
        """A role is enabled once. What an earlier session left on its role stays there."""
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        prefix = tre_db.role_prefix("a" * 500)
        # The first is a role from before each session had its own.
        live = [prefix, prefix + "_old1"]
        disabled = fake_database(self, broker, live=live)
        with mock.patch.object(tre_db, "create_statements", return_value=[]) as create:
            first, second = [await broker.open_session("a" * 500) for _ in range(2)]
        self.assertNotEqual(first.role, second.role)
        self.assertNotEqual(first.password, second.password)
        for credentials, call in zip((first, second), create.call_args_list):
            self.assertRegex(credentials.role, f"^{prefix}_[0-9a-f]{{8}}$")
            # Postgres cuts a longer name off, and two roles could then be one.
            self.assertLessEqual(len(credentials.role), 63)
            self.assertEqual(call.args[0], credentials.role)
        self.assertEqual(disabled, live * 2)

    async def test_a_cancelled_start_keeps_the_lock_until_the_database_is_done(self):
        """Otherwise the next start would miss the role that this one commits."""
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        entered, release = threading.Event(), threading.Event()

        def run(work):
            entered.set()
            release.wait(10)

        with mock.patch.object(broker, "_run", run), \
                mock.patch.object(tre_db, "create_statements", return_value=[]):
            start = asyncio.create_task(broker.open_session("alice"))
            await asyncio.to_thread(entered.wait, 10)
            start.cancel()
            await asyncio.sleep(0.05)
            self.assertFalse(start.done())
            # A hub that shuts down cancels every task.
            for task in asyncio.all_tasks() - {asyncio.current_task()}:
                task.cancel()
            await asyncio.sleep(0.05)
            self.assertFalse(start.done())
            self.assertTrue(broker._lock.locked())
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await start
        self.assertFalse(broker._lock.locked())
        # The start has no claim: the reaper takes the role that it left.
        self.assertEqual(broker._starting, set())

    async def test_a_stop_disables_every_role_of_the_user_that_is_alive(self):
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        prefix = tre_db.role_prefix("alice")
        disabled = fake_database(self, broker, live=[prefix, prefix + "_2"])
        with self.assertLogs("JupyterHub.tre", logging.INFO) as logs:
            await broker.close_session("alice")
        self.assertEqual(disabled, [prefix, prefix + "_2"])
        self.assertIn(f"TRE session closed: user=alice role={prefix},{prefix}_2", logs.output[0])
        self.assertEqual(self.cursor.execute.call_args.args[1], (prefix,))

    async def test_a_session_may_submit_while_the_airlock_is_on(self):
        """Its role is a member of both groups before it can log in, and loses both before it is dropped."""
        composed = mock.Mock()
        composed.SQL.side_effect = lambda text: mock.Mock(format=text.format, join=text.join)
        composed.Identifier.side_effect = composed.Literal.side_effect = str
        for airlock, groups in ((True, ["tre_reader", "tre_submitter"]), (False, ["tre_reader"])):
            broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
            fake_database(self, broker, spent=["tre_s_a"], airlock=airlock)
            with mock.patch.object(tre_db, "sql", composed):
                role = (await broker.open_session("alice")).role
                await broker.reap(mock.AsyncMock(return_value=set()))
            statements = [str(call.args[0]) for call in self.cursor.execute.call_args_list]
            [given] = [place for place, text in enumerate(statements) if text.startswith("GRANT tre_reader")]
            self.assertEqual(statements[given], f"GRANT {', '.join(groups)} TO {role} WITH INHERIT TRUE, SET FALSE")
            self.assertIn(f"ALTER ROLE {role} WITH LOGIN", statements[given + 1])
            self.assertEqual([text for text in statements if text.startswith("REVOKE")], [f"REVOKE {group} FROM tre_s_a" for group in groups])

    async def test_spent_roles_are_dropped_and_one_failure_keeps_no_other(self):
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        fake_database(self, broker, spent=["tre_s_a", "tre_s_b", "tre_s_c"])
        composed = mock.Mock()
        composed.SQL.side_effect = lambda text: mock.Mock(format=text.format)
        composed.Identifier.side_effect = lambda name: name
        dropped = {}
        with mock.patch.object(tre_db, "sql", composed), self.assertLogs("JupyterHub.tre", logging.INFO) as logs:
            def run(work):
                self.cursor.execute.reset_mock()
                result = work(self.cursor)
                statements = [call.args[0] for call in self.cursor.execute.call_args_list]
                if statements[-1].startswith("DROP ROLE"):
                    dropped[statements[-1].split()[-1]] = statements
                    if statements[-1].endswith("tre_s_b"):
                        raise RuntimeError("role is still needed")
                return result
            with mock.patch.object(broker, "_run", run):
                self.assertEqual(await broker.reap(mock.AsyncMock(return_value=set())), {})
        self.assertEqual(list(dropped), ["tre_s_a", "tre_s_b", "tre_s_c"])
        # What a role gave itself as default privileges would keep it from being dropped.
        self.assertEqual(dropped["tre_s_a"][1:], [
            "REVOKE tre_reader FROM tre_s_a",
            "GRANT tre_s_a TO tre_broker WITH INHERIT TRUE, SET FALSE",
            "DROP OWNED BY tre_s_a",
            "DROP ROLE tre_s_a",
        ])
        self.assertEqual(
            [line.split("JupyterHub.tre:")[1].splitlines()[0] for line in logs.output],
            ["TRE role dropped: role=tre_s_a", "TRE role not dropped, retrying: role=tre_s_b",
             "TRE role dropped: role=tre_s_c"],
        )

    def test_scram_verifier_matches_the_rfc_7677_exchange(self):
        verifier = tre_db.scram_verifier("pencil", base64.b64decode("W22ZaJ0SNY7soEsUEjb6gQ=="), 4096)
        kind, parameters, keys = verifier.split("$")
        self.assertEqual((kind, parameters), ("SCRAM-SHA-256", "4096:W22ZaJ0SNY7soEsUEjb6gQ=="))
        stored, server = (base64.b64decode(k) for k in keys.split(":"))
        nonce = "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
        message = (
            "n=user,r=rOprNGfwEbeRWgbNEkqO,"
            f"r={nonce},s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r={nonce}"
        ).encode()
        proof = base64.b64decode("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
        signature = hmac.digest(stored, message, "sha256")
        client_key = bytes(a ^ b for a, b in zip(proof, signature))
        self.assertEqual(hashlib.sha256(client_key).digest(), stored)
        self.assertEqual(
            base64.b64encode(hmac.digest(server, message, "sha256")).decode(),
            "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
        )

    def test_passwords_are_ascii_only(self):
        with self.assertRaises(UnicodeEncodeError):
            tre_db.scram_verifier("pässword")

    async def test_open_session_logs_the_role_but_not_the_password(self):
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        with mock.patch.object(broker, "_run") as run, self.assertLogs("JupyterHub.tre", logging.INFO) as logs:
            credentials = await broker.open_session("alice")
        run.assert_called_once()
        self.assertIn(f"user=alice role={credentials.role}", logs.output[0])
        self.assertNotIn(credentials.password, "".join(logs.output) + repr(credentials))
        self.assertGreaterEqual(len(credentials.password), 40)

    def test_the_statement_limit_is_read_as_the_chart_writes_it(self):
        for setting, seconds in (("45s", 45), ("30min", 1800), ("2h", 7200)):
            self.assertEqual(tre_db.timeout_seconds(setting), seconds)
        for setting in ("0", "30", "0min", "30 min", "1d", "30min\n", ""):
            with self.assertRaises(ValueError, msg=setting):
                tre_db.timeout_seconds(setting)
        with self.assertRaises(KeyError):
            tre_db.SessionBroker("h", 1, "tre", None, {}, 3600)

    async def test_statements_past_the_limit_are_cancelled_and_logged(self):
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        cursor = mock.Mock()
        cursor.fetchone.return_value = (True,)
        found = [("tre_s_a", 7, "statement"), ("tre_s_b", 8, "stuck"), ("tre_s_c", 9, "transaction"), ("tre_s_d", 10, "failed")]
        held = [("tre_s_e", 11, "cursor")]
        cursor.fetchall.side_effect = [[], found, held]
        with mock.patch.object(broker, "_run", lambda work: work(cursor)), \
                self.assertLogs("JupyterHub.tre", logging.WARNING) as logs:
            self.assertEqual(await broker.cancel_overdue(), found)
            self.assertEqual(await broker.end_cursors(), held)
        for line, (did, whose) in zip(logs.output, (
            ("statement cancelled, it or its transaction is older than 30min", "role=tre_s_a pid=7"),
            ("connection ended, its statement went on after the limit of 30min", "role=tre_s_b pid=8"),
            ("connection ended, its transaction was open for longer than 30min", "role=tre_s_c pid=9"),
            ("connection ended, every check found it in a failed transaction, the same or another, for longer than 30min", "role=tre_s_d pid=10"),
            ("connection ended, it kept the file of a cursor for longer than 30min", "role=tre_s_e pid=11"),
        ), strict=True):
            self.assertIn(f"TRE {did}: {whose}", line)

    async def test_the_clock_of_a_failed_transaction_is_the_first_pass_that_saw_it(self):
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        early, late = datetime.datetime(2026, 1, 1), datetime.datetime(2026, 1, 2)
        cursor, clock = mock.Mock(), mock.Mock()
        cursor.fetchone.return_value = (True,)

        async def overdue(at, *failed):
            """The connections that a pass at this second names to Postgres."""
            clock.monotonic.return_value = at
            cursor.fetchall.side_effect = [list(failed), []]
            await broker.cancel_overdue()
            arguments = cursor.execute.call_args.args[1]
            return list(zip(arguments["pids"], arguments["starts"], strict=True))

        with mock.patch.object(broker, "_run", lambda work: work(cursor)), mock.patch.object(tre_db, "time", clock):
            self.assertEqual(await overdue(100, (7, early), (8, early)), [])
            # Process 8 left the state, and another connection got the ID of process 7.
            self.assertEqual(await overdue(1000, (7, early), (7, late)), [])
            self.assertEqual(await overdue(1901, (7, early), (7, late), (8, early)), [(7, early)])
            self.assertEqual(await overdue(2801, (7, late), (8, early)), [(7, late)])

    async def test_a_queue_held_back_for_longer_than_the_limit_ends_what_is_at_work(self):
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        cursor, clock = mock.Mock(), mock.Mock()
        cursor.fetchall.return_value = [("tre_s_a", 7, "queue")]

        async def ended(at, held):
            clock.monotonic.return_value = at
            cursor.fetchone.return_value = (held,)
            return await broker.release_queue()

        with mock.patch.object(broker, "_run", lambda work: work(cursor)), mock.patch.object(tre_db, "time", clock), \
                self.assertLogs("JupyterHub.tre", logging.WARNING) as logs:  # fmt: skip
            self.assertEqual(await ended(100, True), [])
            self.assertEqual(await ended(1000, False), [])
            self.assertEqual(await ended(1950, True), [], "it was free in between")
            self.assertEqual(await ended(3750, True), [], "the limit is not passed yet")
            # A pass that fails neither stops the clock nor starts it again.
            with mock.patch.object(broker, "_run", side_effect=OSError), self.assertRaises(OSError):
                await broker.release_queue()
            self.assertEqual(await ended(3751, True), [("tre_s_a", 7, "queue")])
            self.assertEqual(await ended(3811, True), [], "the clock starts again")
        self.assertEqual(len(logs.output), 1)
        self.assertIn("TRE connection ended, it was at work while the queue of NOTIFY had been held back for longer than"
                      " 30min: role=tre_s_a pid=7", logs.output[0])  # fmt: skip

    async def test_a_broker_that_cannot_see_the_statements_says_so(self):
        """Without pg_read_all_stats every statement would look as if it had just begun."""
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        cursor = mock.Mock()
        cursor.fetchone.return_value = (False,)
        with mock.patch.object(broker, "_run", lambda work: work(cursor)):
            with self.assertRaisesRegex(RuntimeError, "pg_read_all_stats is missing"):
                await broker.cancel_overdue()

    def test_the_broker_only_talks_to_the_real_database(self):
        """verify_postgres.py shows what these arguments refuse."""
        password_file = mock.Mock()
        password_file.read_text.return_value = "PLAINTEXT-broker\n"
        broker = tre_db.SessionBroker("db.example.org", 5432, "tre", password_file, LIMITS, 3600)
        with mock.patch.object(tre_db.psycopg2, "connect", mock.MagicMock(), create=True) as connect:
            broker._run(lambda cursor: None)
        connect.assert_called_once_with(
            host="db.example.org", port=5432, dbname="tre", user="tre_broker", password="PLAINTEXT-broker",
            sslmode="require", channel_binding="require", application_name="tre-hub",
            connect_timeout=10, tcp_user_timeout=30000, options="-c statement_timeout=30000",
        )  # fmt: skip
        connect.return_value.close.assert_called_once_with()

    async def test_reaper_spares_only_live_sessions(self):
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        disabled = fake_database(
            self, broker, ("stuck", True, True), ("expired", True, True), ("orphan", True, False),
            ("starting", True, False), ("pod", True, False), ("connected", False, False),
        )  # fmt: skip
        broker._starting = {"starting", "expired"}
        with self.assertLogs("JupyterHub.tre") as logs:
            reaped = await broker.reap(mock.AsyncMock(return_value={"pod", "connected"}))
        # The one that cannot be ended is logged, retried next time, and shields no other.
        self.assertIn("role=stuck", logs.output[0])
        self.assertEqual(reaped, {"expired": "expired", "orphan": "orphaned", "connected": "still connected"})
        self.assertEqual(disabled, list(reaped))

    async def test_a_claim_lasts_only_while_a_start_is_in_flight(self):
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        role = tre_db.role_prefix("alice") + "_0123abcd"
        fake_database(self, broker, (role, True, False))
        no_pods = mock.AsyncMock(return_value=set())
        with mock.patch.object(tre_db, "create_statements", return_value=[]):
            await broker.open_session("alice")
            self.assertEqual(await broker.reap(no_pods), {})
            await broker.start_finished("alice")
            self.assertEqual(await broker.reap(no_pods), {role: "orphaned"})

            # A database error leaves no claim behind either.
            with mock.patch.object(broker, "_run", side_effect=OSError), self.assertRaises(OSError):
                await broker.open_session("alice")
            self.assertEqual(await broker.reap(no_pods), {role: "orphaned"})

    async def test_no_start_slips_between_the_pod_list_and_the_claims(self):
        """A pod that appears after the list was taken still has its claim."""
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        role = tre_db.role_prefix("alice") + "_0123abcd"
        fake_database(self, broker, (role, True, False))
        broker._starting = {tre_db.role_prefix("alice")}
        finished = None

        async def list_pods():
            nonlocal finished
            finished = asyncio.create_task(broker.start_finished("alice"))
            await asyncio.sleep(0.01)
            return set()

        self.assertEqual(await broker.reap(list_pods), {})
        await finished
        self.assertEqual(broker._starting, set())

    def test_disabling_ends_a_session_that_holds_the_lock_on_its_role(self):
        """verify_postgres.py holds the real lock. Here: how often, and for how long."""
        locked = tre_db.psycopg2.errors.LockNotAvailable
        composed = mock.Mock(SQL=mock.Mock(), Identifier=mock.Mock())
        cursor = mock.Mock()
        cursor.fetchone.return_value = (0,)

        def execute_with(times):
            failures = [locked()] * times

            def execute(statement, *arguments):
                if not isinstance(statement, str) and failures:
                    raise failures.pop()
            return execute

        with mock.patch.object(tre_db, "sql", composed), mock.patch.object(tre_db.time, "sleep"), \
                mock.patch.object(tre_db, "SETTLE_SECONDS", 0):  # fmt: skip
            cursor.execute.side_effect = execute_with(2)
            tre_db.disable_role(cursor, "r")
            terminated = [c for c in cursor.execute.call_args_list if "pg_terminate_backend" in str(c.args[0])]
            self.assertEqual(len(terminated), 4)
            self.assertEqual(cursor.connection.rollback.call_count, 2)
            waits = [c for c in cursor.execute.call_args_list if c.args == ("SET LOCAL lock_timeout = '500ms'",)]
            self.assertEqual(len(waits), 3)
            with mock.patch.object(tre_db, "LOCK_SECONDS", -1):
                cursor.execute.side_effect = execute_with(1)
                with self.assertRaisesRegex(RuntimeError, "r is locked by another transaction"):
                    tre_db.disable_role(cursor, "r")

    def altering(self, *outcomes):
        """A cursor whose ALTER ROLE has these outcomes, one after the other, on a role without connections."""
        outcomes, cursor = list(outcomes), mock.Mock(altered=0)
        cursor.fetchone.return_value = (0,)

        def execute(statement, *arguments):
            if not isinstance(statement, str):
                cursor.altered += 1
                if outcome := outcomes.pop(0):
                    raise outcome

        cursor.execute.side_effect = execute
        for place, name, value in ((tre_db, "sql", mock.Mock(SQL=mock.Mock(), Identifier=mock.Mock())), (tre_db.time, "sleep", mock.Mock()), (tre_db, "SETTLE_SECONDS", 0)):
            patch = mock.patch.object(place, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        return cursor

    def test_only_a_role_that_somebody_changed_meanwhile_is_tried_again(self):
        """Both have the code XX000, which is that of every internal error."""
        errors = tre_db.psycopg2.errors
        cursor = self.altering(errors.InternalError_("tuple concurrently updated"), errors.LockNotAvailable(), None)
        tre_db.disable_role(cursor, "r")
        self.assertEqual(cursor.altered, 3)
        for text in ("cache lookup failed for role 1", "tuple concurrently deleted", "x: tuple concurrently updated", ""):
            for seconds in (None, 3):
                cursor = self.altering(errors.InternalError_(text), None)
                with self.assertRaisesRegex(errors.InternalError_, f"^{text}$"):
                    tre_db.disable_role(cursor, "r", seconds)
                self.assertEqual(cursor.altered, 1)

    async def test_an_error_that_is_not_the_lock_is_reported_at_the_end_of_a_session(self):
        """On both ways of the hub: the user stops the session, and the reaper finds it."""
        errors = tre_db.psycopg2.errors
        broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        role = tre_db.role_prefix("alice") + "_0123abcd"
        for error, text in ((errors.InternalError_, "cache lookup failed for role 1"), (errors.QueryCanceled, "canceling statement due to user request")):
            with self.subTest(text):
                cursor = self.altering(error(text), None)
                with mock.patch.object(broker, "_run", lambda work: work(cursor)), mock.patch.object(broker, "_live_roles", lambda *_: [role]):  # noqa: B023
                    with self.assertRaisesRegex(error, text):
                        await broker.close_session("alice")
                self.assertEqual(cursor.altered, 1)
                cursor = self.altering(error(text), None)
                cursor.fetchall.side_effect = [[(role, True, True)], []]
                with mock.patch.object(broker, "_run", lambda work: work(cursor)), mock.patch.object(broker, "cancel_overdue", mock.AsyncMock(return_value=[])), \
                        self.assertLogs("JupyterHub.tre", "ERROR") as logged:  # fmt: skip  # noqa: B023
                    self.assertEqual(await broker.reap(mock.AsyncMock(return_value=set())), {})
                self.assertEqual(cursor.altered, 1)
                self.assertIn(text, logged.output[0])

    def test_the_time_for_a_role_is_one_for_all_attempts(self):
        """Each statement gets what the ones before it left. The last one ends by that, and the role counts as locked."""
        clock = [100.0]
        cursor = self.altering(None)
        given = []

        def execute(statement, *arguments):
            if "statement_timeout" in str(statement):
                given.append(arguments[0][0])
            if not isinstance(statement, str):
                cursor.altered += 1
                clock[0] += 0.75
                raise tre_db.psycopg2.errors.QueryCanceled if clock[0] >= 103 else tre_db.psycopg2.errors.LockNotAvailable

        cursor.execute.side_effect = execute
        with mock.patch.object(tre_db.time, "monotonic", lambda: clock[0]), self.assertRaisesRegex(RuntimeError, "r is locked"):
            tre_db.disable_role(cursor, "r", 3)
        self.assertEqual(given, ["3000ms", "2250ms", "1500ms", "750ms"])

    def test_a_role_without_connections_is_done_only_after_late_logins_would_show(self):
        """A login that was let in just before NOLOGIN may appear a moment after it."""
        cursor = mock.Mock()
        composed = mock.Mock(SQL=mock.Mock(), Identifier=mock.Mock())
        clock = iter(range(100))
        with mock.patch.object(tre_db, "sql", composed), mock.patch.object(tre_db.time, "sleep"), \
                mock.patch.object(tre_db.time, "monotonic", lambda: next(clock) / 10), \
                mock.patch.object(tre_db, "SETTLE_SECONDS", 0.3):  # fmt: skip
            cursor.fetchone.side_effect = [(0,), (1,), (0,), (0,)]
            tre_db.disable_role(cursor, "r")
        self.assertEqual(cursor.fetchone.call_count, 3)
        ended = [c for c in cursor.execute.call_args_list if "pg_terminate_backend" in str(c.args[0])]
        self.assertEqual(len(ended), 4)
        # Each look at pg_stat_activity is in a transaction of its own, or it shows the one before.
        steps = [
            "commit" if call[0] == "connection.commit" else "look"
            for call in cursor.mock_calls
            if call[0] == "connection.commit" or (call[0] == "execute" and "pg_stat_activity" in str(call.args[0]))
        ]
        self.assertNotIn(("look", "look"), list(zip(steps, steps[1:])))
        self.assertEqual(steps[-1], "commit")

    def test_disabling_fails_while_a_connection_is_left(self):
        cursor = mock.Mock()
        composed = mock.Mock(SQL=mock.Mock(), Identifier=mock.Mock())
        with mock.patch.object(tre_db, "sql", composed), mock.patch.object(tre_db.time, "sleep"), \
                mock.patch.object(tre_db, "TERMINATE_SECONDS", -1), \
                mock.patch.object(tre_db, "SETTLE_SECONDS", 0):  # fmt: skip
            cursor.fetchone.side_effect = [(0,)]
            tre_db.disable_role(cursor, "r")
            cursor.fetchone.side_effect = [(1,)] * 9
            with self.assertRaisesRegex(RuntimeError, "r still has 1 open"):
                tre_db.disable_role(cursor, "r")


class ReaperTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = pathlib.Path(scratch.name)
        (self.directory / "config.json").write_text("{}")
        self.reaper = tre_reaper.Reaper(
            "tre", {"alice"}, mock.AsyncMock(), [self.directory], tre_reaper.directory_digest(self.directory)
        )

    @staticmethod
    def pod(name, username, phase="Running"):
        annotations = {"hub.jupyter.org/username": username} if username else None
        return Record(metadata=Record(name=name, annotations=annotations), status=Record(phase=phase))

    async def test_sessions_are_reaped_when_the_time_limit_cannot_be_checked(self):
        api = mock.AsyncMock()
        api.list_namespaced_pod.return_value = Record(items=[])
        self.reaper.broker.cancel_overdue.side_effect = RuntimeError("pg_read_all_stats is missing")
        with self.assertLogs("JupyterHub.tre", logging.ERROR) as logs:
            await self.reaper.run_once(api)
        self.assertIn("TRE statements not checked for the time limit", logs.output[0])
        self.reaper.broker.reap.assert_awaited_once()

    async def test_each_pass_checks_the_time_limit(self):
        api = mock.AsyncMock()
        api.list_namespaced_pod.return_value = Record(items=[])
        await self.reaper.run_once(api)
        self.reaper.broker.cancel_overdue.assert_awaited_once_with()
        self.reaper.broker.release_queue.assert_awaited_once_with()

    async def test_the_time_limit_holds_when_the_files_cannot_be_listed(self):
        """As with a database from before the hub could list them."""
        api = mock.AsyncMock()
        api.list_namespaced_pod.return_value = Record(items=[])
        self.reaper.broker.end_cursors.side_effect = RuntimeError("permission denied for function pg_ls_tmpdir")
        with self.assertLogs("JupyterHub.tre", logging.ERROR) as logs:
            await self.reaper.run_once(api)
        self.assertIn("TRE files of cursors not checked", logs.output[0])
        self.reaper.broker.cancel_overdue.assert_awaited_once_with()
        self.reaper.broker.reap.assert_awaited_once()

    async def test_sessions_are_reaped_when_the_queue_cannot_be_released(self):
        """As while its volume is full."""
        api = mock.AsyncMock()
        api.list_namespaced_pod.return_value = Record(items=[])
        self.reaper.broker.release_queue.side_effect = RuntimeError("No space left on device")
        with self.assertLogs("JupyterHub.tre", logging.ERROR) as logs:
            await self.reaper.run_once(api)
        self.assertIn("TRE notification queue not released", logs.output[0])
        self.reaper.broker.reap.assert_awaited_once()

    async def test_pods_of_unlisted_users_are_deleted(self):
        pod, api = self.pod, mock.AsyncMock()
        api.list_namespaced_pod.return_value = Record(
            items=[pod("a", "alice"), pod("b", "bob", "Failed"), pod("m", "mallory"), pod("unknown", None)]
        )
        self.reaper.allowed_users = {"alice", "bob"}
        with self.assertLogs("JupyterHub.tre", logging.WARNING):
            await self.reaper.run_once(api)
            [list_roles] = self.reaper.broker.reap.await_args.args
            roles = await list_roles()
        self.assertEqual([c.args[0] for c in api.delete_namespaced_pod.await_args_list], ["m", "unknown"])
        # bob's pod has ended, so nothing uses his role any more.
        self.assertEqual(roles, {tre_db.role_prefix("alice")})

    async def test_a_pod_that_cannot_be_deleted_shields_nothing(self):
        """Neither another pod nor any database role, its own included."""
        users = ["stuck", "gone", "unreachable", "mallory"]
        pods = {user: self.pod(user, user) for user in ("alice", *users)}
        errors = {"stuck": ApiException(500), "gone": ApiException(404), "unreachable": asyncio.TimeoutError()}

        async def delete(name, namespace, **options):
            if name in errors:
                raise errors[name]
            del pods[name]

        api = mock.Mock(delete_namespaced_pod=mock.AsyncMock(side_effect=delete))
        api.list_namespaced_pod = mock.AsyncMock(side_effect=lambda *a, **o: Record(items=list(pods.values())))
        self.reaper.broker = tre_db.SessionBroker("h", 1, "tre", None, LIMITS, 3600)
        roles = {user: tre_db.role_prefix(user) + "_0123abcd" for user in ("alice", *users)}
        disabled = fake_database(self, self.reaper.broker, *((role, True, False) for role in roles.values()))
        with self.assertLogs("JupyterHub.tre") as logs:
            await self.reaper.run_once(api)
        self.assertEqual(disabled, [roles[user] for user in users])
        self.assertEqual({c.args[0] for c in api.delete_namespaced_pod.await_args_list}, set(users))
        for user in users:
            [line] = [m.splitlines()[0] for m in logs.output if f"pod={user}" in m]
            self.assertEqual("not stopped, retrying" in line, user in ("stuck", "unreachable"), line)

        # The next pass tries again.
        del errors["stuck"]
        with self.assertLogs("JupyterHub.tre"):
            await self.reaper.run_once(api)
        self.assertNotIn("stuck", pods)

    async def test_hanging_deletions_do_not_add_up(self):
        """The database's turn comes after one time limit, not after one for each pod."""
        waiting, all_waiting = set(), asyncio.Event()

        async def delete(name, namespace, **options):
            self.assertEqual(options["_request_timeout"], tre_reaper.API_TIMEOUT)
            waiting.add(name)
            if len(waiting) == 3:
                all_waiting.set()
            await all_waiting.wait()
            raise asyncio.TimeoutError

        api = mock.Mock(delete_namespaced_pod=delete)
        api.list_namespaced_pod = mock.AsyncMock(return_value=Record(items=[self.pod(n, n) for n in "xyz"]))
        with self.assertLogs("JupyterHub.tre"):
            self.assertEqual(await asyncio.wait_for(self.reaper.stop_unlisted_sessions(api), 5), set())

    async def test_only_pods_that_ran_at_the_time_are_replaced(self):
        seen = datetime.datetime(2026, 1, 1, 12, 0, 30, 500000, tzinfo=datetime.timezone.utc)

        def pod(name, second, ending=None):
            return Record(metadata=Record(
                name=name, creation_timestamp=seen.replace(second=second, microsecond=0), deletion_timestamp=ending,
            ))  # fmt: skip

        api = mock.AsyncMock()
        api.list_namespaced_pod.return_value = Record(
            items=[pod("gone", 28), pod("old", 29), pod("ending", 1, ending=seen), pod("same-second", 30), pod("new", 31)]
        )
        api.delete_namespaced_pod.side_effect = [ApiException(404), None]
        with mock.patch.object(tre_reaper, "load_config"), \
                mock.patch.object(tre_reaper, "shared_client", return_value=api):  # fmt: skip
            await tre_reaper.replace_pods("tre", "app=x", seen)
        self.assertEqual([c.args[0] for c in api.delete_namespaced_pod.await_args_list], ["gone", "old"])

    async def test_a_hanging_database_does_not_delay_a_removal(self):
        async def hang(list_roles):
            await asyncio.Event().wait()

        self.reaper.broker.reap = hang
        with mock.patch.object(tre_reaper, "load_config"), mock.patch.object(tre_reaper, "shared_client"), \
                mock.patch.object(tre_reaper, "WATCH_SECONDS", 0.01), mock.patch.object(tre_reaper.os, "kill") as kill, \
                self.assertLogs("JupyterHub.tre", logging.WARNING):  # fmt: skip
            loops = [asyncio.create_task(work) for work in (self.reaper.reap_forever(), self.reaper.watch_forever())]
            await asyncio.sleep(0.03)
            kill.assert_not_called()
            (self.directory / "config.json").write_text('{"allowedUsers": []}')
            await asyncio.sleep(0.1)
            kill.assert_called_with(tre_reaper.os.getpid(), signal.SIGTERM)
            for loop in loops:
                loop.cancel()

    def test_the_hub_restarts_when_a_mounted_file_changes(self):
        with mock.patch.object(tre_reaper.os, "kill") as kill:
            self.reaper.restart_on_new_config()
            kill.assert_not_called()
            (self.directory / "config.json").write_text('{"allowedUsers": []}')
            with self.assertLogs("JupyterHub.tre", logging.WARNING):
                self.reaper.restart_on_new_config()
            kill.assert_called_once_with(tre_reaper.os.getpid(), signal.SIGTERM)

    def mount(self, files):
        """Mount `files` as the kubelet does: a new directory, then one rename of the symlink to it."""
        version = pathlib.Path(tempfile.mkdtemp(prefix="..", dir=self.directory))
        for name, text in files.items():
            (version / name).write_text(text)
            if not (self.directory / name).is_symlink():
                (self.directory / name).unlink(missing_ok=True)
                (self.directory / name).symlink_to(f"..data/{name}")
        (self.directory / "..data_tmp").symlink_to(version.name)
        (self.directory / "..data_tmp").replace(self.directory / "..data")

    def test_the_hub_restarts_when_any_file_of_its_config_map_changes(self):
        """Its code too. The chart cannot put a checksum of it on the pod, so nothing else restarts the hub."""
        for airlock in ({}, {"airlock": AIRLOCK}):
            files = next(
                m["data"] for m in render(VALID_VALUES | airlock)
                if (m["kind"], m["metadata"]["name"]) == ("ConfigMap", "tre-hub")
            )  # fmt: skip
            self.assertLessEqual({"config.json", "tre_hub.py", "tre_spawner.py", "tre_db.py", "tre_reaper.py"}, set(files))
            self.mount(files)
            self.reaper.loaded_digest = tre_reaper.directory_digest(self.directory)
            for name in files:
                with self.subTest(name, airlock=bool(airlock)), mock.patch.object(tre_reaper.os, "kill") as kill:
                    self.mount(files)
                    self.reaper.restart_on_new_config()
                    kill.assert_not_called()
                    self.mount(files | {name: files[name] + "\n"})
                    with self.assertLogs("JupyterHub.tre", logging.WARNING):
                        self.reaper.restart_on_new_config()
                    kill.assert_called_once_with(tre_reaper.os.getpid(), signal.SIGTERM)

    async def test_files_that_cannot_be_read_restart_nothing(self):
        broken = mock.patch.object(pathlib.Path, "read_bytes", side_effect=OSError("Input/output error"))
        with mock.patch.object(tre_reaper, "WATCH_SECONDS", 0.01), mock.patch.object(tre_reaper.os, "kill") as kill, \
                self.assertLogs("JupyterHub.tre", logging.WARNING) as logs:  # fmt: skip
            watcher = asyncio.create_task(self.reaper.watch_forever())
            with broken:
                await asyncio.sleep(0.05)
            await asyncio.sleep(0.05)
            kill.assert_not_called()
            self.assertIn("TRE configuration cannot be read, retrying", logs.output[0])
            # It still watches.
            (self.directory / "config.json").write_text('{"allowedUsers": []}')
            await asyncio.sleep(0.05)
            kill.assert_called_with(tre_reaper.os.getpid(), signal.SIGTERM)
            watcher.cancel()


class Config(dict):
    """Enough of a traitlets Config: sections appear on first use."""

    __setattr__ = dict.__setitem__

    def __missing__(self, name):
        self[name] = Config()
        return self[name]

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return self[name]


UPSTREAM = "/usr/local/etc/jupyterhub"


def load_rendered_config(c, root, script):
    """Run the hub's rendered jupyterhub_config.py, which runs configure() from its extraConfig."""
    config_map = MANIFESTS["ConfigMap", "hub"]["data"]
    secret = {k: base64.b64decode(v).decode() for k, v in MANIFESTS["Secret", "hub"]["data"].items()}
    for directory, files in (("config", config_map), ("secret", secret)):
        (root / directory).mkdir()
        for name, text in files.items():
            (root / directory / name).write_text(text)
    source, z2jh_source = (config_map[f].replace(UPSTREAM, str(root)) for f in ("jupyterhub_config.py", "z2jh.py"))
    z2jh = types.ModuleType("z2jh")
    exec(z2jh_source, z2jh.__dict__)
    stubs = {
        "z2jh": z2jh,
        "tre_hub": Record(configure=lambda c, **options: script.configure(c, root=root, **options)),
        "jupyterhub": types.ModuleType("jupyterhub"),
        "jupyterhub.utils": Record(url_path_join=lambda *parts: "/".join(p.strip("/") for p in parts)),
        "kubernetes_asyncio": Record(client=None),
        "tornado": types.ModuleType("tornado"),
        "tornado.httpclient": Record(AsyncHTTPClient=mock.Mock()),
    }
    with mock.patch.dict(sys.modules, stubs), mock.patch.object(sys, "path", list(sys.path)), \
            contextlib.redirect_stdout(io.StringIO()):  # fmt: skip
        exec(source, {"get_config": lambda: c, "__file__": str(root / "jupyterhub_config.py")})


class ConfigureTest(unittest.TestCase):
    SECRETS = {
        "cookie-secret": "ab" * 32, "proxy-auth-token": "proxy" * 8, "gate-api-token": "gate" * 8,
        "oauth-client-id": "service-tre", "oauth-client-secret": "oauth" * 4, "postgres-broker-password": "broker" * 6,
    }  # fmt: skip

    def configure(self, settings=SETTINGS, secrets=None, before_the_loops=lambda root: None, script=tre_hub, base=tre_hub):
        """The hub's complete configuration, upstream's part included."""
        c = Config()
        environment = {"HUB_SERVICE_HOST": "192.0.2.9", "HUB_SERVICE_PORT": "8081",
                       "PROXY_API_SERVICE_PORT": "8001", "POD_NAMESPACE": "tre"}

        async def run(root):
            load_rendered_config(c, root, script)
            before_the_loops(root)
            for task in base._background_tasks:
                task.cancel()
            base._background_tasks.clear()

        with tempfile.TemporaryDirectory() as scratch, mock.patch.dict("os.environ", environment):
            root = pathlib.Path(scratch)
            (root / "hub").mkdir()
            (root / "secrets").mkdir()
            (root / "hub/config.json").write_text(json.dumps(settings))
            for name, value in (secrets or self.SECRETS).items():
                (root / "secrets" / name).write_text(value)
            asyncio.run(run(root))
            self.assertEqual(c.JupyterHub.template_paths, [str(root / "hub")])
            # Compare settings across runs independently of the temporary directory.
            c.JupyterHub.template_paths = ["hub"]
        return c

    def test_access(self):
        c = self.configure()
        self.assertIs(c.Authenticator.allow_all, False)
        self.assertIs(c.Authenticator.allow_existing_users, False)
        self.assertIs(c.Authenticator.delete_invalid_users, True)
        self.assertEqual(c.Authenticator.allowed_users, set(VALID_VALUES["allowedUsers"]))
        self.assertEqual(c.Authenticator.admin_users, set())
        self.assertIs(c.Authenticator.enable_auth_state, False)
        self.assertIs(c.JupyterHub.authenticator_class, tre_hub.TREAuthenticator)
        self.assertEqual(c.GenericOAuthenticator.oauth_callback_url, "https://tre.example.org/hub/oauth_callback")

    def test_browser_settings_preserve_upstream_defaults(self):
        for configure in (self.configure, self.with_the_airlock):
            with self.subTest(configure=configure.__name__):
                settings = configure().JupyterHub.tornado_settings
                self.assertEqual(settings["slow_spawn_timeout"], 0)
                self.assertEqual(settings["xsrf_cookie_kwargs"], {"secure": True, "samesite": "Lax"})
                self.assertEqual(settings["headers"], {
                    "Cache-Control": "no-store",
                    "Referrer-Policy": "same-origin",
                    "X-Content-Type-Options": "nosniff",
                })

    def test_researchers_hold_four_kinds_of_scope(self):
        c = self.configure()
        self.assertEqual(
            c.JupyterHub.load_roles,
            [
                # Upstream's culler ends idle and old sessions.
                {"name": "jupyterhub-idle-culler", "services": ["jupyterhub-idle-culler"], "scopes": [
                    "list:users", "read:users:activity", "read:servers", "delete:servers",
                ]},
                {"name": "user", "scopes": [
                    "read:users:name!user", "read:users:groups!user", "servers!user", "access:servers!user",
                    "access:services!service=tre-gate",
                ]},
            ],
        )  # fmt: skip

    def test_the_gate_and_the_culler_are_the_only_services(self):
        c = self.configure()
        culler, *others = c.JupyterHub.services
        # The times are those of values.yaml.
        self.assertEqual(culler, {"name": "jupyterhub-idle-culler", "command": [
            "python3", "-m", "jupyterhub_idle_culler", "--url=http://localhost:8081/hub/api",
            "--timeout=10800", "--cull-every=300", "--concurrency=10", "--max-age=43200",
        ]})  # fmt: skip
        self.assertEqual(
            others,
            [{
                "name": "tre-gate", "api_token": "gate" * 8, "oauth_client_id": "service-tre-gate",
                "oauth_redirect_uri": "https://tre.example.org/services/tre-gate/oauth_callback",
                "oauth_client_allowed_scopes": ["access:servers!user"], "oauth_no_confirm": True,
            }],
        )  # fmt: skip

    def test_mounted_secrets_replace_the_public_placeholders(self):
        c = self.configure()
        self.assertEqual(c.JupyterHub.cookie_secret, bytes.fromhex("ab" * 32))
        self.assertEqual(c.ConfigurableHTTPProxy.auth_token, "proxy" * 8)
        self.assertEqual(c.GenericOAuthenticator.client_secret, "oauth" * 4)
        self.assertEqual(c.JupyterHub.hub_connect_url, "http://192.0.2.9:8081")

    def test_workspaces_are_encrypted_kept_and_protected(self):
        spawner = self.configure().KubeSpawner
        self.assertEqual(spawner.storage_class, "encrypted")
        self.assertIs(spawner.delete_pvc, False)
        self.assertEqual(
            spawner.storage_extra_annotations, {"argocd.argoproj.io/sync-options": "Prune=false,Delete=false"}
        )

    def test_no_change_of_the_list_is_missed_while_the_hub_starts(self):
        """The kubelet may replace the files at any moment. A removed user must not stay."""
        def remove_alice(directory):
            settings = SETTINGS | {"allowedUsers": ["bob"]}
            (directory / "hub/config.json").write_text(json.dumps(settings))

        # Right after the list was read: the hub does not start with a stale one.
        read_text = pathlib.Path.read_text

        def read_and_change(path, **options):
            text = read_text(path, **options)
            if path.name == "config.json":
                remove_alice(path.parent.parent)
            return text

        with mock.patch.object(pathlib.Path, "read_text", read_and_change), \
                self.assertRaisesRegex(RuntimeError, "changed while the hub read it"):  # fmt: skip
            self.configure()

        # After the last read, before the watcher's first look: the watcher sees it.
        reapers, reaper_class = [], tre_hub.Reaper

        def change_then_build(**arguments):
            remove_alice(arguments["watched_directories"][0].parent)
            reapers.append(reaper_class(**arguments))
            return reapers[0]

        def look(root):
            with mock.patch.object(tre_reaper.os, "kill") as kill, self.assertLogs("JupyterHub.tre"):
                reapers[0].restart_on_new_config()
                kill.assert_called_once_with(tre_reaper.os.getpid(), signal.SIGTERM)

        with mock.patch.object(tre_hub, "Reaper", change_then_build):
            self.configure(before_the_loops=look)
        self.assertIn(VALID_VALUES["allowedUsers"][0], reapers[0].allowed_users)

    def test_it_refuses_an_empty_list(self):
        with self.assertRaisesRegex(RuntimeError, "allowedUsers is empty"):
            self.configure(SETTINGS | {"allowedUsers": []})

    def test_it_names_every_unusable_key_of_an_existing_secret(self):
        for name, value in self.SECRETS.items():
            for bad in ("", " \n", value + "\n") + (() if name == "oauth-client-id" else ("short",)):
                with self.subTest(secret=name, bad=bad), self.assertRaisesRegex(RuntimeError, name) as caught:
                    self.configure(secrets=self.SECRETS | {name: bad})
                self.assertNotIn(value, str(caught.exception))
        with self.assertRaisesRegex(RuntimeError, "cookie-secret, proxy-auth-token, gate-api-token"):
            self.configure(secrets={"oauth-client-id": "service-tre"})

    def with_the_airlock(self, secrets=None):
        settings = SETTINGS | {"airlock": {"domain": AIRLOCK["domain"]}}
        secrets = self.SECRETS | {"airlock-api-token": "page" * 8} if secrets is None else secrets
        return self.configure(settings, secrets, script=tre_hub_airlock, base=tre_hub_base)

    def test_what_the_airlock_adds(self):
        """A second service and one more scope of the researchers, and nothing else."""
        c, before = self.with_the_airlock(), self.configure()
        *services, page = c.JupyterHub.services
        self.assertEqual(services, before.JupyterHub.services)
        # Without a scope of its own, a token has name, groups and the access to this service.
        self.assertEqual(page, {
            "name": "tre-airlock", "api_token": "page" * 8, "oauth_client_id": "service-tre-airlock", "oauth_redirect_uri": "https://tre-airlock.example.org/oauth_callback",
            "oauth_client_allowed_scopes": [], "oauth_no_confirm": True,
        })  # fmt: skip
        [culler, user], [same, researchers] = c.JupyterHub.load_roles, before.JupyterHub.load_roles
        self.assertEqual((culler, user), (same, researchers | {"scopes": [*researchers["scopes"], "access:services!service=tre-airlock"]}))
        c.JupyterHub.services = c.JupyterHub.load_roles = before.JupyterHub.services = before.JupyterHub.load_roles = None
        # They come from two copies of one file.
        for section, name in (("JupyterHub", "proxy_class"), ("JupyterHub", "authenticator_class")):
            self.assertEqual(c[section].pop(name).__name__, before[section].pop(name).__name__)
        self.assertEqual(c, before)

    def test_the_hub_needs_the_token_of_the_page(self):
        with self.assertRaisesRegex(RuntimeError, "Secret tre-secrets that are missing.*: airlock-api-token"):
            self.with_the_airlock(self.SECRETS)
        for bad in ("", "x" * 31, "x" * 40 + "\n"):
            with self.assertRaisesRegex(RuntimeError, "airlock-api-token"):
                self.with_the_airlock(self.SECRETS | {"airlock-api-token": bad})

    def test_the_hub_uses_the_token_and_the_host_that_it_checked(self):
        """The kubelet may replace the files at any moment. What the hub did not check it must not use, and it reads neither of them again."""
        reads, read_text = collections.Counter(), pathlib.Path.read_text

        def read_and_count(path, **options):
            reads[path.name] += 1
            return read_text(path, **options)

        class Changed(tre_hub_base.SessionBroker):
            """The hub makes this one after its checks."""

            def __init__(self, password_file, **options):
                super().__init__(password_file=password_file, **options)
                (password_file.parent / "airlock-api-token").write_text("too-short")
                (password_file.parent.parent / "hub/config.json").write_text(json.dumps(SETTINGS | {"airlock": {"domain": "other.example.org"}}))

        with mock.patch.object(tre_hub_base, "SessionBroker", Changed), mock.patch.object(pathlib.Path, "read_text", read_and_count):
            page = self.with_the_airlock().JupyterHub.services[-1]
        self.assertEqual((page["api_token"], page["oauth_redirect_uri"]), ("page" * 8, f"https://{AIRLOCK['domain']}/oauth_callback"))
        self.assertEqual((reads["airlock-api-token"], reads["config.json"]), (1, 1))

    def test_a_proxy_with_an_old_token_is_replaced(self):
        self.assertIs(self.configure().JupyterHub.proxy_class, tre_hub.TREProxy)
        proxy = tre_hub.TREProxy()
        for code, replaced in ((200, False), (403, True), (404, False)):
            proxy.code = code
            with self.subTest(code=code), mock.patch.object(tre_hub, "replace_pods") as replace_pods, \
                    mock.patch.dict("os.environ", {"POD_NAMESPACE": "tre"}):  # fmt: skip
                if code == 200:
                    asyncio.run(proxy.get_all_routes())
                else:
                    with self.assertRaises(HTTPClientError):
                        asyncio.run(proxy.get_all_routes())
                self.assertEqual(replace_pods.await_count, int(replaced))
                if replaced:
                    replace_pods.assert_awaited_once_with("tre", "app=jupyterhub,component=proxy", mock.ANY)
                    age = datetime.datetime.now(datetime.timezone.utc) - replace_pods.await_args.args[2]
                    self.assertLess(age.total_seconds(), 5)

    def test_an_account_that_is_no_longer_listed_is_invalid(self):
        authenticator = tre_hub.TREAuthenticator()
        authenticator.allowed_users = {"alice"}
        authenticator.add_user(Record(name="alice"))
        self.assertEqual(authenticator.added, "alice")
        with self.assertRaises(ValueError):
            authenticator.add_user(Record(name="mallory"))


if __name__ == "__main__":
    unittest.main()

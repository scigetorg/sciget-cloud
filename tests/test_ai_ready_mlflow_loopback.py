#!/usr/bin/env python3
"""Unit tests for AI Ready MLflow public-to-loopback URL rewriting."""

import importlib
from importlib.abc import Loader, MetaPathFinder
from importlib.machinery import ModuleSpec
import os
from pathlib import Path
import sys
import types
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "images/ai-ready"))
import ai_ready_mlflow_loopback as loopback


class RewriteMlflowUrlTests(unittest.TestCase):
    PUBLIC = "https://play.example.org/user/alice.researcher@example.org/mlflow"
    LOCAL = "http://127.0.0.1:5000/user/alice.researcher@example.org/mlflow"

    def test_rewrites_exact_public_prefix_and_subpaths(self) -> None:
        self.assertEqual(
            loopback.rewrite_mlflow_url(self.PUBLIC, self.PUBLIC, self.LOCAL),
            self.LOCAL,
        )
        self.assertEqual(
            loopback.rewrite_mlflow_url(
                f"{self.PUBLIC}/api/2.0/mlflow/runs/create?foo=bar",
                self.PUBLIC,
                self.LOCAL,
            ),
            f"{self.LOCAL}/api/2.0/mlflow/runs/create?foo=bar",
        )

    def test_rewrites_percent_encoded_email_username(self) -> None:
        encoded = "https://play.example.org/user/alice.researcher%40example.org/mlflow/api/2.0/mlflow/experiments/get"
        self.assertEqual(
            loopback.rewrite_mlflow_url(encoded, self.PUBLIC, self.LOCAL),
            "http://127.0.0.1:5000/user/alice.researcher%40example.org/mlflow/api/2.0/mlflow/experiments/get",
        )

    def test_handles_explicit_default_port(self) -> None:
        url = "https://play.example.org:443/user/alice.researcher@example.org/mlflow/api/2.0/mlflow/runs/search"
        self.assertEqual(
            loopback.rewrite_mlflow_url(url, self.PUBLIC, self.LOCAL),
            "http://127.0.0.1:5000/user/alice.researcher@example.org/mlflow/api/2.0/mlflow/runs/search",
        )

    def test_leaves_other_paths_and_hosts_unchanged(self) -> None:
        other_paths = [
            "https://play.example.org/user/alice.researcher@example.org/mlflow-other/api",
            "https://play.example.org/user/alice.researcher@example.org/airflow/api/v2/dags",
            "https://play.example.org/hub/api",
            "http://play.example.org/user/alice.researcher@example.org/mlflow/api",
            "https://other.example.org/user/alice.researcher@example.org/mlflow/api",
        ]
        for url in other_paths:
            self.assertEqual(
                loopback.rewrite_mlflow_url(url, self.PUBLIC, self.LOCAL),
                url,
                msg=url,
            )

        url = f"{self.PUBLIC}/api/2.0/mlflow/experiments/list"
        self.assertEqual(loopback.rewrite_mlflow_url(url, "", self.LOCAL), url)
        self.assertEqual(loopback.rewrite_mlflow_url(url, self.PUBLIC, ""), url)
        self.assertEqual(
            loopback.rewrite_mlflow_url(
                "https://play.example.org/anything",
                "https://play.example.org/",
                self.LOCAL,
            ),
            "https://play.example.org/anything",
        )

    def test_rejects_path_traversal_and_non_loopback_targets(self) -> None:
        for bad_url in (
            f"{self.PUBLIC}/../../hub/api",
            f"{self.PUBLIC}/%2e%2e/%2e%2e/hub/api",
            f"{self.PUBLIC}/api\\evil",
            f"{self.PUBLIC}/api%5cevil",
            "https://play.example.org:notaport/user/alice/mlflow",
        ):
            with self.subTest(url=bad_url):
                self.assertEqual(
                    loopback.rewrite_mlflow_url(bad_url, self.PUBLIC, self.LOCAL),
                    bad_url,
                )
        url = f"{self.PUBLIC}/api/2.0/mlflow/runs/search"
        self.assertEqual(
            loopback.rewrite_mlflow_url(url, self.PUBLIC, "http://evil.example.org:5000"),
            url,
        )


class _FakePreparedRequest:
    def __init__(self, url: str) -> None:
        self.url = url

    def copy(self) -> "_FakePreparedRequest":
        return _FakePreparedRequest(self.url)


class _FakeRequestsFinder(MetaPathFinder):
    """In-memory finder providing isolated requests / requests.sessions modules."""

    def __init__(self, sent_calls: list[tuple[_FakePreparedRequest, dict]]) -> None:
        self._sent_calls = sent_calls

    def find_spec(self, fullname, path, target=None):
        if fullname == "requests":
            return ModuleSpec("requests", _FakePackageLoader(), is_package=True)
        if fullname == "requests.sessions":
            return ModuleSpec("requests.sessions", _FakeSessionsLoader(self._sent_calls))
        return None


class _FakePackageLoader(Loader):
    def create_module(self, spec):
        mod = types.ModuleType(spec.name)
        mod.__path__ = []
        return mod

    def exec_module(self, module):
        pass


class _FakeSessionsLoader(Loader):
    def __init__(self, sent_calls: list[tuple[_FakePreparedRequest, dict]]) -> None:
        self._sent_calls = sent_calls

    def create_module(self, spec):
        return types.ModuleType(spec.name)

    def exec_module(self, module):
        sent_calls = self._sent_calls

        class Session:
            def send(self, request, **kwargs):
                sent_calls.append((request, dict(kwargs)))
                return "ok"

        module.Session = Session


class InstallAndSessionHookTests(unittest.TestCase):
    PUBLIC = "https://play.example.org/user/alice.researcher@example.org/mlflow"
    LOCAL = "http://127.0.0.1:5000/user/alice.researcher@example.org/mlflow"

    def setUp(self) -> None:
        self._orig_installed = loopback._INSTALLED
        self._orig_meta_path = list(sys.meta_path)
        self._orig_modules = {
            name: sys.modules.get(name)
            for name in ("requests", "requests.sessions")
        }
        self._orig_env = {
            k: os.environ.get(k)
            for k in ("MLFLOW_EXTERNAL_URL", "AI_READY_MLFLOW_LOCAL_URI")
        }
        loopback._INSTALLED = False
        for name in ("requests", "requests.sessions"):
            sys.modules.pop(name, None)

    def tearDown(self) -> None:
        loopback._INSTALLED = self._orig_installed
        sys.meta_path[:] = self._orig_meta_path
        for name, mod in self._orig_modules.items():
            if mod is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = mod
        for key, val in self._orig_env.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val

    def test_lazy_import_hook_patches_requests_and_strips_proxies_on_rewrite(self) -> None:
        sent_calls: list[tuple[_FakePreparedRequest, dict]] = []
        fake_finder = _FakeRequestsFinder(sent_calls)
        sys.meta_path.insert(0, fake_finder)
        os.environ["MLFLOW_EXTERNAL_URL"] = self.PUBLIC
        os.environ["AI_READY_MLFLOW_LOCAL_URI"] = self.LOCAL

        loopback.install()
        self.assertIsInstance(sys.meta_path[0], loopback._RequestsImportHook)

        sessions = importlib.import_module("requests.sessions")
        self.assertTrue(getattr(sessions.Session.send, "_ai_ready_mlflow_loopback", False))
        self.assertFalse(
            any(isinstance(f, loopback._RequestsImportHook) for f in sys.meta_path)
        )

        # Matching URL: copies PreparedRequest without mutating caller's object and strips proxies.
        caller_proxies = {"https": "http://proxy.internal:3128"}
        matching_req = _FakePreparedRequest(f"{self.PUBLIC}/api/2.0/mlflow/runs/create")
        sessions.Session().send(matching_req, proxies=caller_proxies, timeout=10)

        self.assertEqual(len(sent_calls), 1)
        sent_req, sent_kwargs = sent_calls[0]
        self.assertIsNot(sent_req, matching_req)
        self.assertEqual(matching_req.url, f"{self.PUBLIC}/api/2.0/mlflow/runs/create")
        self.assertEqual(sent_req.url, f"{self.LOCAL}/api/2.0/mlflow/runs/create")
        self.assertEqual(sent_kwargs["proxies"], {})
        self.assertEqual(sent_kwargs["timeout"], 10)
        self.assertEqual(caller_proxies, {"https": "http://proxy.internal:3128"})

        # Non-matching URL: preserves caller proxies and leaves request untouched.
        other_req = _FakePreparedRequest("https://other.example.org/api/data")
        sessions.Session().send(other_req, proxies=caller_proxies, timeout=5)

        self.assertEqual(len(sent_calls), 2)
        sent_other, other_kwargs = sent_calls[1]
        self.assertIs(sent_other, other_req)
        self.assertEqual(sent_other.url, "https://other.example.org/api/data")
        self.assertEqual(other_kwargs["proxies"], {"https": "http://proxy.internal:3128"})
        self.assertEqual(other_kwargs["timeout"], 5)

    def test_install_patches_already_imported_sessions_and_noop_without_local_uri(self) -> None:
        os.environ.pop("AI_READY_MLFLOW_LOCAL_URI", None)
        loopback.install()
        self.assertFalse(loopback._INSTALLED)
        self.assertFalse(
            any(isinstance(f, loopback._RequestsImportHook) for f in sys.meta_path)
        )

        sent_calls: list[tuple[_FakePreparedRequest, dict]] = []
        fake_mod = types.ModuleType("requests.sessions")

        class Session:
            def send(self, request, **kwargs):
                sent_calls.append((request, dict(kwargs)))
                return "ok"

        fake_mod.Session = Session
        sys.modules["requests.sessions"] = fake_mod
        os.environ["MLFLOW_EXTERNAL_URL"] = self.PUBLIC
        os.environ["AI_READY_MLFLOW_LOCAL_URI"] = self.LOCAL

        loopback.install()
        self.assertTrue(getattr(fake_mod.Session.send, "_ai_ready_mlflow_loopback", False))
        self.assertFalse(
            any(isinstance(f, loopback._RequestsImportHook) for f in sys.meta_path)
        )
        # Re-patching is idempotent (does not double-wrap send).
        patched_send = fake_mod.Session.send
        loopback._patch_requests_sessions(fake_mod)
        self.assertIs(fake_mod.Session.send, patched_send)


if __name__ == "__main__":
    unittest.main()

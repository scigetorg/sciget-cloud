"""Exercise the policy files as the notebook server loads them."""

import ast
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml
from traitlets import Bool, List, Unicode
from traitlets.config import Configurable
from traitlets.config.loader import PyFileConfigLoader


CHART = Path(__file__).resolve().parents[1]


class ServerApp(Configurable):
    extra_services = List(Unicode(), config=True)


@unittest.skipUnless(shutil.which("helm"), "helm binary not available on PATH")
class NotebookPoliciesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rendered = subprocess.check_output([
            "helm", "template", "jupyter", str(CHART),
            "--set", "disableDownloadUI.enabled=true,disableDownloadUI.blockFileRoutes=true,"
            "activityKeepalive.enabled=true",
            "--show-only", "templates/disable-download-ui.yml",
            "--show-only", "templates/activity-keepalive.yml",
        ])
        cls.configs = {
            doc["metadata"]["name"]: doc["data"]["jupyter_server_config.py"]
            for doc in yaml.safe_load_all(rendered)
        }

    def test_repeated_kernel_connections_preserve_one_download_policy(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "path", sys.path.copy()):
            path = Path(tmp) / "jupyter_server_config.py"
            path.write_text(self.configs["jupyter-disable-download-ui"], encoding="utf-8")
            config = PyFileConfigLoader(path.name, path=tmp).load_config()
            server = ServerApp(config=config)
            # Like jupyter-lsp, add a trait at runtime. Traitlets can then
            # visit the ServerApp section twice per child configuration.
            server.add_traits(language_servers=Bool(False))
            for _ in range(8):
                Configurable(parent=server)
                self.assertEqual(config.ServerApp.extra_services, ["sciget_download_policy"])
            self.assertEqual(server.extra_services, ["sciget_download_policy"])

    def test_no_lazy_server_list_mutations_in_mounted_configs(self):
        for name, source in self.configs.items():
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr in ("append", "extend", "insert", "prepend"):
                        self.assertFalse(ast.unparse(node.func.value).startswith("c.ServerApp."),
                                         f"{name}: use a concrete list for {ast.unparse(node.func.value)}")

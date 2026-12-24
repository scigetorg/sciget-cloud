import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.omop import check_groundworkers as gw


CONFIG = """
[connections.omop_cdm]
dialect = "postgresql+psycopg"
host = "postgres.example.org"
port = 5432
user = "omop_reader"
database_name = "omop_cdm"
[databases.cdm_db]
kind = "cdm"
connection = "omop_cdm"
cdm_schema = "cdm"
vocab_schema = "vocab"
[tools.groundworkers]
cdm_db = "cdm_db"
mcp_transport = "stdio"
"""

SERVER = r"""
import json, os, sys, time
mode = sys.argv[1]
assert not set(os.environ).intersection({"API_KEY", "OPENAI_API_KEY", "PGPASSWORD"})
print("sensitive diagnostic", file=sys.stderr, flush=True)
if mode == "timeout":
    time.sleep(1)
if mode == "malformed":
    print("sensitive diagnostic", flush=True)
    sys.exit(1)
for line in sys.stdin:
    req = json.loads(line)
    method = req["method"]
    args = req.get("params")
    if method == "notifications/initialized":
        continue
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "groundworkers"}}
    elif method == "tools/list":
        if not args:
            result = {"tools": [{"name": "system_vocabulary_catalogue",
                                "annotations": {"readOnlyHint": True}}], "nextCursor": "page2"}
        else:
            assert args == {"cursor": "page2"}
            result = {"tools": [{"name": "concept_get", "inputSchema": {"required": ["concept_id"]},
                                "annotations": {"readOnlyHint": mode != "unsafe"}}]}
    elif method == "tools/call":
        if args == {"name": "system_vocabulary_catalogue", "arguments": {}}:
            result = {"structuredContent": {"vocabularies": [{"concept_count": 400},
                      {"concept_count": 44 if mode == "wrong_seed" else 45}]}}
        elif args == {"name": "concept_get", "arguments": {"concept_id": 1112807}}:
            result = {"content": [{"type": "text", "text": sys.argv[2]}]}
        else:
            assert args == {"name": "concept_get", "arguments": {"concept_id": 32020}}
            result = {"isError": True, "structuredContent": {
                "code": "NOT_FOUND" if mode != "backend" else "BACKEND_UNAVAIL"}}
    else:
        raise AssertionError
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}), flush=True)
"""


@unittest.skipUnless(os.name == "posix" and sys.version_info >= (3, 11), "Linux desktop")
class GroundworkersTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name, "omop-config.toml")
        self.path.write_text(CONFIG)
        self.env = {"OMOP_AGENTS_ENABLE": "1", "OMOP_GROUNDWORKERS_TRANSPORT": "stdio",
                    "OMOP_GROUNDWORKERS_VERSION": "0.19.1", "OMOP_AGENT_ASSETS_DIR": tmp.name,
                    "OPENAI_API_KEY": "sensitive diagnostic", "PGPASSWORD": "sensitive diagnostic"}

    def invoke(self, mode="ordinary", row=gw.STARTER_CONCEPT):
        output = io.StringIO()
        with patch.object(os, "geteuid", return_value=1000), contextlib.redirect_stdout(output):
            code = gw.run(self.env, .05 if mode == "timeout" else 4,
                          launcher=(sys.executable, "-I", "-c", SERVER, mode, json.dumps(row)))
        self.assertNotIn("sensitive diagnostic", output.getvalue())
        return code, output.getvalue()

    def test_complete_handshake_including_pagination_and_missing_concept(self):
        code, output = self.invoke()
        self.assertEqual(code, 0, output)
        self.assertIn("32020 is NOT_FOUND", output)

    def test_disabled_pilot_cannot_launch(self):
        self.env["OMOP_AGENTS_ENABLE"] = "0"
        with patch.object(gw.subprocess, "Popen") as popen:
            self.assertEqual(self.invoke()[0], 2)
        popen.assert_not_called()

    def test_config_rejects_providers_embedded_passwords_and_other_roles(self):
        for invalid in [CONFIG + "\n[providers.model]\n", CONFIG.replace("5432", '5432\npassword = "x"'),
                        CONFIG.replace("omop_reader", "omop_etl"), CONFIG.replace('"cdm_db"', '"other"'),
                        CONFIG.replace('stdio', 'sse')]:
            self.path.write_text(invalid)
            with self.assertRaises(gw.Prerequisite):
                gw.check_config(self.path)

    def test_refuses_write_capability_wrong_counts_and_unavailable_backend(self):
        for mode in ("unsafe", "wrong_seed", "backend", "malformed", "timeout"):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(mode)[0], 1)
        self.assertEqual(self.invoke(row=dict(gw.STARTER_CONCEPT, concept_id=99))[0], 1)

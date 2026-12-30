"""Unit tests for ATLAS 3 demo seeder, versioned workshop bootstrap, and longitudinal notebook."""

from __future__ import annotations

import ast
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
SEEDER_PATH = REPO_ROOT / "scripts/omop/seed_atlas_demo.py"
MANIFEST_PATH = REPO_ROOT / "examples/omop-vre/atlas-demo/manifest.json"
WORKSHOP_DIR = REPO_ROOT / "examples/omop-vre/workshop"
BOOTSTRAP_PATH = WORKSHOP_DIR / "bootstrap.py"
LONGITUDINAL_NB = WORKSHOP_DIR / "Longitudinal exercises.ipynb"
LONGITUDINAL_SQL = REPO_ROOT / "scripts/omop/training_longitudinal_exercises.sql"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


seeder = _load_module("seed_atlas_demo", SEEDER_PATH)
bootstrap = _load_module("workshop_bootstrap", BOOTSTRAP_PATH)


class FakeWebApiState:
    """In-memory fake OHDSI WebAPI 3.0.2 server backing HTTP tests."""

    def __init__(self, expected_token: str = "test-jwt-token") -> None:
        self.expected_token = expected_token
        self.login = "github:demo-admin"
        self.sources: list[dict] = [
            {
                "sourceId": 1,
                "sourceKey": "OMOP_CDM_V55",
                "sourceName": "OMOP CDM v5.5 (Synthetic Training)",
                "daimons": [
                    {"daimonType": "CDM", "tableQualifier": "cdm", "priority": 0},
                    {"daimonType": "Vocabulary", "tableQualifier": "vocab", "priority": 1},
                    {"daimonType": "Results", "tableQualifier": "results", "priority": 1},
                    {"daimonType": "Temp", "tableQualifier": "scratch", "priority": 0},
                ],
            }
        ]
        self.roles: list[dict] = [
            {"id": 1, "name": "public", "systemRole": True},
            {"id": 2, "name": "admin", "systemRole": True},
            {"id": 15, "name": "Read-restricted", "systemRole": True},
            {"id": 42, "name": "omop-trainees", "systemRole": True},
            {"id": 99, "name": "github:trainee-1", "systemRole": False},
        ]
        self.next_cs_id = 100
        self.next_cohort_id = 200
        self.concept_sets: dict[int, dict] = {}
        self.concept_set_items: dict[int, list[dict]] = {}
        self.cohorts: dict[int, dict] = {}
        # (entityType, entityId) -> set of roleIds with READ
        self.read_grants: dict[tuple[str, int], set[int]] = {}
        # (cohortId, sourceId) -> list of generation info snapshots popped on poll
        self.generation_queues: dict[tuple[int, int], list[dict]] = {}
        self.generation_current: dict[tuple[int, int], dict] = {}
        self.generation_start_counter = 1000
        self.person_counts_by_name: dict[str, int] = {
            "[Demo] First recorded aspirin 81 mg tablet (no washout)": 1927,
            "[Demo] First recorded aspirin 81 mg tablet (>= 365d prior obs)": 1473,
            "[Demo] First recorded celecoxib exposure (>= 365d prior obs)": 1800,
            "[Demo] First recorded GI hemorrhage": 479,
        }
        # Fault injection knobs
        self.suggest_status: int | None = None
        self.role_list_status: int | None = None
        self.grant_status: int | None = None
        self.fail_cohort_name: str | None = None
        self.stuck_cohort_name: str | None = None
        self.refuse_delete_cohort_id: int | None = None
        self.canceled_cohorts: list[tuple[int, str]] = []
        self.requests: list[tuple[str, str]] = []


def _start_fake_webapi(state: FakeWebApiState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send(self, code: int, body=None):
            raw = b"" if body is None else json.dumps(body).encode("utf-8")
            self.send_response(code)
            if body is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {state.expected_token}":
                self._send(401, {"error": "unauthorized"})
                return False
            return True

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length == 0:
                return None
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self):  # noqa: N802
            parsed = urlsplit(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            state.requests.append(("GET", path))
            if not self._check_auth():
                return
            if path == "/WebAPI/user/me":
                self._send(200, {"user": {"id": 1, "login": state.login}})
                return
            if path == "/WebAPI/source/sources":
                self._send(200, state.sources)
                return
            if path == "/WebAPI/permission/access/suggest":
                if state.suggest_status is not None:
                    self._send(state.suggest_status, {"message": "injected"})
                    return
                q = (qs.get("roleSearch") or [""])[0].lower()
                matches = [r for r in state.roles if q in r["name"].lower()]
                self._send(200, matches)
                return
            if path == "/WebAPI/role":
                if state.role_list_status is not None:
                    self._send(state.role_list_status, {"message": "injected"})
                    return
                inc = (qs.get("includePersonalRoles") or ["true"])[0].lower() == "true"
                roles = [r for r in state.roles if inc or r.get("systemRole", True)]
                self._send(200, roles)
                return
            if path.startswith("/WebAPI/permission/access/"):
                parts = path.strip("/").split("/")
                # WebAPI/permission/access/{entityType}/{entityId}/READ
                if len(parts) == 6 and parts[5] == "READ":
                    etype, eid = parts[3], int(parts[4])
                    rids = state.read_grants.get((etype, eid), set())
                    self._send(200, [r for r in state.roles if r["id"] in rids])
                    return
            if path == "/WebAPI/conceptset":
                self._send(200, list(state.concept_sets.values()))
                return
            if path.startswith("/WebAPI/conceptset/"):
                parts = path.strip("/").split("/")
                cid = int(parts[2])
                if len(parts) == 3:
                    if cid not in state.concept_sets:
                        self._send(404, {"message": "not found"})
                    else:
                        self._send(200, state.concept_sets[cid])
                    return
                if len(parts) == 4 and parts[3] == "items":
                    if cid not in state.concept_sets:
                        self._send(404, {"message": "not found"})
                    else:
                        self._send(200, state.concept_set_items.get(cid, []))
                    return
            if path == "/WebAPI/cohortdefinition":
                rows = [
                    {k: v for k, v in c.items() if k != "expression"}
                    for c in state.cohorts.values()
                ]
                self._send(200, rows)
                return
            if path.startswith("/WebAPI/cohortdefinition/"):
                parts = path.strip("/").split("/")
                cid = int(parts[2])
                if len(parts) == 3:
                    if cid not in state.cohorts:
                        self._send(404, {"message": "not found"})
                    else:
                        doc = dict(state.cohorts[cid])
                        doc["expression"] = json.dumps(doc["expression"])
                        self._send(200, doc)
                    return
                if len(parts) == 4 and parts[3] == "info":
                    if cid not in state.cohorts:
                        self._send(404, {"message": "not found"})
                        return
                    out = []
                    for (qcid, qsid), queue in list(state.generation_queues.items()):
                        if qcid == cid and queue:
                            state.generation_current[(qcid, qsid)] = queue.pop(0)
                    for (gcid, gsid), info in state.generation_current.items():
                        if gcid == cid:
                            out.append(info)
                    self._send(200, out)
                    return
                if len(parts) == 5 and parts[3] == "generate":
                    skey = parts[4]
                    src = next((s for s in state.sources if s["sourceKey"] == skey), None)
                    if src is None or cid not in state.cohorts:
                        self._send(404, {"message": "not found"})
                        return
                    sid = int(src["sourceId"])
                    cname = state.cohorts[cid]["name"]
                    state.generation_start_counter += 1
                    st = state.generation_start_counter
                    if state.stuck_cohort_name == cname:
                        state.generation_queues[(cid, sid)] = [
                            {
                                "id": {"cohortDefinitionId": cid, "sourceId": sid},
                                "status": "RUNNING",
                                "isValid": False,
                                "isCanceled": False,
                                "startTime": st,
                            }
                        ]
                    elif state.fail_cohort_name == cname:
                        state.generation_queues[(cid, sid)] = [
                            {
                                "id": {"cohortDefinitionId": cid, "sourceId": sid},
                                "status": "RUNNING",
                                "isValid": False,
                                "isCanceled": False,
                                "startTime": st,
                            },
                            {
                                "id": {"cohortDefinitionId": cid, "sourceId": sid},
                                "status": "FAILED",
                                "isValid": False,
                                "isCanceled": False,
                                "failMessage": "simulated SQL failure",
                                "startTime": st,
                            },
                        ]
                    else:
                        cnt = state.person_counts_by_name.get(cname, 0)
                        state.generation_queues[(cid, sid)] = [
                            {
                                "id": {"cohortDefinitionId": cid, "sourceId": sid},
                                "status": "PENDING",
                                "isValid": False,
                                "isCanceled": False,
                                "startTime": st,
                            },
                            {
                                "id": {"cohortDefinitionId": cid, "sourceId": sid},
                                "status": "RUNNING",
                                "isValid": False,
                                "isCanceled": False,
                                "startTime": st,
                            },
                            {
                                "id": {"cohortDefinitionId": cid, "sourceId": sid},
                                "status": "COMPLETE",
                                "isValid": True,
                                "isCanceled": False,
                                "failMessage": None,
                                "personCount": cnt,
                                "recordCount": cnt,
                                "startTime": st,
                            },
                        ]
                    self._send(200, {"executionId": st, "status": "STARTING"})
                    return
                if len(parts) == 5 and parts[3] == "cancel":
                    state.canceled_cohorts.append((cid, parts[4]))
                    self._send(200, {"canceled": True})
                    return
            self._send(404, {"message": f"unknown GET {path}"})

        def do_POST(self):  # noqa: N802
            path = urlsplit(self.path).path
            state.requests.append(("POST", path))
            if not self._check_auth():
                return
            body = self._read_json()
            if path == "/WebAPI/conceptset":
                cid = state.next_cs_id
                state.next_cs_id += 1
                doc = {"id": cid, "name": body["name"], "description": body.get("description", "")}
                state.concept_sets[cid] = doc
                state.concept_set_items[cid] = []
                self._send(200, doc)
                return
            if path == "/WebAPI/cohortdefinition":
                cid = state.next_cohort_id
                state.next_cohort_id += 1
                doc = {
                    "id": cid,
                    "name": body["name"],
                    "description": body.get("description", ""),
                    "expressionType": body.get("expressionType", "SIMPLE_EXPRESSION"),
                    "expression": body["expression"],
                }
                state.cohorts[cid] = doc
                self._send(200, doc)
                return
            if path.startswith("/WebAPI/permission/access/"):
                parts = path.strip("/").split("/")
                # WebAPI/permission/access/{entityType}/{entityId}/role/{roleId}
                if len(parts) == 7 and parts[5] == "role":
                    if state.grant_status is not None:
                        self._send(state.grant_status, {"message": "injected"})
                        return
                    etype, eid, rid = parts[3], int(parts[4]), int(parts[6])
                    if body.get("accessType") != "READ":
                        self._send(400, {"message": "expected READ"})
                        return
                    state.read_grants.setdefault((etype, eid), set()).add(rid)
                    self._send(204, None)
                    return
            self._send(404, {"message": f"unknown POST {path}"})

        def do_PUT(self):  # noqa: N802
            path = urlsplit(self.path).path
            state.requests.append(("PUT", path))
            if not self._check_auth():
                return
            body = self._read_json()
            if path.startswith("/WebAPI/conceptset/"):
                parts = path.strip("/").split("/")
                cid = int(parts[2])
                if cid not in state.concept_sets:
                    self._send(404, {"message": "not found"})
                    return
                if len(parts) == 3:
                    state.concept_sets[cid].update(
                        {"name": body["name"], "description": body.get("description", "")}
                    )
                    self._send(200, state.concept_sets[cid])
                    return
                if len(parts) == 4 and parts[3] == "items":
                    state.concept_set_items[cid] = [
                        {
                            "id": idx + 1,
                            "conceptSetId": cid,
                            "conceptId": int(item["conceptId"]),
                            "isExcluded": int(item["isExcluded"]),
                            "includeDescendants": int(item["includeDescendants"]),
                            "includeMapped": int(item["includeMapped"]),
                        }
                        for idx, item in enumerate(body)
                    ]
                    self._send(200, True)
                    return
            if path.startswith("/WebAPI/cohortdefinition/"):
                parts = path.strip("/").split("/")
                cid = int(parts[2])
                if len(parts) == 3 and cid in state.cohorts:
                    state.cohorts[cid].update(
                        {
                            "name": body["name"],
                            "description": body.get("description", ""),
                            "expressionType": body.get("expressionType", "SIMPLE_EXPRESSION"),
                            "expression": body["expression"],
                        }
                    )
                    self._send(200, state.cohorts[cid])
                    return
            self._send(404, {"message": f"unknown PUT {path}"})

        def do_DELETE(self):  # noqa: N802
            path = urlsplit(self.path).path
            state.requests.append(("DELETE", path))
            if not self._check_auth():
                return
            if path.startswith("/WebAPI/cohortdefinition/"):
                cid = int(path.strip("/").split("/")[2])
                if cid != state.refuse_delete_cohort_id:
                    state.cohorts.pop(cid, None)
                    for key in [k for k in state.generation_current if k[0] == cid]:
                        state.generation_current.pop(key, None)
                self._send(204, None)
                return
            if path.startswith("/WebAPI/conceptset/"):
                cid = int(path.strip("/").split("/")[2])
                state.concept_sets.pop(cid, None)
                state.concept_set_items.pop(cid, None)
                self._send(204, None)
                return
            self._send(404, {"message": f"unknown DELETE {path}"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


class ManifestContractTests(unittest.TestCase):
    def test_manifest_definitions_and_circe_semantics(self):
        manifest = seeder.load_manifest(MANIFEST_PATH)
        self.assertEqual(manifest.managed_prefix, "[Demo] ")
        self.assertEqual(manifest.dataset, "eunomia-gibleed-5.5")

        cs_concepts = {
            spec.slug: [i["conceptId"] for i in spec.items] for spec in manifest.concept_sets
        }
        self.assertEqual(
            cs_concepts,
            {
                "cs-aspirin-81mg": [19059056],
                "cs-celecoxib": [1118084],
                "cs-diclofenac": [1124300],
                "cs-gi-hemorrhage": [192671],
            },
        )
        for spec in manifest.concept_sets:
            self.assertTrue(spec.name.startswith("[Demo] "))
            for item in spec.items:
                self.assertFalse(item["includeDescendants"])
                self.assertFalse(item["isExcluded"])
                self.assertFalse(item["includeMapped"])

        cohorts_by_slug = {c.slug: c for c in manifest.cohorts}
        self.assertEqual(
            {slug: c.expected_person_count for slug, c in cohorts_by_slug.items()},
            {
                "cohort-first-aspirin-81mg-no-washout": 1927,
                "cohort-first-aspirin-81mg-365d-prior": 1473,
                "cohort-first-celecoxib-365d-prior": 1800,
                "cohort-first-gi-hemorrhage": 479,
            },
        )
        # Verify First:true is applied BEFORE 365-day prior observation washout.
        washout = cohorts_by_slug["cohort-first-aspirin-81mg-365d-prior"]
        prim = washout.expression["PrimaryCriteria"]
        self.assertTrue(prim["CriteriaList"][0]["DrugExposure"]["First"])
        self.assertEqual(prim["ObservationWindow"]["PriorDays"], 365)
        self.assertEqual(prim["ObservationWindow"]["PostDays"], 0)
        for cohort in manifest.cohorts:
            for cs in cohort.expression["ConceptSets"]:
                for item in cs["expression"]["items"]:
                    self.assertFalse(item["includeDescendants"])

    def test_manifest_rejects_include_descendants_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(MANIFEST_PATH.parent, root / "demo")
            cs_path = root / "demo/conceptsets/aspirin-81mg.json"
            doc = json.loads(cs_path.read_text(encoding="utf-8"))
            doc["items"][0]["includeDescendants"] = True
            cs_path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaisesRegex(seeder.SeederError, "includeDescendants=true"):
                seeder.load_manifest(root / "demo/manifest.json")


class AtlasDemoSeederTests(unittest.TestCase):
    def setUp(self):
        self.state = FakeWebApiState()
        self.server, self.base_url = _start_fake_webapi(self.state)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.manifest = seeder.load_manifest(MANIFEST_PATH)

    def _client(self) -> seeder.WebApiClient:
        return seeder.WebApiClient(
            self.base_url,
            self.state.expected_token,
            allow_insecure_http_auth=True,
            timeout=5.0,
        )

    def test_auth_and_origin_guards(self):
        with self.assertRaisesRegex(seeder.SeederError, "plaintext http://"):
            seeder.WebApiClient(self.base_url, "secret-token")
        with self.assertRaisesRegex(ValueError, "embed credentials"):
            seeder.validate_origin("https://user:pass@omop.example.org")
        with self.assertRaisesRegex(seeder.SeederError, "Missing WebAPI bearer token"):
            seeder.WebApiClient("https://omop.example.org", "")

        with tempfile.TemporaryDirectory() as tmp:
            tok_file = Path(tmp) / "tok"
            tok_file.write_text("file-secret-jwt\n", encoding="utf-8")
            self.assertEqual(seeder.load_secret(None, str(tok_file)), "file-secret-jwt")
            bad_file = Path(tmp) / "bad"
            bad_file.write_text("line1\nline2", encoding="utf-8")
            with self.assertRaises(seeder._InvalidCredential) as ctx:
                seeder.load_secret(None, str(bad_file))
            self.assertNotIn("line1", str(ctx.exception))

    def test_plan_only_makes_zero_writes(self):
        client = self._client()
        report = seeder.run_seed(
            client,
            self.manifest,
            share_roles=["Read-restricted"],
            apply=False,
        )
        self.assertEqual(report["mode"], "plan")
        self.assertEqual(report["source_key"], "OMOP_CDM_V55")
        self.assertEqual(report["writes_performed"], 0)
        self.assertEqual(self.state.concept_sets, {})
        self.assertEqual(self.state.cohorts, {})
        self.assertTrue(
            all(m == "GET" for m, _ in self.state.requests),
            f"Plan mode sent non-GET requests: {self.state.requests}",
        )

    def test_source_discovery_ambiguity_fails_closed(self):
        self.state.sources.append(
            {
                "sourceId": 2,
                "sourceKey": "SECOND_CDM",
                "daimons": [{"daimonType": "CDM", "tableQualifier": "cdm"}],
            }
        )
        with self.assertRaisesRegex(seeder.SeederError, "pass --source-key explicitly"):
            seeder.run_seed(self._client(), self.manifest, apply=False)
        # Explicit --source-key succeeds.
        report = seeder.run_seed(
            self._client(), self.manifest, source_key="SECOND_CDM", apply=False
        )
        self.assertEqual(report["source_key"], "SECOND_CDM")
        self.assertEqual(report["source_id"], 2)

    def test_apply_shares_generates_and_rerun_makes_zero_writes(self):
        client1 = self._client()
        report1 = seeder.run_seed(
            client1,
            self.manifest,
            share_roles=["Read-restricted"],
            apply=True,
            poll_interval=0.0,
        )
        self.assertEqual(report1["mode"], "apply")
        self.assertGreater(report1["writes_performed"], 0)
        self.assertEqual(len(self.state.concept_sets), 4)
        self.assertEqual(len(self.state.cohorts), 4)

        # Every seeded concept set and cohort got per-entity READ for role 15 (Read-restricted).
        for csid in self.state.concept_sets:
            self.assertIn(15, self.state.read_grants[("CONCEPT_SET", csid)])
        for cid in self.state.cohorts:
            self.assertIn(15, self.state.read_grants[("COHORT_DEFINITION", cid)])

        # Counts matched expected GiBleed 5.5 numbers.
        cohort_reports = [e for e in report1["entities"] if e["kind"] == "cohort_definition"]
        self.assertEqual(
            {e["slug"]: e["person_count"] for e in cohort_reports},
            {
                "cohort-first-aspirin-81mg-no-washout": 1927,
                "cohort-first-aspirin-81mg-365d-prior": 1473,
                "cohort-first-celecoxib-365d-prior": 1800,
                "cohort-first-gi-hemorrhage": 479,
            },
        )
        self.assertTrue(all(e["count_matched"] is True for e in cohort_reports))

        # Idempotent rerun must perform ZERO writes.
        self.state.requests.clear()
        client2 = self._client()
        report2 = seeder.run_seed(
            client2,
            self.manifest,
            share_roles=["Read-restricted"],
            apply=True,
            poll_interval=0.0,
        )
        self.assertEqual(report2["writes_performed"], 0)
        self.assertTrue(all(e["action"] == "unchanged" for e in report2["entities"]))
        self.assertTrue(all(e["share_action"] == "unchanged" for e in report2["entities"]))
        self.assertTrue(
            all(e["generation_action"] == "unchanged" for e in report2["entities"] if e["kind"] == "cohort_definition")
        )
        self.assertTrue(
            all(m == "GET" and "/generate/" not in p for m, p in self.state.requests),
            f"Rerun unexpectedly wrote: {self.state.requests}",
        )

        # Drift on one concept set's live items triggers an update only for that item.
        first_cs_id = next(iter(self.state.concept_sets))
        self.state.concept_set_items[first_cs_id][0]["includeDescendants"] = 1
        client3 = self._client()
        report3 = seeder.run_seed(
            client3,
            self.manifest,
            share_roles=["Read-restricted"],
            apply=True,
            poll_interval=0.0,
        )
        updated = [e for e in report3["entities"] if e["action"] == "updated"]
        self.assertEqual(len(updated), 1)
        self.assertEqual(self.state.concept_set_items[first_cs_id][0]["includeDescendants"], 0)

    def test_refuses_to_overwrite_colliding_non_managed_entity(self):
        # Plant a user-owned concept set with the same name but no managed marker.
        self.state.concept_sets[50] = {
            "id": 50,
            "name": "[Demo] Aspirin 81 mg Oral Tablet [19059056]",
            "description": "My personal teaching notes",
        }
        client = self._client()
        with self.assertRaisesRegex(seeder.SeederError, "Refusing to overwrite non-managed"):
            seeder.run_seed(client, self.manifest, apply=True, poll_interval=0.0)
        self.assertEqual(client.write_count, 0)
        self.assertEqual(self.state.cohorts, {})

    def test_permission_endpoint_403_and_404_handling(self):
        # 403 on role suggest fails cleanly.
        self.state.suggest_status = 403
        with self.assertRaisesRegex(seeder.SeederError, "HTTP 403"):
            seeder.run_seed(self._client(), self.manifest, share_roles=["Read-restricted"], apply=True)

        # 404 on suggest falls back to GET /WebAPI/role?includePersonalRoles=false.
        self.state.suggest_status = 404
        report = seeder.run_seed(
            self._client(), self.manifest, share_roles=["Read-restricted"], apply=False
        )
        self.assertEqual(report["share_roles"], {"Read-restricted": 15})

        # 404 on both suggest and /role fails cleanly.
        self.state.role_list_status = 404
        with self.assertRaisesRegex(seeder.SeederError, "--no-share"):
            seeder.run_seed(self._client(), self.manifest, share_roles=["Read-restricted"], apply=False)

        # 403 on POST /permission/access/... fails cleanly in --apply.
        self.state.suggest_status = None
        self.state.role_list_status = None
        self.state.grant_status = 403
        with self.assertRaisesRegex(seeder.SeederError, "HTTP 403"):
            seeder.run_seed(
                self._client(),
                self.manifest,
                share_roles=["Read-restricted"],
                apply=True,
                skip_generate=True,
            )

    def test_generation_count_mismatch_failure_and_timeout(self):
        # Mismatch fails in --apply.
        self.state.person_counts_by_name[
            "[Demo] First recorded aspirin 81 mg tablet (>= 365d prior obs)"
        ] = 1837
        with self.assertRaisesRegex(seeder.SeederError, "count mismatch.*1837 != expected 1473"):
            seeder.run_seed(
                self._client(), self.manifest, share_roles=[], apply=True, poll_interval=0.0
            )

        # Explicit --skip-count-check allows completion while recording count_matched=False.
        report = seeder.run_seed(
            self._client(),
            self.manifest,
            share_roles=[],
            apply=True,
            skip_count_check=True,
            poll_interval=0.0,
        )
        washout = next(
            e for e in report["entities"] if e["slug"] == "cohort-first-aspirin-81mg-365d-prior"
        )
        self.assertFalse(washout["count_matched"])

        # Generation FAILED status reports failMessage cleanly.
        self.state.person_counts_by_name[
            "[Demo] First recorded aspirin 81 mg tablet (>= 365d prior obs)"
        ] = 1473
        self.state.fail_cohort_name = "[Demo] First recorded GI hemorrhage"
        with self.assertRaisesRegex(seeder.SeederError, "simulated SQL failure"):
            seeder.run_seed(
                self._client(),
                self.manifest,
                share_roles=[],
                apply=True,
                regenerate=True,
                poll_interval=0.0,
            )

        # Stuck RUNNING job times out cleanly and requests cancellation.
        self.state.fail_cohort_name = None
        self.state.stuck_cohort_name = "[Demo] First recorded GI hemorrhage"
        with self.assertRaisesRegex(seeder.SeederError, "Timed out.*requested cancellation"):
            seeder.run_seed(
                self._client(),
                self.manifest,
                share_roles=[],
                apply=True,
                regenerate=True,
                generate_timeout=0.01,
                poll_interval=0.0,
            )
        self.assertTrue(len(self.state.canceled_cohorts) >= 1)

    def test_delete_removes_only_managed_entities_and_verifies_removal(self):
        seeder.run_seed(
            self._client(), self.manifest, share_roles=["Read-restricted"], apply=True, poll_interval=0.0
        )
        # Add two non-managed entities (one even starts with [Demo] but lacks the marker).
        self.state.cohorts[901] = {
            "id": 901,
            "name": "[Demo] Trainee custom cohort",
            "description": "Created by trainee",
            "expressionType": "SIMPLE_EXPRESSION",
            "expression": {},
        }
        self.state.concept_sets[902] = {
            "id": 902,
            "name": "Trainee private set",
            "description": "Untouched",
        }

        self.state.requests.clear()
        report = seeder.run_delete(self._client(), self.manifest, execute=True, poll_interval=0.0)
        self.assertEqual(report["mode"], "delete")
        self.assertEqual(len(report["deleted_cohort_ids"]), 4)
        self.assertIn("FROM results.cohort WHERE cohort_definition_id IN", report["results_cleanup_verification_sql"])
        # Non-managed entities survive untouched; all managed entities are gone.
        self.assertEqual(list(self.state.cohorts.keys()), [901])
        self.assertEqual(list(self.state.concept_sets.keys()), [902])
        # Cohorts were deleted before concept sets.
        deletes = [p for m, p in self.state.requests if m == "DELETE"]
        first_cs_del = min(i for i, p in enumerate(deletes) if "/conceptset/" in p)
        last_cohort_del = max(i for i, p in enumerate(deletes) if "/cohortdefinition/" in p)
        self.assertLess(last_cohort_del, first_cs_del)

    def test_delete_fails_when_verification_sees_surviving_entity(self):
        seeder.run_seed(
            self._client(), self.manifest, share_roles=[], apply=True, skip_generate=True
        )
        doomed_id = next(iter(self.state.cohorts))
        self.state.refuse_delete_cohort_id = doomed_id
        with self.assertRaisesRegex(seeder.SeederError, "Deletion verification failed"):
            seeder.run_delete(
                self._client(),
                self.manifest,
                execute=True,
                verify_timeout=0.01,
                poll_interval=0.0,
            )

    def test_cli_never_leaks_bearer_token(self):
        secret = "super-secret-jwt-value-99999"
        self.state.expected_token = secret
        proc = subprocess.run(
            [
                sys.executable,
                str(SEEDER_PATH),
                "--base-url",
                self.base_url,
                "--allow-insecure-http-auth",
                "--json",
            ],
            env={**os.environ, "WEBAPI_BEARER_TOKEN": secret},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(secret, proc.stdout)
        self.assertNotIn(secret, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["mode"], "plan")
        self.assertEqual(parsed["writes_performed"], 0)


@unittest.skipIf(os.name == "nt", "POSIX umask and permissions tests")
class WorkshopBootstrapTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.staged = self.root / "shared/workshop-cdm55"
        shutil.copytree(
            WORKSHOP_DIR,
            self.staged,
            ignore=shutil.ignore_patterns("__pycache__", "study-output", "*.duckdb*"),
        )

    def test_atomic_private_copy_and_up_to_date_rerun(self):
        # Plant artifacts that must be skipped during copy.
        (self.staged / "workshop.duckdb").write_text("stale-db", encoding="utf-8")
        (self.staged / "study-output").mkdir()
        (self.staged / "study-output/old.txt").write_text("old", encoding="utf-8")

        res = bootstrap.bootstrap_workshop(source=self.staged, home=self.home)
        target = self.home / "omop-workshop"
        self.assertEqual(res.status, "created")
        self.assertTrue(target.is_dir())
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        self.assertEqual((target / "WORKSHOP_VERSION").stat().st_mode & 0o777, 0o600)
        self.assertTrue((target / "START_HERE.md").is_file())
        self.assertTrue((target / "Longitudinal exercises.ipynb").is_file())
        self.assertFalse((target / "workshop.duckdb").exists())
        self.assertFalse((target / "study-output").exists())
        self.assertEqual(list(self.home.glob(".omop-workshop-tmp-*")), [])

        # Trainee edits must never be overwritten on rerun.
        trainee_file = target / "my-notes.txt"
        trainee_file.write_text("keep me", encoding="utf-8")
        res2 = bootstrap.bootstrap_workshop(source=self.staged, home=self.home)
        self.assertEqual(res2.status, "up_to_date")
        self.assertEqual(trainee_file.read_text(encoding="utf-8"), "keep me")

    def test_detects_stale_and_unversioned_existing_copies_without_overwriting(self):
        target = self.home / "omop-workshop"
        bootstrap.bootstrap_workshop(source=self.staged, home=self.home)
        (target / "trainee.txt").write_text("precious", encoding="utf-8")
        (target / "WORKSHOP_VERSION").write_text("2026.01.0\n", encoding="utf-8")

        res = bootstrap.bootstrap_workshop(source=self.staged, home=self.home)
        self.assertEqual(res.status, "stale")
        self.assertEqual(res.installed_version, "2026.01.0")
        self.assertEqual((target / "trainee.txt").read_text(encoding="utf-8"), "precious")

        # CLI --fail-if-stale returns exit code 2.
        proc = subprocess.run(
            [
                sys.executable,
                str(BOOTSTRAP_PATH),
                "--source",
                str(self.staged),
                "--fail-if-stale",
            ],
            env={**os.environ, "HOME": str(self.home)},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("lags staged version", proc.stdout)

        # Removing WORKSHOP_VERSION reports unversioned_existing and preserves trainee files.
        (target / "WORKSHOP_VERSION").unlink()
        res_unver = bootstrap.bootstrap_workshop(source=self.staged, home=self.home)
        self.assertEqual(res_unver.status, "unversioned_existing")
        self.assertEqual((target / "trainee.txt").read_text(encoding="utf-8"), "precious")

    def test_rejects_symlinks_traversal_and_missing_shared_dir(self):
        with self.assertRaisesRegex(bootstrap.BootstrapError, "path traversal"):
            bootstrap.bootstrap_workshop(source=self.staged, home=self.home, target_name="../escape")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "inside HOME"):
            bootstrap.bootstrap_workshop(source=self.staged, home=self.home, target_name="/tmp/outside")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "inside HOME"):
            bootstrap.bootstrap_workshop(source=self.staged, home=self.home, target_name=".")

        # Symlink target rejected.
        outside = self.root / "outside"
        outside.mkdir()
        (self.home / "link-target").symlink_to(outside)
        with self.assertRaisesRegex(bootstrap.BootstrapError, "Refusing symlink"):
            bootstrap.bootstrap_workshop(source=self.staged, home=self.home, target_name="link-target")

        # Symlink inside source rejected cleanly with no partial target left behind.
        (self.staged / "evil-link").symlink_to("/etc/passwd")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "Refusing symlink inside workshop source"):
            bootstrap.bootstrap_workshop(source=self.staged, home=self.home, target_name="fresh")
        self.assertFalse((self.home / "fresh").exists())
        self.assertEqual(list(self.home.glob(".omop-workshop-tmp-*")), [])

        # Missing shared dir fails cleanly.
        with self.assertRaisesRegex(bootstrap.BootstrapError, "Shared workshop directory not found"):
            bootstrap.bootstrap_workshop(source=self.root / "missing-dir", home=self.home)

    def test_start_here_guide_covers_pathways_and_stays_generic(self):
        guide_text = (WORKSHOP_DIR / "START_HERE.md").read_text(encoding="utf-8")
        for needle in (
            "ATLAS 3",
            "Ares",
            "Shiny",
            "Data2Evidence",
            "CDMV5.5.csv",
            "Rabbit-in-a-Hat",
            "bootstrap.py",
            "WORKSHOP_VERSION",
            "includeDescendants",
            "215,791",
            "1,160",
            "17",
        ):
            self.assertIn(needle, guide_text)
        # No internal/cluster hostnames or partner-specific names.
        for forbidden in ("adelaide", "qcif", "nectar", "sciget.org", ".edu.au"):
            self.assertNotIn(forbidden, guide_text.lower())


class LongitudinalNotebookTests(unittest.TestCase):
    def _exec_notebook(self, fake_psycopg_module, cwd: Path):
        nb = json.loads(LONGITUDINAL_NB.read_text(encoding="utf-8"))
        scope: dict = {"__name__": "__main__"}
        outputs: list[tuple[str, object]] = []
        old_cwd = Path.cwd()
        old_psycopg = sys.modules.get("psycopg")
        if fake_psycopg_module is None:
            sys.modules.pop("psycopg", None)
        else:
            sys.modules["psycopg"] = fake_psycopg_module
        try:
            os.chdir(cwd)
            for cell in nb["cells"]:
                if cell["cell_type"] != "code":
                    continue
                tree = ast.parse("".join(cell["source"]))
                last = tree.body[-1]
                if isinstance(last, ast.Expr):
                    tree.body.pop()
                    exec(compile(tree, cell["id"], "exec"), scope)
                    val = eval(compile(ast.Expression(last.value), cell["id"], "eval"), scope)
                    outputs.append((cell["id"], val))
                else:
                    exec(compile(tree, cell["id"], "exec"), scope)
                    outputs.append((cell["id"], None))
        finally:
            os.chdir(old_cwd)
            if old_psycopg is None:
                sys.modules.pop("psycopg", None)
            else:
                sys.modules["psycopg"] = old_psycopg
        return scope, outputs

    def test_notebook_structure_and_exact_sql_alignment(self):
        nb = json.loads(LONGITUDINAL_NB.read_text(encoding="utf-8"))
        self.assertEqual(nb["nbformat"], 4)
        ids = [c["id"] for c in nb["cells"]]
        self.assertEqual(len(ids), len(set(ids)))
        markdown_text = "\n".join(
            "".join(c["source"]) for c in nb["cells"] if c["cell_type"] == "markdown"
        )
        for fact in ("215,791", "1,160", "17", "training_longitudinal", "Start here.ipynb"):
            self.assertIn(fact, markdown_text)
        for cell in nb["cells"]:
            if cell["cell_type"] == "code":
                self.assertEqual(cell["outputs"], [])
                self.assertIsNone(cell["execution_count"])
                ast.parse("".join(cell["source"]))

        # Verify embedded fallback SQL matches scripts/omop/training_longitudinal_exercises.sql verbatim.
        setup_code = "".join(
            next(c["source"] for c in nb["cells"] if c["id"] == "setup")
        )
        ns: dict = {}
        exec(compile(setup_code, "setup", "exec"), ns)
        parsed_from_file = ns["parse_exercises_sql"](LONGITUDINAL_SQL.read_text(encoding="utf-8"))
        self.assertEqual(ns["EMBEDDED_EXERCISES"], parsed_from_file)

    def test_notebook_skips_gracefully_when_schema_absent(self):
        class FakeCursor:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                self._sql = sql

            def fetchone(self):
                return ("omop_reader", False)

        class FakeConn:
            def __init__(self):
                self.read_only = False

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def cursor(self):
                return FakeCursor()

        fake_mod = types.ModuleType("psycopg")
        fake_mod.connect = lambda **kwargs: FakeConn()

        scope, outputs = self._exec_notebook(fake_mod, WORKSHOP_DIR)
        self.assertFalse(scope["AVAILABLE"])
        self.assertIn("not installed", scope["STATUS_MESSAGE"])
        # All exercise cells return None without raising.
        for cell_id, val in outputs:
            if cell_id.startswith("exercise-") or cell_id in ("reconciliation", "integrity"):
                self.assertIsNone(val)

    def test_notebook_runs_read_only_and_suppresses_small_cells(self):
        seen_sql: list[str] = []
        read_only_flags: list[bool] = []

        class FakeCursor:
            def __init__(self):
                self.description = []
                self._rows = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                seen_sql.append(sql)
                if "to_regnamespace" in sql:
                    self._rows = [("omop_reader", True)]
                elif "to_regclass" in sql:
                    self._rows = [(True,)]
                elif "FROM source_reconciliation" in sql:
                    self.description = [
                        types.SimpleNamespace(name=n)
                        for n in ("table_name", "category", "reason", "row_count")
                    ]
                    self._rows = [("condition_occurrence", "retained", "all_rows", 65247)]
                elif "FROM integrity_audit" in sql:
                    self.description = [
                        types.SimpleNamespace(name=n)
                        for n in ("check_name", "scope", "total", "affected", "detail")
                    ]
                    self._rows = [("visit_link", "condition", 65247, 3, "low linkage")]
                elif "concept_id = 19059056" in sql:
                    self.description = [
                        types.SimpleNamespace(name=n)
                        for n in ("people", "min_follow_up_days", "median_follow_up_days")
                    ]
                    self._rows = [(1927, 400, 20566)]
                elif "1118084, 1124300" in sql:
                    self.description = [
                        types.SimpleNamespace(name=n)
                        for n in (
                            "first_drug",
                            "new_users",
                            "insufficient_observation",
                            "prior_hemorrhage",
                            "eligible",
                            "hemorrhage_within_year",
                        )
                    ]
                    self._rows = [(1118084, 1800, 55, 0, 1745, 333), (1124300, 830, 24, 2, 806, 119)]
                elif "FROM event_timeline t" in sql:
                    self.description = [
                        types.SimpleNamespace(name=n)
                        for n in ("domain", "usable_events", "verified_visit_link", "visit_unknown", "link_rejected")
                    ]
                    self._rows = [("condition", 65247, 439, 64696, 112)]
                elif "FROM visit_linked_event" in sql:
                    self.description = [
                        types.SimpleNamespace(name=n)
                        for n in ("domain", "days_since_visit_start", "events", "visits")
                    ]
                    # days_since_visit_start=2 must NOT be suppressed, while events=3 & visits=2 MUST be '<5'.
                    self._rows = [("condition", 2, 3, 2), ("condition", 0, 436, 400)]

            def fetchone(self):
                return self._rows[0]

            def fetchall(self):
                return self._rows

        class FakeTx:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class FakeConn:
            def __init__(self):
                self.read_only = False

            def __enter__(self):
                return self

            def __exit__(self, *args):
                read_only_flags.append(self.read_only)
                return False

            def transaction(self):
                return FakeTx()

            def cursor(self):
                return FakeCursor()

        fake_mod = types.ModuleType("psycopg")
        fake_mod.connect = lambda **kwargs: FakeConn()

        scope, outputs = self._exec_notebook(fake_mod, WORKSHOP_DIR)
        self.assertTrue(scope["AVAILABLE"])
        self.assertTrue(all(read_only_flags))
        self.assertTrue(any("SET LOCAL search_path = training_longitudinal, pg_catalog;" in s for s in seen_sql))

        by_id = dict(outputs)
        # Exercise 2: prior_hemorrhage=2 is suppressed to '<5', 0 stays '0', 1118084 stays '1118084'.
        ex2_html = by_id["exercise-2"]._repr_html_()
        self.assertIn("<td>1118084</td>", ex2_html)
        self.assertIn("<td>1,745</td>", ex2_html)
        self.assertIn("<td>0</td>", ex2_html)
        self.assertIn("<td>&lt;5</td>", ex2_html)

        # Exercise 4: day offset 2 is kept as '2', small counts 3 and 2 are suppressed to '<5'.
        ex4_rows = by_id["exercise-4"].rows
        self.assertEqual(ex4_rows[0], ["condition", "2", "<5", "<5"])
        self.assertEqual(ex4_rows[1], ["condition", "0", "436", "400"])


if __name__ == "__main__":
    unittest.main()

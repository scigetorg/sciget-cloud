"""Unit tests for ATLAS 3 demo seeder, versioned workshop bootstrap, and longitudinal notebook."""

from __future__ import annotations

import ast
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import re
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


def _simulate_circe_serialize(expr: dict) -> dict:
    """Simulate real Circe 1.14.2 + WebAPI Utils.serialize defaults on save."""
    out = copy.deepcopy(expr)
    prim = out.get("PrimaryCriteria")
    if isinstance(prim, dict):
        for item in prim.get("CriteriaList") or []:
            if isinstance(item, dict):
                if "DrugExposure" in item and isinstance(item["DrugExposure"], dict):
                    item["DrugExposure"].setdefault("DrugTypeExclude", False)
                if "ConditionOccurrence" in item and isinstance(item["ConditionOccurrence"], dict):
                    item["ConditionOccurrence"].setdefault("ConditionTypeExclude", False)
    return out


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
        self.clock_ms = 1_700_000_000_000
        self.concept_sets: dict[int, dict] = {}
        self.concept_set_items: dict[int, list[dict]] = {}
        self.cohorts: dict[int, dict] = {}
        # (entityType, entityId, accessType) -> set of roleIds
        self.grants: dict[tuple[str, int, str], set[int]] = {}
        # (cohortId, sourceId) -> list of generation info snapshots popped on poll
        self.generation_queues: dict[tuple[int, int], list[dict]] = {}
        self.generation_current: dict[tuple[int, int], dict] = {}
        # Spring Batch execution tracking for /WebAPI/job/execution{,/{id}}
        self.next_exec_id = 500
        self.batch_executions: dict[int, dict] = {}
        self.batch_execution_queues: dict[int, list[str]] = {}
        self.person_counts_by_name: dict[str, int | None] = {
            "[Demo] First recorded aspirin 81 mg tablet (no washout)": 1927,
            "[Demo] First recorded aspirin 81 mg tablet (>= 365d prior obs)": 1473,
            "[Demo] First recorded celecoxib exposure (>= 365d prior obs)": 1800,
            "[Demo] First recorded GI hemorrhage": 479,
        }
        # Fault injection knobs
        self.suggest_status: int | None = None
        self.role_list_status: int | None = None
        self.grant_status: int | None = None
        self.error_cohort_name: str | None = None
        self.error_fail_message: str = "simulated SQL error"
        self.stuck_cohort_name: str | None = None
        self.refuse_delete_cohort_id: int | None = None
        self.echo_token_on_sources: bool = False
        self.echo_token_plain_text: bool = False
        self.cancel_delay_polls: int = 0
        self.fail_job_detail_status: int | None = None
        self.override_job_detail_body: dict | None = None
        self.inject_malformed_job_list_row: bool = False
        self.canceled_cohorts: list[tuple[int, str]] = []
        self.role_query_params: list[dict[str, list[str]]] = []
        self.requests: list[tuple[str, str]] = []

    def tick_ms(self) -> int:
        self.clock_ms += 1000
        return self.clock_ms


def _start_fake_webapi(state: FakeWebApiState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send(self, code: int, body=None, *, content_type: str = "application/json"):
            if body is None:
                raw = b""
            elif isinstance(body, (bytes, bytearray)):
                raw = bytes(body)
            elif isinstance(body, str) and content_type != "application/json":
                raw = body.encode("utf-8")
            else:
                raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            if body is not None:
                self.send_header("Content-Type", content_type)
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
                if state.echo_token_on_sources:
                    auth_hdr = self.headers.get("Authorization", "")
                    if state.echo_token_plain_text:
                        self._send(
                            500,
                            f"Upstream rejected {auth_hdr} raw={state.expected_token}",
                            content_type="text/plain",
                        )
                    else:
                        self._send(
                            500,
                            {
                                "payload": {
                                    "message": f"Invalid header {auth_hdr} token={state.expected_token}"
                                }
                            },
                        )
                    return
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
                state.role_query_params.append(qs)
                if state.role_list_status is not None:
                    self._send(state.role_list_status, {"message": "injected"})
                    return
                inc = (qs.get("include_personal") or ["false"])[0].lower() == "true"
                roles = [r for r in state.roles if inc or r.get("systemRole", True)]
                self._send(200, roles)
                return
            if path.startswith("/WebAPI/permission/access/"):
                parts = path.strip("/").split("/")
                # WebAPI/permission/access/{entityType}/{entityId}/{READ|WRITE}
                if len(parts) == 6 and parts[5] in ("READ", "WRITE"):
                    etype, eid, atype = parts[3], int(parts[4]), parts[5]
                    rids = state.grants.get((etype, eid, atype), set())
                    self._send(200, [r for r in state.roles if r["id"] in rids])
                    return
            if path == "/WebAPI/job/execution":
                job_name = (qs.get("jobName") or [""])[0]
                page_index = int((qs.get("pageIndex") or ["0"])[0])
                page_size = int((qs.get("pageSize") or ["20"])[0])
                # Real WebAPI 3.0.2 (JobService.java:205-210 + JdbcSearchableJobExecutionDao.java:96-100):
                # 1. pageIndex is passed directly as SQL OFFSET (NOT a page number).
                # 2. List entries are constructed with empty jobParameters.
                matching = [
                    {
                        "executionId": row["executionId"],
                        "status": row["status"],
                        "jobInstance": copy.deepcopy(row.get("jobInstance", {})),
                        "jobParameters": {},
                    }
                    for row in state.batch_executions.values()
                    if not job_name or row.get("jobInstance", {}).get("name") == job_name
                ]
                page_rows = matching[page_index : page_index + page_size]
                if state.inject_malformed_job_list_row and page_index == 0:
                    page_rows = [None, *page_rows]
                # Mimic Spring PageImpl(content, PageRequest.of(pageIndex, pageSize), total)
                # whose totalPages/last metadata is inconsistent when pageIndex is an OFFSET.
                total = len(matching)
                total_pages = max(1, (total + page_size - 1) // page_size)
                self._send(
                    200,
                    {
                        "content": page_rows,
                        "number": page_index,
                        "size": page_size,
                        "totalPages": total_pages,
                        "last": (page_index + 1) >= total_pages,
                    },
                )
                return
            if path.startswith("/WebAPI/job/execution/"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    eid = int(parts[3])
                    if state.fail_job_detail_status is not None:
                        self._send(state.fail_job_detail_status, {"message": "injected"})
                        return
                    if state.override_job_detail_body is not None:
                        self._send(200, state.override_job_detail_body)
                        return
                    if eid not in state.batch_executions:
                        self._send(404, {"message": "not found"})
                        return
                    queue = state.batch_execution_queues.get(eid)
                    if queue:
                        state.batch_executions[eid]["status"] = queue.pop(0)
                    self._send(200, state.batch_executions[eid])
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
                    st = state.tick_ms()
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
                    elif state.error_cohort_name == cname:
                        # Real WebAPI 3.0.2 GenerationStatus terminal failure value is ERROR.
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
                                "status": "ERROR",
                                "isValid": False,
                                "isCanceled": False,
                                "failMessage": state.error_fail_message,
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
                    skey = parts[4]
                    state.canceled_cohorts.append((cid, skey))
                    src = next((s for s in state.sources if s["sourceKey"] == skey), None)
                    if src is not None:
                        sid = int(src["sourceId"])
                        prev = state.generation_current.get((cid, sid), {})
                        st = prev.get("startTime") or state.tick_ms()
                        # Reproduce real WebAPI 3.0.2 invalidateExecution(): generation info
                        # flips IMMEDIATELY to COMPLETE/isValid=false/'Invalidated by system',
                        # while the underlying Spring Batch job execution stays STOPPING.
                        state.generation_current[(cid, sid)] = {
                            "id": {"cohortDefinitionId": cid, "sourceId": sid},
                            "status": "COMPLETE",
                            "isValid": False,
                            "isCanceled": False,
                            "failMessage": "Invalidated by system",
                            "startTime": st,
                        }
                        state.generation_queues.pop((cid, sid), None)
                        for eid, row in state.batch_executions.items():
                            params = row.get("jobParameters") or {}
                            if (
                                str(params.get("cohort_definition_id")) == str(cid)
                                and str(params.get("source_id")) == str(sid)
                                and row.get("status") not in ("STOPPED", "COMPLETED", "FAILED", "ABANDONED")
                            ):
                                row["status"] = "STOPPING"
                                state.batch_execution_queues[eid] = (
                                    ["STOPPING"] * state.cancel_delay_polls + ["STOPPED"]
                                )
                    self._send(200, {"canceled": True})
                    return
            self._send(404, {"message": f"unknown GET {path}"})

        def do_POST(self):  # noqa: N802
            path = urlsplit(self.path).path
            state.requests.append(("POST", path))
            if not self._check_auth():
                return
            body = self._read_json()
            if path == "/WebAPI/job/execution":
                job_name = (qs.get("jobName") or [""])[0]
                page_index = int((qs.get("pageIndex") or ["0"])[0])
                page_size = int((qs.get("pageSize") or ["20"])[0])
                # Real WebAPI 3.0.2 (JobService.java:205-210 + JdbcSearchableJobExecutionDao.java:96-100):
                # 1. pageIndex is passed directly as SQL OFFSET (NOT a page number).
                # 2. List entries are constructed with empty jobParameters.
                matching = [
                    {
                        "executionId": row["executionId"],
                        "status": row["status"],
                        "jobInstance": copy.deepcopy(row.get("jobInstance", {})),
                        "jobParameters": {},
                    }
                    for row in state.batch_executions.values()
                    if not job_name or row.get("jobInstance", {}).get("name") == job_name
                ]
                page_rows = matching[page_index : page_index + page_size]
                if state.inject_malformed_job_list_row and page_index == 0:
                    page_rows = [None, *page_rows]
                # Mimic Spring PageImpl(content, PageRequest.of(pageIndex, pageSize), total)
                # whose totalPages/last metadata is inconsistent when pageIndex is an OFFSET.
                total = len(matching)
                total_pages = max(1, (total + page_size - 1) // page_size)
                self._send(
                    200,
                    {
                        "content": page_rows,
                        "number": page_index,
                        "size": page_size,
                        "totalPages": total_pages,
                        "last": (page_index + 1) >= total_pages,
                    },
                )
                return
            if path.startswith("/WebAPI/job/execution/"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    eid = int(parts[3])
                    if state.fail_job_detail_status is not None:
                        self._send(state.fail_job_detail_status, {"message": "injected"})
                        return
                    if state.override_job_detail_body is not None:
                        self._send(200, state.override_job_detail_body)
                        return
                    if eid not in state.batch_executions:
                        self._send(404, {"message": "not found"})
                        return
                    queue = state.batch_execution_queues.get(eid)
                    if queue:
                        state.batch_executions[eid]["status"] = queue.pop(0)
                    self._send(200, state.batch_executions[eid])
                    return
            if path == "/WebAPI/conceptset":
                cid = state.next_cs_id
                state.next_cs_id += 1
                now = state.tick_ms()
                doc = {
                    "id": cid,
                    "name": body["name"],
                    "description": body.get("description", ""),
                    "createdBy": {"id": 1, "login": state.login},
                    "createdDate": now,
                    "modifiedDate": now,
                }
                state.concept_sets[cid] = doc
                state.concept_set_items[cid] = []
                self._send(200, doc)
                return
            if path == "/WebAPI/cohortdefinition":
                cid = state.next_cohort_id
                state.next_cohort_id += 1
                now = state.tick_ms()
                doc = {
                    "id": cid,
                    "name": body["name"],
                    "description": body.get("description", ""),
                    "expressionType": body.get("expressionType", "SIMPLE_EXPRESSION"),
                    "expression": _simulate_circe_serialize(body["expression"]),
                    "createdBy": {"id": 1, "login": state.login},
                    "createdDate": now,
                    "modifiedDate": now,
                }
                state.cohorts[cid] = doc
                self._send(200, doc)
                return
            if path.startswith("/WebAPI/permission/access/"):
                parts = path.strip("/").split("/")
                if len(parts) == 7 and parts[5] == "role":
                    if state.grant_status is not None:
                        self._send(state.grant_status, {"message": "injected"})
                        return
                    etype, eid, rid = parts[3], int(parts[4]), int(parts[6])
                    if body.get("accessType") != "READ":
                        self._send(400, {"message": "expected READ"})
                        return
                    state.grants.setdefault((etype, eid, "READ"), set()).add(rid)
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
                        {
                            "name": body["name"],
                            "description": body.get("description", ""),
                            "modifiedDate": state.tick_ms(),
                        }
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
                            "expression": _simulate_circe_serialize(body["expression"]),
                            "modifiedDate": state.tick_ms(),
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
        # Verify First:true + DrugTypeExclude:false + PriorDays:365 + PostDays:365 matching study/definition.json.
        washout = cohorts_by_slug["cohort-first-aspirin-81mg-365d-prior"]
        prim = washout.expression["PrimaryCriteria"]
        self.assertTrue(prim["CriteriaList"][0]["DrugExposure"]["First"])
        self.assertIs(prim["CriteriaList"][0]["DrugExposure"]["DrugTypeExclude"], False)
        self.assertEqual(prim["ObservationWindow"]["PriorDays"], 365)
        self.assertEqual(prim["ObservationWindow"]["PostDays"], 365)
        for slug in (
            "cohort-first-aspirin-81mg-no-washout",
            "cohort-first-aspirin-81mg-365d-prior",
            "cohort-first-celecoxib-365d-prior",
        ):
            de = cohorts_by_slug[slug].expression["PrimaryCriteria"]["CriteriaList"][0]["DrugExposure"]
            self.assertIs(de["DrugTypeExclude"], False)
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

    def test_auth_origin_guards_and_error_body_token_redaction(self):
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

        # Server error bodies echoing the active bearer token (JSON or plain text) must be redacted.
        secret = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.superSecretSig999"
        self.state.expected_token = secret
        self.state.echo_token_on_sources = True
        for plain in (False, True):
            self.state.echo_token_plain_text = plain
            with self.subTest(plain_text=plain):
                with self.assertRaises(seeder.SeederError) as ctx:
                    seeder.run_seed(self._client(), self.manifest, apply=False)
                self.assertNotIn(secret, str(ctx.exception))
                self.assertIn("[REDACTED]", str(ctx.exception))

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

    def test_source_discovery_fails_closed_on_vocab_only_or_ambiguous_sources(self):
        # Lone vocabulary-only source must NOT be accepted for auto-discovery or explicit selection.
        self.state.sources = [
            {
                "sourceId": 9,
                "sourceKey": "VOCAB_ONLY",
                "daimons": [{"daimonType": "Vocabulary", "tableQualifier": "vocab"}],
            }
        ]
        with self.assertRaisesRegex(seeder.SeederError, "No CDM-capable source found"):
            seeder.run_seed(self._client(), self.manifest, apply=False)
        with self.assertRaisesRegex(seeder.SeederError, "has no CDM daimon"):
            seeder.run_seed(self._client(), self.manifest, source_key="VOCAB_ONLY", apply=False)

        # Two CDM sources require explicit --source-key.
        self.state.sources = [
            {
                "sourceId": 1,
                "sourceKey": "OMOP_CDM_V55",
                "daimons": [{"daimonType": "CDM", "tableQualifier": "cdm"}],
            },
            {
                "sourceId": 2,
                "sourceKey": "SECOND_CDM",
                "daimons": [{"daimonType": "CDM", "tableQualifier": "cdm"}],
            },
        ]
        with self.assertRaisesRegex(seeder.SeederError, "pass --source-key explicitly"):
            seeder.run_seed(self._client(), self.manifest, apply=False)
        report = seeder.run_seed(
            self._client(), self.manifest, source_key="SECOND_CDM", apply=False
        )
        self.assertEqual(report["source_key"], "SECOND_CDM")
        self.assertEqual(report["source_id"], 2)

    def test_apply_shares_generates_and_circe_defaults_keep_rerun_zero_writes(self):
        # Also test that a manifest omitting DrugTypeExclude stays idempotent when WebAPI injects it.
        with tempfile.TemporaryDirectory() as tmp:
            demo_copy = Path(tmp) / "demo"
            shutil.copytree(MANIFEST_PATH.parent, demo_copy)
            c_path = demo_copy / "cohorts/first-aspirin-81mg-no-washout.json"
            doc = json.loads(c_path.read_text(encoding="utf-8"))
            doc["expression"]["PrimaryCriteria"]["CriteriaList"][0]["DrugExposure"].pop(
                "DrugTypeExclude", None
            )
            c_path.write_text(json.dumps(doc), encoding="utf-8")
            manifest = seeder.load_manifest(demo_copy / "manifest.json")

            report1 = seeder.run_seed(
                self._client(),
                manifest,
                share_roles=["Read-restricted"],
                apply=True,
                poll_interval=0.0,
            )
            self.assertGreater(report1["writes_performed"], 0)
            self.assertEqual(len(self.state.concept_sets), 4)
            self.assertEqual(len(self.state.cohorts), 4)

            # Verify fake server really injected Circe defaults (DrugTypeExclude / ConditionTypeExclude).
            for cid, cdoc in self.state.cohorts.items():
                crit = cdoc["expression"]["PrimaryCriteria"]["CriteriaList"][0]
                if "DrugExposure" in crit:
                    self.assertIn("DrugTypeExclude", crit["DrugExposure"])
                if "ConditionOccurrence" in crit:
                    self.assertIn("ConditionTypeExclude", crit["ConditionOccurrence"])

            # Every seeded entity got per-entity READ for role 15 (Read-restricted).
            for csid in self.state.concept_sets:
                self.assertIn(15, self.state.grants[("CONCEPT_SET", csid, "READ")])
            for cid in self.state.cohorts:
                self.assertIn(15, self.state.grants[("COHORT_DEFINITION", cid, "READ")])

            # Idempotent rerun must perform ZERO writes despite Circe-injected defaults.
            self.state.requests.clear()
            report2 = seeder.run_seed(
                self._client(),
                manifest,
                share_roles=["Read-restricted"],
                apply=True,
                poll_interval=0.0,
            )
            self.assertEqual(report2["writes_performed"], 0)
            self.assertTrue(all(e["action"] == "unchanged" for e in report2["entities"]))
            self.assertTrue(all(e["share_action"] == "unchanged" for e in report2["entities"]))
            self.assertTrue(
                all(
                    e["generation_action"] == "unchanged"
                    for e in report2["entities"]
                    if e["kind"] == "cohort_definition"
                )
            )
            self.assertTrue(
                all(m == "GET" and "/generate/" not in p for m, p in self.state.requests),
                f"Rerun unexpectedly wrote: {self.state.requests}",
            )

    def test_trainee_copies_and_renames_do_not_break_reruns_or_get_deleted(self):
        seeder.run_seed(
            self._client(), self.manifest, share_roles=["Read-restricted"], apply=True, poll_interval=0.0
        )
        demo_cohort = next(iter(self.state.cohorts.values()))
        demo_cs = next(iter(self.state.concept_sets.values()))

        # 1. Trainee creates "COPY OF [Demo] ..." (WebAPI preserves description marker).
        self.state.cohorts[901] = {
            **copy.deepcopy(demo_cohort),
            "id": 901,
            "name": f"COPY OF {demo_cohort['name']}",
            "createdBy": {"id": 55, "login": "aaf:trainee@example.edu"},
        }
        # 2. Trainee renames their copy to "[Demo] My exercises" (still carries marker!).
        self.state.cohorts[902] = {
            **copy.deepcopy(demo_cohort),
            "id": 902,
            "name": "[Demo] My exercises",
            "createdBy": {"id": 56, "login": "github:trainee-two"},
        }
        # 3. Trainee copies a concept set (preserving marker).
        self.state.concept_sets[903] = {
            **copy.deepcopy(demo_cs),
            "id": 903,
            "name": f"COPY OF {demo_cs['name']}",
            "createdBy": {"id": 55, "login": "aaf:trainee@example.edu"},
        }
        # 4. Admin themselves makes a personal "COPY OF [Demo] ..." copy.
        self.state.cohorts[904] = {
            **copy.deepcopy(demo_cohort),
            "id": 904,
            "name": f"COPY OF {demo_cohort['name']}",
            "createdBy": {"id": 1, "login": self.state.login},
        }

        # Idempotent admin rerun succeeds with ZERO writes and ignores all 4 copies.
        self.state.requests.clear()
        rerun = seeder.run_seed(
            self._client(), self.manifest, share_roles=["Read-restricted"], apply=True, poll_interval=0.0
        )
        self.assertEqual(rerun["writes_performed"], 0)
        self.assertTrue(all(e["action"] == "unchanged" for e in rerun["entities"]))

        # --delete deletes ONLY the 4 managed cohorts + 4 managed concept sets; all 4 copies survive!
        del_report = seeder.run_delete(self._client(), self.manifest, execute=True, poll_interval=0.0)
        self.assertEqual(len(del_report["deleted_cohort_ids"]), 4)
        self.assertEqual(sorted(self.state.cohorts.keys()), [901, 902, 904])
        self.assertEqual(sorted(self.state.concept_sets.keys()), [903])

    def test_refuses_to_overwrite_colliding_non_owner_or_non_managed_entity(self):
        # Non-owner entity with exact managed name AND even a copied marker must fail collision check.
        spec = self.manifest.cohorts[0]
        self.state.cohorts[50] = {
            "id": 50,
            "name": spec.name,
            "description": spec.managed_description,
            "expressionType": "SIMPLE_EXPRESSION",
            "expression": spec.expression,
            "createdBy": {"id": 77, "login": "github:other-user"},
        }
        client = self._client()
        with self.assertRaisesRegex(seeder.SeederError, "Refusing to overwrite non-managed"):
            seeder.run_seed(client, self.manifest, apply=True, poll_interval=0.0)
        self.assertEqual(client.write_count, 0)
        self.assertEqual(self.state.concept_sets, {})

        # Non-owner colliding entity is also never deleted by --delete.
        seeder.run_delete(self._client(), self.manifest, execute=True, poll_interval=0.0)
        self.assertIn(50, self.state.cohorts)

    def test_strict_managed_identity_rejects_case_rename_zeroed_fp_and_trailing_notes(self):
        spec = self.manifest.cohorts[3]  # [Demo] First recorded GI hemorrhage
        # 1. Same owner, case-renamed + zeroed fingerprint + trailing notes -> MUST NOT be deleted.
        self.state.cohorts[601] = {
            "id": 601,
            "name": spec.name.lower(),
            "description": (
                f"User edited\n\n[sciget-atlas-demo:id={spec.slug};sha256=0000000000000000]\n"
                "My personal notes after the marker"
            ),
            "expressionType": "SIMPLE_EXPRESSION",
            "expression": spec.expression,
            "createdBy": {"id": 1, "login": self.state.login},
        }
        # 2. Same owner, exact name, valid fingerprint, BUT trailing notes after marker -> NOT managed.
        self.state.cohorts[602] = {
            "id": 602,
            "name": spec.name,
            "description": f"{spec.managed_description}\nExtra trailing note",
            "expressionType": "SIMPLE_EXPRESSION",
            "expression": spec.expression,
            "createdBy": {"id": 1, "login": self.state.login},
        }
        # 3. Same owner, exact name, zeroed/tampered fingerprint (no trailing notes) -> NOT managed.
        self.state.cohorts[603] = {
            "id": 603,
            "name": spec.name,
            "description": f"Tampered\n\n[sciget-atlas-demo:id={spec.slug};sha256=0000000000000000]",
            "expressionType": "SIMPLE_EXPRESSION",
            "expression": spec.expression,
            "createdBy": {"id": 1, "login": self.state.login},
        }
        # 4. Same owner, trailing space in name -> NOT managed (literal exact name required).
        self.state.cohorts[604] = {
            "id": 604,
            "name": spec.name + " ",
            "description": spec.managed_description,
            "expressionType": "SIMPLE_EXPRESSION",
            "expression": spec.expression,
            "createdBy": {"id": 1, "login": self.state.login},
        }
        # 5. Same owner, exact name, valid fingerprint, BUT inline prose before marker (no newline).
        marker_line = f"[sciget-atlas-demo:id={spec.slug};sha256={spec.fingerprint}]"
        self.state.cohorts[605] = {
            "id": 605,
            "name": spec.name,
            "description": f"Inline note {marker_line}",
            "expressionType": "SIMPLE_EXPRESSION",
            "expression": spec.expression,
            "createdBy": {"id": 1, "login": self.state.login},
        }
        del_plan = seeder.run_delete(self._client(), self.manifest, execute=False, poll_interval=0.0)
        self.assertEqual(del_plan["entities"], [])
        del_exec = seeder.run_delete(self._client(), self.manifest, execute=True, poll_interval=0.0)
        self.assertEqual(del_exec["deleted_cohort_ids"], [])
        self.assertEqual(sorted(self.state.cohorts.keys()), [601, 602, 603, 604, 605])

        # Trailing-space name and inline-prose marker must also refuse overwrite on --apply.
        for bad_id in (601, 604, 605):
            saved = dict(self.state.cohorts)
            self.state.cohorts = {bad_id: saved[bad_id]}
            client = self._client()
            with self.subTest(bad_id=bad_id):
                with self.assertRaisesRegex(seeder.SeederError, "Refusing to overwrite non-managed"):
                    seeder.run_seed(client, self.manifest, share_roles=[], apply=True, poll_interval=0.0)
                self.assertEqual(client.write_count, 0)
            self.state.cohorts = saved

    def test_mismatched_owner_login_fails_closed_before_creating_entities(self):
        client = self._client()
        with self.assertRaisesRegex(
            seeder.SeederError, "Refusing to create demo entities with --owner-login="
        ):
            seeder.run_seed(
                client,
                self.manifest,
                owner_login="github:someone-else",
                share_roles=[],
                apply=True,
                poll_interval=0.0,
            )
        self.assertEqual(client.write_count, 0)
        self.assertEqual(self.state.concept_sets, {})
        self.assertEqual(self.state.cohorts, {})

    def test_permission_endpoints_write_grant_guard_and_include_personal_param(self):
        # 403 on role suggest fails cleanly.
        self.state.suggest_status = 403
        with self.assertRaisesRegex(seeder.SeederError, "HTTP 403"):
            seeder.run_seed(self._client(), self.manifest, share_roles=["Read-restricted"], apply=True)

        # 404 on suggest falls back to GET /WebAPI/role?include_personal=false.
        self.state.suggest_status = 404
        report = seeder.run_seed(
            self._client(), self.manifest, share_roles=["Read-restricted"], apply=False
        )
        self.assertEqual(report["share_roles"], {"Read-restricted": 15})
        self.assertEqual(self.state.role_query_params[-1], {"include_personal": ["false"]})

        # 404 on both suggest and /role fails cleanly.
        self.state.role_list_status = 404
        with self.assertRaisesRegex(seeder.SeederError, "--no-share"):
            seeder.run_seed(self._client(), self.manifest, share_roles=["Read-restricted"], apply=False)

        # Existing WRITE grant on shared role fails closed!
        self.state.suggest_status = None
        self.state.role_list_status = None
        seeder.run_seed(
            self._client(), self.manifest, share_roles=["Read-restricted"], apply=True, skip_generate=True
        )
        first_cs_id = next(iter(self.state.concept_sets))
        self.state.grants.setdefault(("CONCEPT_SET", first_cs_id, "WRITE"), set()).add(15)
        with self.assertRaisesRegex(seeder.SeederError, "with WRITE access on read-only demo"):
            seeder.run_seed(
                self._client(), self.manifest, share_roles=["Read-restricted"], apply=True, skip_generate=True
            )

        # 403 on POST /permission/access/... fails cleanly in --apply.
        self.state.grants[("CONCEPT_SET", first_cs_id, "WRITE")].clear()
        self.state.grants[("CONCEPT_SET", first_cs_id, "READ")].clear()
        self.state.grant_status = 403
        with self.assertRaisesRegex(seeder.SeederError, "HTTP 403"):
            seeder.run_seed(
                self._client(), self.manifest, share_roles=["Read-restricted"], apply=True, skip_generate=True
            )

    def test_generation_error_async_cancel_freshness_and_null_count(self):
        # 1. Terminal WebAPI GenerationStatus.ERROR fails cleanly AND redacts bearer tokens in failMessage.
        secret = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.failMsgSecret777"
        self.state.expected_token = secret
        self.state.error_cohort_name = "[Demo] First recorded GI hemorrhage"
        self.state.error_fail_message = f"Backend rejected Bearer {secret} raw={secret}"
        with self.assertRaises(seeder.SeederError) as err_ctx:
            seeder.run_seed(
                self._client(), self.manifest, share_roles=[], apply=True, poll_interval=0.0
            )
        self.assertNotIn(secret, str(err_ctx.exception))
        self.assertIn("[REDACTED]", str(err_ctx.exception))
        self.state.error_cohort_name = None
        self.state.error_fail_message = "simulated SQL error"

        # 2. Null personCount fails closed when count verification is enabled.
        self.state.person_counts_by_name["[Demo] First recorded GI hemorrhage"] = None
        with self.assertRaisesRegex(seeder.SeederError, "without a reported personCount"):
            seeder.run_seed(
                self._client(), self.manifest, share_roles=[], apply=True, poll_interval=0.0
            )
        self.state.person_counts_by_name["[Demo] First recorded GI hemorrhage"] = 479

        # 2b. Count mismatch fails closed in --apply and succeeds with --skip-count-check.
        self.state.person_counts_by_name[
            "[Demo] First recorded aspirin 81 mg tablet (>= 365d prior obs)"
        ] = 1837
        with self.assertRaisesRegex(seeder.SeederError, "count mismatch.*1837 != expected 1473"):
            seeder.run_seed(
                self._client(),
                self.manifest,
                share_roles=[],
                apply=True,
                regenerate=True,
                poll_interval=0.0,
            )
        mismatch_report = seeder.run_seed(
            self._client(),
            self.manifest,
            share_roles=[],
            apply=True,
            skip_count_check=True,
            poll_interval=0.0,
        )
        washout = next(
            e for e in mismatch_report["entities"] if e["slug"] == "cohort-first-aspirin-81mg-365d-prior"
        )
        self.assertFalse(washout["count_matched"])
        self.state.person_counts_by_name[
            "[Demo] First recorded aspirin 81 mg tablet (>= 365d prior obs)"
        ] = 1473

        # Finish clean seed so all 4 cohorts exist and are COMPLETE with expected counts.
        seeder.run_seed(
            self._client(),
            self.manifest,
            share_roles=[],
            apply=True,
            regenerate=True,
            poll_interval=0.0,
        )
        gi_id = next(cid for cid, c in self.state.cohorts.items() if "GI hemorrhage" in c["name"])

        # 3. Generation freshness: if definition modifiedDate is newer than generation startTime,
        #    seeder MUST NOT accept the stale prior generation and must regenerate!
        self.state.cohorts[gi_id]["modifiedDate"] = self.state.tick_ms() + 50_000
        self.state.clock_ms = self.state.cohorts[gi_id]["modifiedDate"]
        self.state.requests.clear()
        fresh_report = seeder.run_seed(
            self._client(), self.manifest, share_roles=[], apply=True, poll_interval=0.0
        )
        gi_rep = next(e for e in fresh_report["entities"] if e["entity_id"] == gi_id)
        self.assertEqual(gi_rep["generation_action"], "generated")
        self.assertTrue(any(f"/cohortdefinition/{gi_id}/generate/" in p for _, p in self.state.requests))

        # 4. Async cancellation wait with realistic WebAPI 3.0.2 SQL OFFSET pagination & empty
        #    jobParameters in /WebAPI/job/execution: seed 102 executions (101 newer COMPLETED
        #    executions followed by the oldest execution #102 at OFFSET 101 that is still active).
        #    Seeder MUST advance pageIndex by len(rows) (0 -> 100), inspect /job/execution/{id},
        #    and wait for STOPPING -> STOPPED before calling /generate/.
        self.state.cancel_delay_polls = 2
        self.state.batch_executions.clear()
        for idx in range(101):
            eid_old = 2000 - idx
            self.state.batch_executions[eid_old] = {
                "executionId": eid_old,
                "status": "COMPLETED",
                "jobInstance": {"name": "generateCohort"},
                "jobParameters": {"cohort_definition_id": "99999", "source_id": "1"},
            }
        exec_id = 777  # Oldest execution (#102, at SQL OFFSET 101)
        self.state.batch_executions[exec_id] = {
            "executionId": exec_id,
            "status": "STARTED",
            "jobInstance": {"name": "generateCohort"},
            "jobParameters": {"cohort_definition_id": str(gi_id), "source_id": "1"},
        }
        self.state.generation_current[(gi_id, 1)] = {
            "id": {"cohortDefinitionId": gi_id, "sourceId": 1},
            "status": "RUNNING",
            "isValid": False,
            "isCanceled": False,
            "startTime": self.state.tick_ms(),
        }
        self.state.requests.clear()
        seeder.run_seed(
            self._client(),
            self.manifest,
            share_roles=[],
            apply=True,
            regenerate=True,
            poll_interval=0.0,
        )
        cancel_idx = next(
            i for i, (_, p) in enumerate(self.state.requests) if f"/cohortdefinition/{gi_id}/cancel/" in p
        )
        gen_idx = next(
            i for i, (_, p) in enumerate(self.state.requests) if f"/cohortdefinition/{gi_id}/generate/" in p
        )
        batch_polls_between = [
            p for _, p in self.state.requests[cancel_idx + 1 : gen_idx] if p == f"/WebAPI/job/execution/{exec_id}"
        ]
        # Must have polled /WebAPI/job/execution/777 through STOPPING -> STOPPED before /generate/.
        self.assertGreaterEqual(len(batch_polls_between), 3)
        self.assertEqual(self.state.batch_executions[exec_id]["status"], "STOPPED")

        # 4b. Retry starting with already-invalidated COMPLETE ('Invalidated by system') while
        #     the oldest execution (at SQL OFFSET 101 of 102 executions) is STILL STOPPING must
        #     advance by OFFSET=100 and wait for STOPPED before calling /generate/.
        self.state.batch_executions.pop(exec_id, None)
        exec_id_2 = 778
        self.state.batch_executions[exec_id_2] = {
            "executionId": exec_id_2,
            "status": "STOPPING",
            "jobInstance": {"name": "generateCohort"},
            "jobParameters": {"cohort_definition_id": str(gi_id), "source_id": "1"},
        }
        self.state.batch_execution_queues[exec_id_2] = ["STOPPING", "STOPPED"]
        self.state.generation_current[(gi_id, 1)] = {
            "id": {"cohortDefinitionId": gi_id, "sourceId": 1},
            "status": "COMPLETE",
            "isValid": False,
            "isCanceled": False,
            "failMessage": "Invalidated by system",
            "startTime": self.state.tick_ms(),
        }
        self.state.requests.clear()
        seeder.run_seed(
            self._client(),
            self.manifest,
            share_roles=[],
            apply=True,
            poll_interval=0.0,
        )
        gen_idx_2 = next(
            i for i, (_, p) in enumerate(self.state.requests) if f"/cohortdefinition/{gi_id}/generate/" in p
        )
        detail_polls_before_gen = [
            p for _, p in self.state.requests[:gen_idx_2] if p == f"/WebAPI/job/execution/{exec_id_2}"
        ]
        self.assertGreaterEqual(len(detail_polls_before_gen), 2)
        self.assertEqual(self.state.batch_executions[exec_id_2]["status"], "STOPPED")

        # 4c. Missing/404 AND incomplete HTTP 200 job execution details MUST fail closed.
        self.state.batch_executions = {
            779: {
                "executionId": 779,
                "status": "STOPPING",
                "jobInstance": {"name": "generateCohort"},
                "jobParameters": {"cohort_definition_id": str(gi_id), "source_id": "1"},
            }
        }
        self.state.fail_job_detail_status = 404
        with self.assertRaisesRegex(seeder.SeederError, "returned HTTP 404"):
            seeder.run_seed(
                self._client(),
                self.manifest,
                share_roles=[],
                apply=True,
                regenerate=True,
                poll_interval=0.0,
            )
        self.state.fail_job_detail_status = None

        # HTTP 200 with {} (missing status) must fail closed.
        self.state.override_job_detail_body = {}
        with self.assertRaisesRegex(seeder.SeederError, "without a valid status"):
            seeder.run_seed(
                self._client(),
                self.manifest,
                share_roles=[],
                apply=True,
                regenerate=True,
                poll_interval=0.0,
            )

        # HTTP 200 with non-terminal status and empty/null/invalid jobParameters must fail closed
        # and NEVER call /generate/.
        for bad_body in (
            {"status": "STOPPING", "jobParameters": {}},
            {"status": "STOPPING", "jobParameters": {"cohort_definition_id": None, "source_id": None}},
            {"status": "STOPPING", "jobParameters": {"cohort_definition_id": "abc", "source_id": "1"}},
        ):
            self.state.requests.clear()
            self.state.override_job_detail_body = bad_body
            with self.subTest(bad_body=bad_body):
                with self.assertRaisesRegex(seeder.SeederError, "missing, null, or invalid jobParameters"):
                    seeder.run_seed(
                        self._client(),
                        self.manifest,
                        share_roles=[],
                        apply=True,
                        regenerate=True,
                        poll_interval=0.0,
                    )
                self.assertFalse(
                    any("/generate/" in p for _, p in self.state.requests),
                    f"Must not trigger /generate/ on bad jobParameters: {bad_body}",
                )
        self.state.override_job_detail_body = None

        # Malformed non-object (null) row in /WebAPI/job/execution content must fail closed
        # and NEVER call /generate/.
        self.state.requests.clear()
        self.state.inject_malformed_job_list_row = True
        with self.assertRaisesRegex(seeder.SeederError, "malformed non-object row"):
            seeder.run_seed(
                self._client(),
                self.manifest,
                share_roles=[],
                apply=True,
                regenerate=True,
                poll_interval=0.0,
            )
        self.assertFalse(any("/generate/" in p for _, p in self.state.requests))
        self.state.inject_malformed_job_list_row = False
        self.state.batch_executions.clear()

        # 5. Stuck RUNNING job times out cleanly and requests cancellation.
        self.state.cancel_delay_polls = 0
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


@unittest.skipIf(os.name == "nt", "POSIX umask, renameat2, FIFO, and flock tests")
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

        trainee_file = target / "my-notes.txt"
        trainee_file.write_text("keep me", encoding="utf-8")
        res2 = bootstrap.bootstrap_workshop(source=self.staged, home=self.home)
        self.assertEqual(res2.status, "up_to_date")
        self.assertEqual(trainee_file.read_text(encoding="utf-8"), "keep me")

    def test_rename_noreplace_refuses_competing_empty_directory_and_concurrent_publish(self):
        # 1. Competing EMPTY directory created immediately before renameat2(RENAME_NOREPLACE)
        #    must NOT be replaced (unlike os.rename, which would silently clobber an empty dir).
        competing_inode: list[int] = []

        def create_competing_empty_dir(_staged_copy: Path, target: Path) -> None:
            target.mkdir(mode=0o700)
            competing_inode.append(target.stat().st_ino)

        res = bootstrap.bootstrap_workshop(
            source=self.staged,
            home=self.home,
            target_name="race-target",
            _before_publish=create_competing_empty_dir,
        )
        target = self.home / "race-target"
        self.assertEqual(res.status, "unversioned_existing")
        # Exact same empty directory inode survived untouched (not replaced!).
        self.assertEqual(target.stat().st_ino, competing_inode[0])
        self.assertEqual(list(target.iterdir()), [])
        self.assertEqual(list(self.home.glob(".omop-workshop-tmp-*")), [])

        # 2. Concurrent threads publishing the same target serialize cleanly under flock
        #    AND preserve the caller's process-wide umask (0o022) while still creating 0700/0600 files.
        original_umask = os.umask(0o022)
        try:
            results: list[bootstrap.BootstrapResult] = []
            observed_umasks: list[int] = []
            errors: list[Exception] = []
            barrier = threading.Barrier(4)

            def worker():
                try:
                    barrier.wait()
                    results.append(
                        bootstrap.bootstrap_workshop(
                            source=self.staged, home=self.home, target_name="concurrent-target"
                        )
                    )
                    cur = os.umask(0o022)
                    os.umask(cur)
                    observed_umasks.append(cur)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            after_umask = os.umask(0o022)
            os.umask(after_umask)
        finally:
            os.umask(original_umask)

        self.assertEqual(errors, [])
        self.assertEqual(observed_umasks, [0o022, 0o022, 0o022, 0o022])
        self.assertEqual(after_umask, 0o022)
        statuses = sorted(r.status for r in results)
        self.assertEqual(statuses.count("created"), 1)
        self.assertEqual(statuses.count("up_to_date"), 3)
        concurrent_target = self.home / "concurrent-target"
        self.assertEqual(concurrent_target.stat().st_mode & 0o777, 0o700)
        self.assertEqual((concurrent_target / "WORKSHOP_VERSION").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.home / ".omop-workshop.lock").stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.home.glob(".omop-workshop-tmp-*")), [])

    def test_detects_stale_and_unversioned_existing_copies_without_overwriting(self):
        target = self.home / "omop-workshop"
        bootstrap.bootstrap_workshop(source=self.staged, home=self.home)
        (target / "trainee.txt").write_text("precious", encoding="utf-8")
        (target / "WORKSHOP_VERSION").write_text("2026.01.0\n", encoding="utf-8")

        res = bootstrap.bootstrap_workshop(source=self.staged, home=self.home)
        self.assertEqual(res.status, "stale")
        self.assertEqual(res.installed_version, "2026.01.0")
        self.assertEqual((target / "trainee.txt").read_text(encoding="utf-8"), "precious")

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

        (target / "WORKSHOP_VERSION").unlink()
        res_unver = bootstrap.bootstrap_workshop(source=self.staged, home=self.home)
        self.assertEqual(res_unver.status, "unversioned_existing")
        self.assertEqual((target / "trainee.txt").read_text(encoding="utf-8"), "precious")

    def test_rejects_ancestor_symlinks_fifos_traversal_and_interrupted_copy(self):
        with self.assertRaisesRegex(bootstrap.BootstrapError, "path traversal"):
            bootstrap.bootstrap_workshop(source=self.staged, home=self.home, target_name="../escape")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "inside HOME"):
            bootstrap.bootstrap_workshop(source=self.staged, home=self.home, target_name="/tmp/outside")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "inside HOME"):
            bootstrap.bootstrap_workshop(source=self.staged, home=self.home, target_name=".")

        # 1. Ancestor symlink in source path must be rejected BEFORE resolution.
        symlink_ancestor = self.root / "shared-link"
        symlink_ancestor.symlink_to(self.root / "shared")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "Refusing symlink path component"):
            bootstrap.bootstrap_workshop(
                source=symlink_ancestor / "workshop-cdm55", home=self.home, target_name="anc-test"
            )

        # 2. FIFO (named pipe) inside source tree must fail closed without blocking!
        fifo_src = self.root / "fifo-src"
        shutil.copytree(self.staged, fifo_src)
        os.mkfifo(fifo_src / "trap.fifo")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "Refusing non-regular file"):
            bootstrap.bootstrap_workshop(source=fifo_src, home=self.home, target_name="fifo-target")
        self.assertFalse((self.home / "fifo-target").exists())
        self.assertEqual(list(self.home.glob(".omop-workshop-tmp-*")), [])

        # 3. FIFO at WORKSHOP_VERSION must fail closed without blocking!
        fifo_ver_src = self.root / "fifo-ver-src"
        shutil.copytree(self.staged, fifo_ver_src)
        (fifo_ver_src / "WORKSHOP_VERSION").unlink()
        os.mkfifo(fifo_ver_src / "WORKSHOP_VERSION")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "Refusing non-regular file"):
            bootstrap.bootstrap_workshop(
                source=fifo_ver_src, home=self.home, target_name="fifo-ver-target"
            )

        # 4. Interrupted traversal (symlink mid-tree) leaves zero partial target and zero temp dirs.
        bad_src = self.root / "bad-src"
        shutil.copytree(self.staged, bad_src)
        (bad_src / "study" / "z-evil-link").symlink_to("/etc/passwd")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "Refusing symlink inside workshop source"):
            bootstrap.bootstrap_workshop(source=bad_src, home=self.home, target_name="fresh")
        self.assertFalse((self.home / "fresh").exists())
        self.assertEqual(list(self.home.glob(".omop-workshop-tmp-*")), [])

        # 5. Symlink target rejected.
        outside = self.root / "outside"
        outside.mkdir()
        (self.home / "link-target").symlink_to(outside)
        with self.assertRaisesRegex(bootstrap.BootstrapError, "Refusing symlink"):
            bootstrap.bootstrap_workshop(source=self.staged, home=self.home, target_name="link-target")

        # 6. Missing shared dir fails cleanly.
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
        # Ensure guide stays generic: no RFC1918 private IPs or hardcoded cluster URLs.
        self.assertIsNone(re.search(r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d+\.\d+\b", guide_text))
        self.assertNotIn("https://", guide_text)
        self.assertNotIn(".edu.au", guide_text.lower())


class LongitudinalNotebookTests(unittest.TestCase):
    def test_notebook_selects_the_omop_kernel(self):
        nb = json.loads(LONGITUDINAL_NB.read_text(encoding="utf-8"))
        kernel = nb["metadata"]["kernelspec"]
        self.assertEqual(kernel["name"], "omop")
        intro = "".join(next(c["source"] for c in nb["cells"] if c["id"] == "intro"))
        self.assertIn(f"`{kernel['display_name']}`", intro)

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

        setup_code = "".join(
            next(c["source"] for c in nb["cells"] if c["id"] == "setup")
        )
        ns: dict = {}
        exec(compile(setup_code, "setup", "exec"), ns)
        parsed_from_file = ns["parse_exercises_sql"](LONGITUDINAL_SQL.read_text(encoding="utf-8"))
        self.assertEqual(ns["EMBEDDED_EXERCISES"], parsed_from_file)

    def test_notebook_refuses_non_reader_role_and_skips_when_schema_absent(self):
        def make_fake_mod(db_user: str, tx_ro: str, schema_exists: bool):
            class FakeTx:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            class FakeCursor:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def execute(self, sql, params=None):
                    self._sql = sql

                def fetchone(self):
                    return (db_user, tx_ro, schema_exists)

            class FakeConn:
                def __init__(self):
                    self.read_only = False

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def transaction(self):
                    return FakeTx()

                def cursor(self):
                    return FakeCursor()

            mod = types.ModuleType("psycopg")
            mod.connect = lambda **kwargs: FakeConn()
            return mod

        # 1. Non-reader role (e.g. omop_etl) must be refused cleanly.
        scope_etl, outputs_etl = self._exec_notebook(
            make_fake_mod("omop_etl", "on", True), WORKSHOP_DIR
        )
        self.assertFalse(scope_etl["AVAILABLE"])
        self.assertIn("Refusing to run exercises as database role 'omop_etl'", scope_etl["STATUS_MESSAGE"])
        for cell_id, val in outputs_etl:
            if cell_id.startswith("exercise-") or cell_id in ("reconciliation", "integrity"):
                self.assertIsNone(val)

        # 2. Non-read-only transaction must be refused cleanly.
        scope_rw, _ = self._exec_notebook(
            make_fake_mod("omop_reader", "off", True), WORKSHOP_DIR
        )
        self.assertFalse(scope_rw["AVAILABLE"])
        self.assertIn("READ ONLY", scope_rw["STATUS_MESSAGE"])

        # 3. Missing training_longitudinal schema skips cleanly.
        scope_absent, outputs_absent = self._exec_notebook(
            make_fake_mod("omop_reader", "on", False), WORKSHOP_DIR
        )
        self.assertFalse(scope_absent["AVAILABLE"])
        self.assertIn("not installed", scope_absent["STATUS_MESSAGE"])
        for cell_id, val in outputs_absent:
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
                    self._rows = [("omop_reader", "on", True)]
                elif "transaction_read_only" in sql:
                    self._rows = [("omop_reader", "on")]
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
        ex2_html = by_id["exercise-2"]._repr_html_()
        self.assertIn("<td>1118084</td>", ex2_html)
        self.assertIn("<td>1,745</td>", ex2_html)
        self.assertIn("<td>0</td>", ex2_html)
        self.assertIn("<td>&lt;5</td>", ex2_html)

        ex4_rows = by_id["exercise-4"].rows
        self.assertEqual(ex4_rows[0], ["condition", "2", "<5", "<5"])
        self.assertEqual(ex4_rows[1], ["condition", "0", "436", "400"])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Integration test: run the rendered Alloy loki.process.common pipeline in Docker
and verify Bearer/query/JSON secret redaction and JSON/logfmt/glog level parsing."""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOY_IMAGE = (
    "docker.io/grafana/alloy:v1.15.0"
    "@sha256:579582bce40049f2e27bd1e445000689c907a41f0495cb0d0c7f65609316ba7c"
)


def extract_common_block() -> str:
    rendered = subprocess.check_output(
        ["helm", "template", "monitor", str(ROOT / "charts/monitoring"), "-n", "monitoring"],
        text=True,
    )
    docs = [d for d in yaml.safe_load_all(rendered) if d]
    cm = next(
        d for d in docs
        if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "monitor-alloy"
    )
    cfg = cm["data"]["config.alloy"]
    start = cfg.index('loki.process "common" {')
    end = cfg.index('\nloki.relabel "kubernetes"', start)
    block = cfg[start:end].strip()
    return block.replace(
        "forward_to = [loki.relabel.job.receiver]",
        "forward_to = [loki.echo.out.receiver]",
    )


def main() -> int:
    block = extract_common_block()
    td = pathlib.Path(tempfile.mkdtemp(prefix="alloy-ci-", dir="/tmp"))
    os.chmod(td, 0o755)
    cid = None
    try:
        (td / "test.alloy").write_text(
            'local.file_match "t" { path_targets = [{"__path__" = "/data/in.log", "container" = "hub"}] }\n'
            'loki.source.file "t" { targets = local.file_match.t.targets\n'
            '  forward_to = [loki.process.common.receiver] }\n'
            f"{block}\n"
            'loki.echo "out" { }\n'
        )
        (td / "in.log").write_text(
            "\n".join(
                [
                    "2026-12-19T04:00:00.000000000Z stdout F I1219 04:00:00.123456 1 auth.go:42] Authorization: Bearer SECRETPLAIN000",
                    "2026-12-19T04:00:01.000000000Z stdout F GET /callback?token=SECRETQUERY123&code=SECRETCODE789&access_token=SECRETAT111 HTTP/1.1",
                    '2026-12-19T04:00:02.000000000Z stdout F {"time":"2026-12-19T04:00:02Z","level":"WARN","msg":"oauth exchange {\\"access_token\\":\\"SECRETJSON999\\",\\"refresh_token\\":\\"SECRETREF888\\"}"}',
                    '2026-12-19T04:00:03.000000000Z stdout F ts=2026-12-19T04:00:03Z level=error msg="plain logfmt line with ?client_secret=SECRETCS777"',
                ]
            )
            + "\n"
        )
        os.chmod(td / "test.alloy", 0o644)
        os.chmod(td / "in.log", 0o644)

        cid = subprocess.check_output(
            [
                "docker", "run", "-d",
                "-v", f"{td}:/data:ro",
                ALLOY_IMAGE,
                "run", "/data/test.alloy", "--storage.path=/tmp/alloy-data",
            ],
            text=True,
        ).strip()

        out = ""
        for _ in range(15):
            time.sleep(1)
            res = subprocess.run(["docker", "logs", cid], capture_output=True, text=True)
            out = res.stdout + res.stderr
            if out.count("[REDACTED]") >= 4:
                break

        print(out)

        secrets = (
            "SECRETPLAIN000",
            "SECRETQUERY123",
            "SECRETCODE789",
            "SECRETAT111",
            "SECRETJSON999",
            "SECRETREF888",
            "SECRETCS777",
        )
        for secret in secrets:
            if secret in out:
                print(f"ERROR: Secret leaked in Alloy output: {secret}", file=sys.stderr)
                return 1
        if "failed to decode logfmt" in out:
            print("ERROR: Alloy emitted logfmt decode error on non-logfmt line", file=sys.stderr)
            return 1
        if "Authorization: Bearer [REDACTED]" not in out:
            print("ERROR: Expected Bearer token redaction in Alloy output", file=sys.stderr)
            return 1
        if out.count("[REDACTED]") < 6:
            print("ERROR: Expected >= 6 redacted tokens in Alloy output", file=sys.stderr)
            return 1
        for expected_level in ("info", "warning", "error"):
            if not re.search(rf'level=\\?"{expected_level}\\?"', out):
                print(f"ERROR: Expected normalized level {expected_level} in Alloy output", file=sys.stderr)
                return 1
        print("OK: Alloy redaction and JSON/logfmt/glog pipeline verified.")
        return 0
    finally:
        if cid:
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

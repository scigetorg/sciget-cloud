#!/usr/bin/env python3
"""Build an offline sciget catalog mirror for egressLockdown JupyterHub sessions.

Fetches `domains.json` and the selected domains' `apps.json` and `eessi.json`
manifests from either an HTTPS upstream (default:
https://apps-catalog.scigetorg.workers.dev/domains.json) or a local apps-catalog
directory (`--source-dir`), rewrites `appJsonUrl` and `eessiCatalogUrl` to flat
local relative filenames (`<domain>-apps.json`, `<domain>-eessi.json`), and
writes either:
  - `--output-dir`: a read-only directory suitable for NFS (`omop-shared-nfs`
    `/export/sciget-catalog`), and/or
  - `--output-configmap`: a Kubernetes ConfigMap YAML manifest ready to apply
    into namespace `jupyter` for `jupyter.offlineScigetCatalog.existingConfigMap`.

Because `sciget` resolves local paths in `/etc/sciget/catalogs.json` relative
to `domains.json` without any network calls, notebooks running under
`egressLockdown` can run `sciget refresh`, `sciget find`, and launch CVMFS
containers completely offline.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

DEFAULT_DOMAINS_URL = "https://apps-catalog.scigetorg.workers.dev/domains.json"
DEFAULT_DOMAINS = ("omop", "datascience")
MAX_CONFIGMAP_BYTES = 900 * 1024  # Safe margin below Kubernetes 1 MiB etcd object limit.
SAFE_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


def _read_https_json(url: str, timeout: float, max_bytes: int = 10 * 1024 * 1024) -> bytes:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Refusing non-HTTPS catalog URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Refusing URL with embedded credentials: {url!r}")
    req = Request(url, headers={"User-Agent": "sciget-cloud-catalog-mirror/1.0"})
    with urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"GET {url} returned HTTP {resp.status}")
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise RuntimeError(f"{url} exceeds maximum allowed size ({max_bytes} bytes)")
    json.loads(data.decode("utf-8"))
    return data


def _read_local_json(path: Path) -> bytes:
    data = path.read_bytes()
    json.loads(data.decode("utf-8"))
    return data


def build_offline_bundle(
    domains_to_mirror: list[str],
    source_url: str | None = None,
    source_dir: str | None = None,
    timeout: float = 20.0,
) -> dict[str, str]:
    """Return a flat mapping of filename -> JSON text for the offline mirror."""
    if bool(source_url) == bool(source_dir):
        raise ValueError("Provide exactly one of source_url or source_dir")
    if not domains_to_mirror:
        raise ValueError("At least one domain must be selected")
    for dom in domains_to_mirror:
        if not SAFE_DOMAIN_RE.match(dom):
            raise ValueError(f"Invalid domain name: {dom!r}")

    if source_dir:
        base_dir = Path(source_dir).resolve()
        raw_domains = _read_local_json(base_dir / "domains.json")
    else:
        assert source_url is not None
        raw_domains = _read_https_json(source_url, timeout=timeout)

    domains_doc: dict[str, Any] = json.loads(raw_domains.decode("utf-8"))
    all_domains = domains_doc.get("domains")
    if not isinstance(all_domains, dict):
        raise ValueError("domains.json is missing top-level 'domains' object")

    files: dict[str, str] = {}
    rewritten_domains: dict[str, Any] = {}

    for dom in domains_to_mirror:
        if dom not in all_domains or not isinstance(all_domains[dom], dict):
            raise ValueError(f"Domain {dom!r} not found in domains.json")
        meta = dict(all_domains[dom])

        for field_name, suffix in (("appJsonUrl", "apps.json"), ("eessiCatalogUrl", "eessi.json")):
            ref = meta.get(field_name)
            if not ref:
                continue
            flat_name = f"{dom}-{suffix}"
            if source_dir:
                local_rel = Path(dom) / suffix
                local_path = Path(source_dir).resolve() / local_rel
                if not local_path.is_file():
                    raise FileNotFoundError(f"Missing local catalog file: {local_path}")
                payload = _read_local_json(local_path)
            else:
                assert source_url is not None
                resolved_url = urljoin(source_url, str(ref))
                payload = _read_https_json(resolved_url, timeout=timeout)
            files[flat_name] = payload.decode("utf-8")
            meta[field_name] = flat_name

        rewritten_domains[dom] = meta

    out_domains = {
        "schemaVersion": domains_doc.get("schemaVersion", 1),
        "domains": rewritten_domains,
    }
    files["domains.json"] = json.dumps(out_domains, indent=2, sort_keys=True) + "\n"
    return files


def render_configmap_yaml(
    files: dict[str, str],
    name: str,
    namespace: str,
) -> str:
    total_bytes = sum(len(v.encode("utf-8")) for v in files.values())
    if total_bytes > MAX_CONFIGMAP_BYTES:
        raise ValueError(
            f"Offline catalog bundle is {total_bytes} bytes, exceeding safe ConfigMap limit "
            f"({MAX_CONFIGMAP_BYTES} bytes); use --output-dir on a shared read-only PVC instead"
        )
    lines = [
        "apiVersion: v1",
        "kind: ConfigMap",
        "metadata:",
        f"  name: {json.dumps(name)}",
        f"  namespace: {json.dumps(namespace)}",
        "  labels:",
        '    app.kubernetes.io/name: jupyterhub',
        '    app.kubernetes.io/component: offline-sciget-catalog',
        "data:",
    ]
    for key in sorted(files):
        # Emit JSON-encoded single-line string value: valid YAML 1.2, zero indentation ambiguity.
        lines.append(f"  {key}: {json.dumps(files[key])}")
    return "\n".join(lines) + "\n"


def write_output_dir(files: dict[str, str], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o755)
    for key, content in sorted(files.items()):
        tmp = out_dir / f".{key}.tmp.{os.getpid()}"
        dst = out_dir / key
        tmp.write_text(content, encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, dst)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Build an offline sciget catalog mirror for egressLockdown JupyterHub sessions."
    )
    src = p.add_mutually_exclusive_group()
    src.add_argument(
        "--domains-url",
        default=None,
        help=f"Upstream HTTPS domains.json URL (default: {DEFAULT_DOMAINS_URL})",
    )
    src.add_argument(
        "--source-dir",
        default=None,
        help="Local apps-catalog checkout directory containing domains.json and <domain>/{apps,eessi}.json",
    )
    p.add_argument(
        "--domains",
        default=",".join(DEFAULT_DOMAINS),
        help="Comma-separated domain names to mirror (default: omop,datascience)",
    )
    p.add_argument("--output-dir", default=None, help="Directory to write flat offline catalog JSON files")
    p.add_argument(
        "--output-configmap",
        default=None,
        help="Path to write a Kubernetes ConfigMap YAML manifest (or '-' for stdout)",
    )
    p.add_argument("--configmap-name", default="omop-sciget-catalog", help="ConfigMap metadata.name")
    p.add_argument("--namespace", default="jupyter", help="ConfigMap metadata.namespace")
    p.add_argument("--timeout", type=float, default=20.0, help="HTTP fetch timeout in seconds")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.output_dir and not args.output_configmap:
        raise SystemExit("Specify at least one of --output-dir or --output-configmap")
    domains = [d.strip() for d in args.domains.split(",") if d.strip()]
    source_url = None if args.source_dir else (args.domains_url or DEFAULT_DOMAINS_URL)
    files = build_offline_bundle(
        domains_to_mirror=domains,
        source_url=source_url,
        source_dir=args.source_dir,
        timeout=args.timeout,
    )
    if args.output_dir:
        write_output_dir(files, Path(args.output_dir))
        print(
            f"Wrote {len(files)} offline catalog files ({sum(len(v) for v in files.values())} bytes) to {args.output_dir}",
            file=sys.stderr,
        )
    if args.output_configmap:
        manifest = render_configmap_yaml(files, name=args.configmap_name, namespace=args.namespace)
        if args.output_configmap == "-":
            sys.stdout.write(manifest)
        else:
            out_path = Path(args.output_configmap)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(manifest, encoding="utf-8")
            print(f"Wrote ConfigMap manifest to {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

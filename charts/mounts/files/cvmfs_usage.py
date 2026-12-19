#!/usr/bin/env python3
"""Count CVMFS container catalog fetches seen in the Squid access log."""
import os
import re
import sqlite3
import threading
import time
import urllib.request
import zlib
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CATALOG_URL = re.compile(r"/cvmfs/([^/]+)/data/([0-9a-f]{2})/([^/?]+)C$")
CONTAINERS = "/containers/"
MAX_CATALOG_BYTES = 64 * 1024 * 1024
MAX_PENDING = 10_000


def _escape_prom_label(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _decompress_bounded(data, max_bytes=MAX_CATALOG_BYTES):
    dec = zlib.decompressobj()
    out = dec.decompress(data, max_bytes + 1)
    if len(out) > max_bytes or dec.unconsumed_tail:
        raise ValueError(f"decompressed catalog exceeds {max_bytes} bytes")
    tail = dec.flush()
    if len(out) + len(tail) > max_bytes:
        raise ValueError(f"decompressed catalog exceeds {max_bytes} bytes")
    return out + tail


def parse_line(line):
    """Return (repo, catalog hash) for a successful catalog GET, else None."""
    fields = line.split()
    if len(fields) < 7 or fields[5] != "GET" or not fields[3].endswith("/200"):
        return None
    m = CATALOG_URL.search(fields[6])
    return (m.group(1), m.group(2) + m.group(3)) if m else None


def fetch_catalog_paths(get, base):
    """Map catalog hash to path for the root, /containers and its children."""
    def nested(h):
        db = sqlite3.connect(":memory:")
        db.deserialize(_decompress_bounded(get(f"{base}/data/{h[:2]}/{h[2:]}C")))
        return db.execute("SELECT path, sha1 FROM nested_catalogs").fetchall()

    manifest = get(f"{base}/.cvmfspublished").split(b"\n--", 1)[0].decode()
    root = next(line[1:] for line in manifest.splitlines() if line.startswith("C"))
    paths = {root: ""}
    for path, h in nested(root):
        paths[h] = path
        if path == CONTAINERS.rstrip("/"):
            paths.update((sub_h, sub_path) for sub_path, sub_h in nested(h))
    return paths


class Usage:
    """Fetch counters keyed by container, with hashes waiting for a lookup."""

    def __init__(self, repo, pending_ttl=6 * 3600):
        self.repo = repo
        self.pending_ttl = pending_ttl
        self.paths = {}
        self.fetches = Counter()
        self.unresolved = 0
        self.pending = []
        self.last_lookup = 0.0
        self.lock = threading.Lock()

    def observe(self, catalog_hash, when):
        with self.lock:
            if catalog_hash in self.paths:
                self._count(catalog_hash, 1)
            elif len(self.pending) < MAX_PENDING:
                self.pending.append((catalog_hash, when))
            else:
                self.unresolved += 1

    def apply_lookup(self, paths, when):
        """Merge a fresh lookup and settle the pending hashes it resolves.

        Mirrors can serve a newer revision than the lookup's, so an unknown
        hash stays pending for pending_ttl before it counts as unresolved.
        """
        with self.lock:
            self.paths.update(paths)
            for catalog_hash in paths:
                self._count(catalog_hash, 0)
            waiting = []
            for catalog_hash, seen in self.pending:
                if catalog_hash in self.paths:
                    self._count(catalog_hash, 1)
                elif when - seen >= self.pending_ttl:
                    self.unresolved += 1
                else:
                    waiting.append((catalog_hash, seen))
            self.pending = waiting
            self.last_lookup = when

    def _count(self, catalog_hash, n):
        path = self.paths[catalog_hash]
        if path.startswith(CONTAINERS) and "/" not in path[len(CONTAINERS):]:
            self.fetches[path[len(CONTAINERS):]] += n

    def render(self):
        with self.lock:
            r = _escape_prom_label(self.repo)
            lines = [
                "# HELP cvmfs_container_catalog_fetches_total Successful Squid fetches of a container's CVMFS catalog.",
                "# TYPE cvmfs_container_catalog_fetches_total counter",
                *(f'cvmfs_container_catalog_fetches_total{{repo="{r}",container="{_escape_prom_label(c)}"}} {n}'
                  for c, n in sorted(self.fetches.items()) if self.last_lookup),
                "# HELP cvmfs_container_catalog_unresolved_total Catalog fetches whose hash no lookup resolved.",
                "# TYPE cvmfs_container_catalog_unresolved_total counter",
                f'cvmfs_container_catalog_unresolved_total{{repo="{r}"}} {self.unresolved}',
                "# HELP cvmfs_container_catalog_lookup_timestamp_seconds Time of the last successful catalog lookup.",
                "# TYPE cvmfs_container_catalog_lookup_timestamp_seconds gauge",
                f'cvmfs_container_catalog_lookup_timestamp_seconds{{repo="{r}"}} {self.last_lookup}',
            ]
        return "\n".join(lines) + "\n"


def follow(path):
    """Yield lines from the start of path forever, or None while idle."""
    f, buf = None, ""
    while True:
        if f is None:
            try:
                f = open(path, errors="replace")
            except FileNotFoundError:
                yield None
                time.sleep(1)
                continue
        chunk = f.readline()
        if chunk:
            buf += chunk
            if buf.endswith("\n"):
                yield buf
                buf = ""
            continue
        try:
            st = os.stat(path)
            rotated = st.st_ino != os.fstat(f.fileno()).st_ino or st.st_size < f.tell()
        except FileNotFoundError:
            rotated = True
        if rotated:
            f.close()
            f, buf = None, ""
        yield None
        time.sleep(1)


def main():
    base = os.environ["CVMFS_REPO_URL"].rstrip("/")
    repo = base.rsplit("/", 1)[1]
    log_path = os.environ.get("ACCESS_LOG", "/var/log/squid/access.log")
    min_interval = int(os.environ.get("LOOKUP_MIN_INTERVAL_SECONDS", "300"))
    max_interval = int(os.environ.get("LOOKUP_INTERVAL_SECONDS", "3600"))
    usage = Usage(repo)

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != "/metrics":
                self.send_response(404)
                self.end_headers()
                return
            body = usage.render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.end_headers()
            self.wfile.write(body)

    get = lambda url: urllib.request.urlopen(url, timeout=60).read()
    last_attempt, ok, serving = float("-inf"), False, False
    for line in follow(log_path):
        # Serve only once the backlog is counted: a scrape of a partial
        # recount after a restart reads as a reset and double counts. For the
        # same reason render() holds the counters back until a lookup worked.
        if line is None and not serving:
            server = ThreadingHTTPServer(("", int(os.environ.get("PORT", "9100"))), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            serving = True
        now = time.time()
        hit = parse_line(line) if line else None
        if hit and hit[0] == repo:
            usage.observe(hit[1], now)
        if now - last_attempt >= (max_interval if ok and not usage.pending else min_interval):
            last_attempt = now
            try:
                usage.apply_lookup(fetch_catalog_paths(get, base), now)
                ok = True
            except Exception as e:
                ok = False
                print(f"catalog lookup failed: {e!r}", flush=True)


if __name__ == "__main__":
    main()

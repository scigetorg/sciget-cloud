import importlib.util
import sqlite3
import tempfile
import unittest
from unittest import mock
import zlib
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / "files" / "cvmfs_usage.py"
SPEC = importlib.util.spec_from_file_location("cvmfs_usage", MODULE_PATH)
usage_mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(usage_mod)

REPO = "neurodesk.ardc.edu.au"
BASE = f"http://stratum1.test/cvmfs/{REPO}"
ROOT = "af8aba1e62c0c21df4c401681b4feaf0bf5c7bc2"
CONTAINERS = "045a0950d95ae3f1ddd86a0712ced1e6db6b08ea"
OTHER = "1111111111111111111111111111111111111111"
FSL = "0d46a989450e29d1b7396c943c420486fd56ad35"
CONN = "6facacdf12f1f0c09cf81d76999bdb6cad79a186"

CATALOG_LINE = (
    "1794980190.502     31 172.16.3.189 TCP_MISS/200 1356985 GET "
    f"http://cvmfs-sydney.neurodesk.org/cvmfs/{REPO}/data/af/8aba1e62c0c21df4c401681b4feaf0bf5c7bc2C "
    "- HIER_DIRECT/203.0.113.90 application/octet-stream\n"
)


def catalog(nested):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE nested_catalogs (path TEXT, sha1 TEXT, size INTEGER)")
    db.executemany("INSERT INTO nested_catalogs VALUES (?, ?, 0)", nested)
    return zlib.compress(db.serialize())


def stratum1(root, catalogs):
    objects = {f"{BASE}/.cvmfspublished": f"C{root}\nR123\nN{REPO}\n--\nsig\n".encode()}
    for h, nested in catalogs.items():
        objects[f"{BASE}/data/{h[:2]}/{h[2:]}C"] = catalog(nested)
    return objects.__getitem__


def metrics(usage):
    out = {}
    for line in usage.render().splitlines():
        if not line.startswith("#"):
            name, value = line.rsplit(" ", 1)
            out[name] = float(value)
    return out


def fetches(container):
    return f'cvmfs_container_catalog_fetches_total{{repo="{REPO}",container="{container}"}}'


UNRESOLVED = f'cvmfs_container_catalog_unresolved_total{{repo="{REPO}"}}'


class ParseLineTest(unittest.TestCase):
    def test_successful_catalog_fetch(self):
        self.assertEqual(usage_mod.parse_line(CATALOG_LINE), (REPO, ROOT))

    def test_ignores_other_lines(self):
        for line in [
            CATALOG_LINE.replace("TCP_MISS/200", "TCP_MISS/404"),
            "1794980138.776      0 172.16.0.190 NONE_NONE/000 0 - error:transaction-end-before-headers - HIER_NONE/- -",
            "1794980338.941    192 172.16.0.225 TCP_MISS/200 1142 GET http://s1.test/cvmfs/"
            "cvmfs-config.cern.ch/data/40/8697f21d2281270150768c856822d20bb20c76 - HIER_DIRECT/1.2.3.4 -",
            f"1794980190.338     19 172.16.3.189 TCP_MISS/200 1107 GET http://s1.test/cvmfs/{REPO}/.cvmfspublished - HIER_DIRECT/1.2.3.4 -",
            "",
        ]:
            self.assertIsNone(usage_mod.parse_line(line), line)


class CatalogLookupTest(unittest.TestCase):
    def test_maps_container_catalogs_from_stratum1(self):
        get = stratum1(ROOT, {
            ROOT: [("/containers", CONTAINERS), ("/other", OTHER)],
            CONTAINERS: [("/containers/fsl_6.0.3_20200905", FSL), ("/containers/conn_20b_20210109", CONN)],
        })
        self.assertEqual(usage_mod.fetch_catalog_paths(get, BASE), {
            ROOT: "",
            CONTAINERS: "/containers",
            OTHER: "/other",
            FSL: "/containers/fsl_6.0.3_20200905",
            CONN: "/containers/conn_20b_20210109",
        })


class UsageTest(unittest.TestCase):
    PATHS = {ROOT: "", CONTAINERS: "/containers", FSL: "/containers/fsl_6.0.3_20200905"}

    def test_counts_known_container_and_ignores_other_catalogs(self):
        usage = usage_mod.Usage(REPO)
        usage.apply_lookup(self.PATHS, 1000.0)
        for h in [FSL, FSL, ROOT, CONTAINERS]:
            usage.observe(h, 0.0)
        self.assertEqual(metrics(usage), {
            fetches("fsl_6.0.3_20200905"): 2,
            UNRESOLVED: 0,
            f'cvmfs_container_catalog_lookup_timestamp_seconds{{repo="{REPO}"}}': 1000.0,
        })

    def test_unknown_hash_counts_once_after_it_resolves(self):
        usage = usage_mod.Usage(REPO)
        usage.apply_lookup(self.PATHS, 1000.0)
        usage.observe(CONN, 0.0)
        usage.observe(CONN, 0.0)
        self.assertNotIn(fetches("conn_20b_20210109"), metrics(usage))
        usage.apply_lookup({CONN: "/containers/conn_20b_20210109"}, 2000.0)
        usage.apply_lookup({CONN: "/containers/conn_20b_20210109"}, 3000.0)
        usage.observe(CONN, 0.0)
        self.assertEqual(metrics(usage)[fetches("conn_20b_20210109")], 3)
        self.assertEqual(metrics(usage)[UNRESOLVED], 0)

    def test_unknown_hash_counts_as_unresolved_once(self):
        usage = usage_mod.Usage(REPO, pending_ttl=1500)
        usage.observe(OTHER, 0.0)
        usage.apply_lookup(self.PATHS, 1000.0)
        self.assertEqual(metrics(usage)[UNRESOLVED], 0)
        usage.observe(OTHER, 1900.0)
        usage.apply_lookup(self.PATHS, 2000.0)
        self.assertEqual(metrics(usage)[UNRESOLVED], 1)
        usage.apply_lookup({OTHER: "/containers/late_1.0_20260101"}, 3000.0)
        self.assertEqual(metrics(usage)[UNRESOLVED], 1)
        self.assertEqual(metrics(usage)[fetches("late_1.0_20260101")], 1)

    def test_exports_zero_for_known_containers_only_after_a_lookup(self):
        usage = usage_mod.Usage(REPO)
        self.assertEqual(set(metrics(usage)), {
            UNRESOLVED, f'cvmfs_container_catalog_lookup_timestamp_seconds{{repo="{REPO}"}}'})
        usage.apply_lookup(self.PATHS, 1000.0)
        self.assertEqual(metrics(usage)[fetches("fsl_6.0.3_20200905")], 0)

    def test_keeps_hashes_of_republished_containers(self):
        usage = usage_mod.Usage(REPO)
        usage.apply_lookup(self.PATHS, 1000.0)
        usage.apply_lookup({CONN: "/containers/fsl_6.0.3_20200905"}, 2000.0)
        usage.observe(FSL, 0.0)
        usage.observe(CONN, 0.0)
        self.assertEqual(metrics(usage)[fetches("fsl_6.0.3_20200905")], 2)

    def test_decompress_bounded_rejects_oversized_payload(self):
        payload = zlib.compress(b"A" * 2048)
        self.assertEqual(len(usage_mod._decompress_bounded(payload, max_bytes=2048)), 2048)
        with self.assertRaises(ValueError):
            usage_mod._decompress_bounded(payload, max_bytes=1024)

    def test_render_escapes_prometheus_labels(self):
        usage = usage_mod.Usage(REPO)
        usage.apply_lookup({FSL: '/containers/bad"name\nfake_metric 1'}, 1000.0)
        rendered = usage.render()
        self.assertNotIn("\nfake_metric 1", rendered)
        self.assertIn(r'container="bad\"name\nfake_metric 1"', rendered)

    def test_observe_overflow_past_max_pending_increments_unresolved(self):
        usage = usage_mod.Usage(REPO)
        usage.apply_lookup(self.PATHS, 1000.0)
        with mock.patch.object(usage_mod, "MAX_PENDING", 3):
            for idx in range(5):
                usage.observe(f"{idx:040x}", float(idx))
            # Known hashes still count even when the pending buffer is full.
            usage.observe(FSL, 10.0)

        self.assertEqual(len(usage.pending), 3)
        self.assertEqual(metrics(usage)[UNRESOLVED], 2)
        self.assertEqual(metrics(usage)[fetches("fsl_6.0.3_20200905")], 1)


class FollowTest(unittest.TestCase):
    def test_follow_buffers_partial_lines_and_handles_truncation_and_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "access.log"
            log_path.write_text("partial-", encoding="utf-8")

            with mock.patch.object(usage_mod.time, "sleep"):
                gen = usage_mod.follow(str(log_path))
                try:
                    # Partial line without trailing newline is buffered, not emitted.
                    self.assertIsNone(next(gen))

                    # Completing the line emits the combined line.
                    with log_path.open("a", encoding="utf-8") as fh:
                        fh.write("line-1\n")
                    self.assertEqual(next(gen), "partial-line-1\n")
                    self.assertIsNone(next(gen))

                    # Log truncation (size < tell) triggers reopen from offset 0.
                    log_path.write_text("short\n", encoding="utf-8")
                    self.assertIsNone(next(gen))
                    self.assertEqual(next(gen), "short\n")

                    # Log rotation (new inode at same path) triggers reopen and reads new file.
                    rotated = Path(tmp) / "access.log.1"
                    log_path.rename(rotated)
                    log_path.write_text("after-rotate\n", encoding="utf-8")
                    self.assertIsNone(next(gen))
                    self.assertEqual(next(gen), "after-rotate\n")

                    # Unlinking lets follow() close its open file handle cleanly before gen.close().
                    log_path.unlink()
                    self.assertIsNone(next(gen))
                finally:
                    gen.close()


if __name__ == "__main__":
    unittest.main()

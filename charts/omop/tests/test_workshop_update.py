"""Check the narrow CDM 5.5 update against both public workshop releases."""

from hashlib import sha256
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "workshop_update", ROOT / "charts/omop/files/workshop_update.py"
)
update = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(update)


def originals():
    data = {}
    for name, old, new, changes in update.UPDATES:
        value = (ROOT / "examples/omop-vre/workshop" / name).read_bytes()
        assert sha256(value).hexdigest() == new
        for before, after in reversed(changes):
            assert value.count(after) == 1
            value = value.replace(after, before, 1)
        assert sha256(value).hexdigest() == old
        data[name] = value
    return data


class FileChecks(unittest.TestCase):
    def test_release_inputs_and_stamp_order(self):
        self.assertEqual(list(originals()), [
            "Longitudinal exercises.ipynb", "START_HERE.md", "WORKSHOP_VERSION"
        ])


@unittest.skipUnless(os.name == "posix", "The staging container is Linux")
class WorkshopUpdate(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        for name, data in originals().items():
            path = self.folder / name
            path.write_bytes(data)
            path.chmod(0o644)
        self.other = self.folder / "unchanged.txt"
        self.other.write_bytes(b"unchanged")

    def test_update_and_retry(self):
        self.assertEqual(update.publish(self.folder), 3)
        self.assertEqual(update.publish(self.folder), 0)
        for name, _, new, _ in update.UPDATES:
            self.assertEqual(update.digest((self.folder / name).read_bytes()), new)
        self.assertEqual(self.other.read_bytes(), b"unchanged")
        self.assertEqual(len(list(self.folder.iterdir())), 4)

    def test_custom_guide_prevents_every_write(self):
        (self.folder / "START_HERE.md").write_bytes(b"custom guide")
        inputs = {f.name: f.read_bytes() for f in self.folder.iterdir()}
        with self.assertRaises(ValueError):
            update.publish(self.folder)
        self.assertEqual(inputs, {f.name: f.read_bytes() for f in self.folder.iterdir()})

    def test_link_rejected(self):
        link = self.folder / "WORKSHOP_VERSION"
        link.unlink()
        link.symlink_to(self.other)
        with self.assertRaises(ValueError):
            update.publish(self.folder)
        self.assertEqual(self.other.read_bytes(), b"unchanged")

    def test_return_after_interrupted_publish(self):
        replace = os.replace

        def fault(src, dest):
            if dest.name == "START_HERE.md":
                raise OSError("simulated interruption")
            replace(src, dest)

        with mock.patch.object(update.os, "replace", side_effect=fault):
            with self.assertRaises(OSError):
                update.publish(self.folder)
        self.assertEqual((self.folder / "WORKSHOP_VERSION").read_bytes(), b"2026.12.1\n")
        self.assertEqual(len(list(self.folder.iterdir())), 4)
        self.assertEqual(update.publish(self.folder), 2)
        self.assertEqual(update.publish(self.folder), 0)

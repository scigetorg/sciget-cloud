"""Test that no string in the values can change the structure of the chart's manifests."""

import json
import subprocess
import unittest
from pathlib import Path

import yaml

CHART = Path(__file__).parent / "src/charts/cryptbridge-csi"
HOSTILE = {
    "a comma": "/s, subPath: x",
    "a comment": "x #y",
    "a mapping": "x: y",
    "more lines": "x\n        - name: more\n---\nkind: Pod",
}


def fill(values, text):
    """Put text into every string of the values."""
    if isinstance(values, dict):
        return {key: fill(value, text) for key, value in values.items()}
    if isinstance(values, list):
        return [fill(value, text) for value in values]
    return text if isinstance(values, str) else values


def replace(manifest, old, new):
    if isinstance(manifest, dict):
        return {key: replace(value, old, new) for key, value in manifest.items()}
    if isinstance(manifest, list):
        return [replace(value, old, new) for value in manifest]
    return manifest.replace(old, new) if isinstance(manifest, str) else manifest


def decode(manifest):
    """Decode the JSON in the tolerations argument, so that its strings are compared too."""
    if isinstance(manifest, dict):
        return {key: decode(value) for key, value in manifest.items()}
    if isinstance(manifest, list):
        return [decode(value) for value in manifest]
    prefix = "--helper-tolerations="
    if isinstance(manifest, str) and manifest.startswith(prefix):
        return {prefix: json.loads(manifest.removeprefix(prefix))}
    return manifest


def render(text, digest):
    values = fill(yaml.safe_load((CHART / "values.yaml").read_text()), text)
    values["storageClass"].update(enabled=True, annotations={"note": text})
    values["unverifiedBackingDrivers"] = [text]
    if not digest:
        values["image"]["digest"] = ""
    res = subprocess.run(
        ["helm", "template", "cryptbridge", str(CHART), "--namespace", "cryptbridge-system",
         "--kube-version", "1.37.4", "--values", "-"],
        input=json.dumps(values), check=True, capture_output=True, text=True,
    )
    return decode(list(yaml.safe_load_all(res.stdout)))


class ChartTest(unittest.TestCase):
    def test_a_value_stays_one_string(self):
        for digest in (True, False):
            plain = render("PLAIN", digest)
            self.assertIn("'--helper-tolerations=': [{'effect': 'PLAIN'", str(plain))
            for name, text in HOSTILE.items():
                with self.subTest(name, digest=digest):
                    self.assertEqual(render(text, digest), replace(plain, "PLAIN", text))


if __name__ == "__main__":
    unittest.main()

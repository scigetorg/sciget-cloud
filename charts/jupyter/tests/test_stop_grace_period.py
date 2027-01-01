"""A stopped session gets time to shut down before Kubernetes kills it."""

from pathlib import Path
import unittest

import yaml

VALUES = Path(__file__).resolve().parents[1] / "values.yaml"
# Longest the session images let their databases take to stop.
SERVICES_STOP_SECONDS = 25


class StopGracePeriodTests(unittest.TestCase):
    def test_stop_outlasts_the_session_services(self):
        config = yaml.safe_load(VALUES.read_text())["jupyterhub"]["hub"]["config"]
        # KubeSpawner sends this with every delete, over the pod's own
        # terminationGracePeriodSeconds, and defaults to 1.
        grace = config["KubeSpawner"].get("delete_grace_period", 1)
        self.assertGreater(grace, SERVICES_STOP_SECONDS)


if __name__ == "__main__":
    unittest.main()

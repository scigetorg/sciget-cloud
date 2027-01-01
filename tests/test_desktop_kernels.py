"""Check the release runner's isolation and failure behavior without a Docker daemon."""

from pathlib import Path
import importlib.util
import subprocess
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_desktop_kernels.py"
SPEC = importlib.util.spec_from_file_location("check_desktop_kernels", SCRIPT)
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)
IMAGE = "ghcr.io/scigetorg/omopdesktop:test@sha256:" + "a" * 64


class DesktopKernelCheckTest(unittest.TestCase):
    def test_invalid_input_never_reaches_helm_or_docker(self):
        with patch.object(CHECK, "render_policies") as render, patch.object(CHECK.subprocess, "run") as run:
            for bad in (IMAGE.split("@")[0], IMAGE + "x", IMAGE.replace("scigetorg", "other"),
                        IMAGE.replace("omopdesktop", "other"), "--help"):
                with self.subTest(image=bad), self.assertRaises(ValueError):
                    CHECK.run(bad)
            with self.assertRaises(ValueError):
                CHECK.run(IMAGE, 64)
            render.assert_not_called()
            run.assert_not_called()

    def test_first_pull_has_a_separate_timeout_and_probe_is_isolated(self):
        result = subprocess.CompletedProcess([], 0)
        with patch.object(CHECK, "render_policies"), patch.object(
            CHECK.subprocess, "run", side_effect=[subprocess.CompletedProcess([], 1), result, result]
        ) as run:
            CHECK.run(IMAGE)
        inspect, pull, probe = run.call_args_list
        self.assertEqual(inspect.args[0], ["docker", "image", "inspect", IMAGE])
        self.assertEqual(pull.args[0], ["docker", "pull", "--quiet", IMAGE])
        self.assertGreater(pull.kwargs["timeout"], probe.kwargs["timeout"])
        self.assertTrue(pull.kwargs["check"] and probe.kwargs["check"])
        args = probe.args[0]
        self.assertEqual(args[args.index("--network") + 1], "none")
        for flag in ("--pull=never", "--rm", "--memory=8000000000", "--memory-swap=8000000000",
                     "--cpus=4", "--cap-drop=ALL", "--security-opt=no-new-privileges"):
            self.assertIn(flag, args)
        mounts = [args[i + 1] for i, value in enumerate(args) if value == "--mount"]
        self.assertEqual(len(mounts), 4)
        self.assertTrue(all(mount.endswith(",readonly") for mount in mounts))
        self.assertEqual(args[-6:], [IMAGE, "-u", "-", "8000000000", "python3", "omop"])

    def test_cached_image_runs_offline_and_timeout_stops_only_its_container(self):
        image = IMAGE.replace("omopdesktop", "datadesktop")
        result = subprocess.CompletedProcess([], 0)
        with patch.object(CHECK, "render_policies"), patch.object(
            CHECK.subprocess, "run", side_effect=[result, subprocess.TimeoutExpired("run", 600), result]
        ) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                CHECK.run(image)
        _, probe, stop = run.call_args_list
        args = probe.args[0]
        self.assertEqual(args[-5:], [image, "-u", "-", "8000000000", "python3"])
        name = args[args.index("--name") + 1]
        self.assertTrue(name.startswith("sciget-kernels-"))
        self.assertEqual(stop.args[0], ["docker", "stop", "--time", "5", name])

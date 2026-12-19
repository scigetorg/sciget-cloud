#!/usr/bin/env python3
"""Unit tests for AI Ready MLflow public-to-loopback URL rewriting."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "images/ai-ready"))
import ai_ready_mlflow_loopback as loopback


class RewriteMlflowUrlTests(unittest.TestCase):
    PUBLIC = "https://play.example.org/user/alice.researcher@example.org/mlflow"
    LOCAL = "http://127.0.0.1:5000/user/alice.researcher@example.org/mlflow"

    def test_rewrites_exact_public_prefix_and_subpaths(self) -> None:
        self.assertEqual(
            loopback.rewrite_mlflow_url(self.PUBLIC, self.PUBLIC, self.LOCAL),
            self.LOCAL,
        )
        self.assertEqual(
            loopback.rewrite_mlflow_url(
                f"{self.PUBLIC}/api/2.0/mlflow/runs/create?foo=bar",
                self.PUBLIC,
                self.LOCAL,
            ),
            f"{self.LOCAL}/api/2.0/mlflow/runs/create?foo=bar",
        )

    def test_rewrites_percent_encoded_email_username(self) -> None:
        encoded = "https://play.example.org/user/alice.researcher%40example.org/mlflow/api/2.0/mlflow/experiments/get"
        self.assertEqual(
            loopback.rewrite_mlflow_url(encoded, self.PUBLIC, self.LOCAL),
            "http://127.0.0.1:5000/user/alice.researcher%40example.org/mlflow/api/2.0/mlflow/experiments/get",
        )

    def test_handles_explicit_default_port(self) -> None:
        url = "https://play.example.org:443/user/alice.researcher@example.org/mlflow/api/2.0/mlflow/runs/search"
        self.assertEqual(
            loopback.rewrite_mlflow_url(url, self.PUBLIC, self.LOCAL),
            "http://127.0.0.1:5000/user/alice.researcher@example.org/mlflow/api/2.0/mlflow/runs/search",
        )

    def test_leaves_other_paths_and_hosts_unchanged(self) -> None:
        other_paths = [
            "https://play.example.org/user/alice.researcher@example.org/mlflow-other/api",
            "https://play.example.org/user/alice.researcher@example.org/airflow/api/v2/dags",
            "https://play.example.org/hub/api",
            "http://play.example.org/user/alice.researcher@example.org/mlflow/api",
            "https://other.example.org/user/alice.researcher@example.org/mlflow/api",
        ]
        for url in other_paths:
            self.assertEqual(
                loopback.rewrite_mlflow_url(url, self.PUBLIC, self.LOCAL),
                url,
                msg=url,
            )

    def test_noop_when_env_missing_or_root_only(self) -> None:
        url = f"{self.PUBLIC}/api/2.0/mlflow/experiments/list"
        self.assertEqual(loopback.rewrite_mlflow_url(url, "", self.LOCAL), url)
        self.assertEqual(loopback.rewrite_mlflow_url(url, self.PUBLIC, ""), url)
        self.assertEqual(
            loopback.rewrite_mlflow_url(
                "https://play.example.org/anything",
                "https://play.example.org/",
                self.LOCAL,
            ),
            "https://play.example.org/anything",
        )

    def test_rejects_path_traversal_and_non_loopback_targets(self) -> None:
        traversal = f"{self.PUBLIC}/../../hub/api"
        self.assertEqual(
            loopback.rewrite_mlflow_url(traversal, self.PUBLIC, self.LOCAL),
            traversal,
        )
        encoded_traversal = f"{self.PUBLIC}/%2e%2e/%2e%2e/hub/api"
        self.assertEqual(
            loopback.rewrite_mlflow_url(encoded_traversal, self.PUBLIC, self.LOCAL),
            encoded_traversal,
        )
        url = f"{self.PUBLIC}/api/2.0/mlflow/runs/search"
        self.assertEqual(
            loopback.rewrite_mlflow_url(url, self.PUBLIC, "http://evil.example.org:5000"),
            url,
        )
        malformed = "https://play.example.org:notaport/user/alice/mlflow"
        self.assertEqual(
            loopback.rewrite_mlflow_url(malformed, self.PUBLIC, self.LOCAL),
            malformed,
        )


if __name__ == "__main__":
    unittest.main()

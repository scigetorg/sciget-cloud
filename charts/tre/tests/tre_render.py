"""Render charts/tre for tests."""
import pathlib
import secrets
import shutil
import subprocess
import tempfile

import yaml

CHART = pathlib.Path(__file__).resolve().parents[1]

VALID_VALUES = {
    "cni": "cilium",
    "domain": "tre.example.org",
    "existingHubHost": "hub.example.org",
    "email": "ops@example.org",
    "allowedUsers": ["alice@example.org", "bob"],
    "image": "ghcr.io/scigetorg/sciget-cloud/tre-desktop@sha256:" + "a" * 64,
    "storageClassName": "encrypted",
    "identityProvider": {"authorizeUrl": "https://hub.example.org/hub/api/oauth2/authorize"},
    "useExistingSecrets": True,
}

# One value per key, distinct so a test can find where each one is rendered.
SECRETS = {
    "hubCookieSecret": "ab" * 32,
    "proxyAuthToken": "PLAINTEXT-proxy-0123456789-0123456789",
    "gateApiToken": "PLAINTEXT-gate-0123456789-0123456789",
    "oauthClientId": "service-tre",
    "oauthClientSecret": "PLAINTEXT-oauth-0123456789-0123456789",
    "postgresSuperuserPassword": "PLAINTEXT-superuser-0123456789-0123456789",
    "postgresOwnerPassword": "PLAINTEXT-owner-0123456789-0123456789",
    "postgresBrokerPassword": "PLAINTEXT-broker-0123456789-0123456789",
}

# Required with the airlock on.
AIRLOCK_SECRETS = {
    key: f"PLAINTEXT-{secrets.token_hex(20)}"
    for key in ("airlockControllerPassword", "airlockWebPassword", "airlockBackupPassword", "postgresAirlockPassword", "airlockApiToken")
}

# What the airlock needs to be on, beside VALID_VALUES.
AIRLOCK = {"enabled": True, "domain": "tre-airlock.example.org", "reviewers": ["bob"]}


class Quoted(yaml.SafeDumper):
    """Quotes every text. Helm reads some as a number that PyYAML would leave bare, such as 1e3."""


Quoted.add_representer(str, lambda dumper, text: dumper.represent_scalar("tag:yaml.org,2002:str", text, style='"'))


def helm_template(values, *args, namespace="tre", gate_script=True, guards=True):
    """Render a copy of the chart, without the gate script or without the guards when asked to."""
    with tempfile.TemporaryDirectory() as scratch:
        chart = pathlib.Path(scratch) / "tre"
        shutil.copytree(CHART, chart, ignore=shutil.ignore_patterns("tests", "__pycache__"))
        if not gate_script:
            (chart / "files" / "tre_gate.py").unlink()
        if not guards:
            path, start = chart / "templates" / "_guards.tpl", '{{- define "tre.guards" -}}'
            path.write_text(path.read_text().replace(start, start + "{{- end -}}\n" + '{{- define "unused" -}}'))
        return subprocess.run(
            ["helm", "template", "tre", str(chart), "--namespace", namespace, "-f", "-", *args],
            input=yaml.dump(values, Dumper=Quoted), text=True, capture_output=True, check=False,
        )  # fmt: skip


def render(values, *args, **options):
    result = helm_template(values, *args, **options)
    if result.returncode:
        raise AssertionError(result.stderr)
    return [manifest for manifest in yaml.safe_load_all(result.stdout) if manifest]

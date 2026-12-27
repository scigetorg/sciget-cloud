"""Render charts/tre for tests."""
import pathlib
import secrets
import shutil
import subprocess
import tempfile

import yaml

CHART = pathlib.Path(__file__).resolve().parents[1]

# Entries of a list of names that are none. Each may be a secret in the wrong place: a refusal has nothing of them. {what: entry}
NO_NAMES = {
    "a map with a line break": {"PLAINTEXT": "line\nbreak"}, "a map with a text that Helm removes": {"PLAINTEXT": "<no value>"}, "a map with a number that Helm rounds": {"PLAINTEXT": 10**17},
    "a map in a map": {"PLAINTEXT": {"PLAINTEXT": "line\nbreak"}}, "a map with a key that merges": {"<<": {"PLAINTEXT": 1}}, "a key with a line break": {"PLAINTEXT\n": 1}, "a map": {"password": "PLAINTEXT"},
    "a list": ["PLAINTEXT"], "a list with a line break": ["PLAINTEXT\n"], "a map in a list": [{"PLAINTEXT": "line\nbreak"}], "no text": "", "a line break": "PLAINTEXT\n", "a text that Helm removes": "PLAINTEXT<no value>",
    "a number": 7071, "a number that Helm rounds": 7071 * 10**14, "a fraction": 7.071, "yes": True, "no": False, "null": None, "an empty map": {}, "an empty list": [],
    "a space": " ", "a space in it": "PLAINTEXT 7071", "a space at its end": "PLAINTEXT ", "a letter outside ASCII": "PLAINTEXT\u00e9", "a space that does not break": "PLAINTEXT\u00a07071", "a full-width letter": "\uff21",
}  # fmt: skip


def told_of(output):
    """What a refusal has of an entry of NO_NAMES."""
    return [text for text in ("PLAINTEXT", "password", "7071", "7.071", '""', "<<", "map[", "line") if text in output.replace("line break", "")]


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

"""Unit and HTTP integration tests for OpenMetadata's JupyterHub -> OIDC broker."""

from __future__ import annotations

import base64
import hashlib
from http.server import ThreadingHTTPServer
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


FILES_DIR = pathlib.Path(__file__).resolve().parents[1] / "files"
if str(FILES_DIR) not in sys.path:
    sys.path.insert(0, str(FILES_DIR))

import jh_oidc_bridge as bridge  # noqa: E402


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _FakeHubClient:
    def __init__(self, users_by_code: dict[str, tuple[str, dict]]):
        self.users_by_code = dict(users_by_code)
        self.users_by_token = {tok: user for tok, user in users_by_code.values()}
        self.revoked_tokens: set[str] = set()

    def exchange_code(self, code: str) -> str:
        if code not in self.users_by_code:
            raise bridge.BridgeError(502, "Hub code rejected")
        return self.users_by_code[code][0]

    def fetch_user(self, access_token: str) -> dict:
        if access_token in self.revoked_tokens or access_token not in self.users_by_token:
            raise bridge.BridgeError(401, "Hub session invalid")
        return dict(self.users_by_token[access_token])


def _pkce_pair(verifier: str = "a" * 48) -> tuple[str, str]:
    challenge = bridge.b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def _decode_jwt(token: str) -> tuple[dict, dict, bytes]:
    header_b64, payload_b64, sig_b64 = token.split(".")
    header = json.loads(bridge.b64url_decode(header_b64))
    payload = json.loads(bridge.b64url_decode(payload_b64))
    sig = bridge.b64url_decode(sig_b64)
    return header, payload, sig


class IdentityResolutionTest(unittest.TestCase):
    def test_aaf_emails_preserve_distinct_domains_for_same_local_part(self):
        u1 = bridge.resolve_user_identity(
            "alex@uni-a.example.org", username_email_domain="github.example.org"
        )
        u2 = bridge.resolve_user_identity(
            "alex@uni-b.example.org", username_email_domain="github.example.org"
        )
        self.assertNotEqual(u1.sub, u2.sub)
        self.assertNotEqual(u1.email, u2.email)
        self.assertEqual(u1.sub, "aaf:alex@uni-a.example.org")
        self.assertEqual(u2.sub, "aaf:alex@uni-b.example.org")

    def test_github_admin_maps_to_synthetic_domain_and_distinct_sub(self):
        gh = bridge.resolve_user_identity(
            "admin", username_email_domain="github.example.org"
        )
        self.assertEqual(gh.email, "admin@github.example.org")
        self.assertEqual(gh.sub, "github:admin")
        self.assertEqual(gh.preferred_username, "admin@github.example.org")
        self.assertIs(gh.email_verified, False)

    def test_orcid_maps_to_distinct_sub_synthetic_email_and_unverified_flag(self):
        orcid = bridge.resolve_user_identity(
            "orcid_0000-0002-1694-233X", username_email_domain="github.example.org"
        )
        self.assertEqual(orcid.sub, "orcid:0000-0002-1694-233X")
        self.assertEqual(orcid.email, "orcid_0000-0002-1694-233x@github.example.org")
        self.assertEqual(orcid.preferred_username, "orcid_0000-0002-1694-233x@github.example.org")
        self.assertIs(orcid.email_verified, False)

        orcid_digit = bridge.resolve_user_identity(
            "orcid_0000-0002-1825-0097", username_email_domain="github.example.org"
        )
        self.assertEqual(orcid_digit.sub, "orcid:0000-0002-1825-0097")
        self.assertEqual(orcid_digit.email, "orcid_0000-0002-1825-0097@github.example.org")

        # Cannot collide with a hyphenated GitHub username or AAF email.
        gh_lookalike = bridge.resolve_user_identity(
            "orcid-0000-0002-1694-233x", username_email_domain="github.example.org"
        )
        self.assertEqual(gh_lookalike.sub, "github:orcid-0000-0002-1694-233x")
        self.assertNotEqual(gh_lookalike.email, orcid.email)
        self.assertNotEqual(gh_lookalike.sub, orcid.sub)

        # Reserved orcid_ prefix MUST be rejected BEFORE AAF email classification
        # even when containing '@' and whether or not username_email_domain is set.
        for domain in ("", "github.example.org"):
            for spoof_email in (
                "orcid_invalid@example.org",
                "ORCID_invalid@example.org",
                "orcid_0000-0002-1825-0097@example.org",
                "orcid_0000-0002-1694-233x@github.example.org",
            ):
                with self.assertRaises(
                    bridge.BridgeError, msg=f"domain={domain!r} spoof={spoof_email!r}"
                ) as ctx:
                    bridge.resolve_user_identity(spoof_email, username_email_domain=domain)
                self.assertEqual(ctx.exception.status, 403)

        # Reject malformed, bad-checksum, and Unicode-digit orcid_* usernames.
        for bad in (
            "orcid_",
            "orcid_bad",
            "orcid_0000-0002-1825-009X",  # invalid ISO 7064 MOD 11-2 checksum
            "orcid_0000-0002-1825-0098",  # invalid ISO 7064 MOD 11-2 checksum
            "orcid_００００-０００２-１８２５-００９７",  # Unicode digits rejected
            "orcid_0000-0002-1825-00999",
            "orcid_0000-0002-1825-009y",
        ):
            with self.assertRaises(bridge.BridgeError, msg=f"bad={bad!r}") as ctx:
                bridge.resolve_user_identity(bad, username_email_domain="github.example.org")
            self.assertEqual(ctx.exception.status, 403)

        with self.assertRaises(bridge.BridgeError) as unset_ctx:
            bridge.resolve_user_identity("orcid_0000-0002-1694-233x", username_email_domain="")
        self.assertEqual(unset_ctx.exception.status, 403)

    def test_rejects_spoofed_and_legacy_usernames(self):
        for bad in ("alice@github.example.org", "aaf_12345"):
            with self.subTest(username=bad):
                with self.assertRaises(bridge.BridgeError) as ctx:
                    bridge.resolve_user_identity(
                        bad, username_email_domain="github.example.org"
                    )
                self.assertEqual(ctx.exception.status, 403)

    def test_allow_provision_domains_rejects_disallowed_aaf_github_and_orcid(self):
        allowed = ("uni-a.example.org",)
        # Allowed AAF domain succeeds.
        ok = bridge.resolve_user_identity(
            "alex@uni-a.example.org",
            username_email_domain="github.example.org",
            allow_provision_domains=allowed,
        )
        self.assertEqual(ok.sub, "aaf:alex@uni-a.example.org")

        # Disallowed AAF email, GitHub username, and ORCID username all fail closed.
        for label, username in (
            ("aaf", "alex@uni-b.example.org"),
            ("github", "admin"),
            ("orcid", "orcid_0000-0002-1694-233X"),
        ):
            with self.subTest(provider=label, username=username):
                with self.assertRaises(bridge.BridgeError) as ctx:
                    bridge.resolve_user_identity(
                        username,
                        username_email_domain="github.example.org",
                        allow_provision_domains=allowed,
                    )
                self.assertEqual(ctx.exception.status, 403)


class OidcBrokerFlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.key_path = pathlib.Path(cls._tmpdir.name) / "oidc.pem"
        cls.pub_path = pathlib.Path(cls._tmpdir.name) / "oidc.pub.pem"
        subprocess.run(
            ["openssl", "genrsa", "-out", str(cls.key_path), "2048"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(cls.key_path), "-pubout", "-out", str(cls.pub_path)],
            check=True,
            capture_output=True,
        )
        cls.signer = bridge.OpenSslRsaSigner(cls.key_path)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def _make_broker(
        self,
        users_by_code: dict[str, tuple[str, dict]] | None = None,
        *,
        internal_oidc_endpoints: bool = True,
    ):
        self.now = 1_700_000_000.0
        cfg = bridge.BridgeConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            path_prefix="/jh-auth",
            public_origin="https://openmetadata.example.org",
            internal_origin="http://openmetadata-jh-auth:8080",
            internal_oidc_endpoints=internal_oidc_endpoints,
            oidc_client_id="openmetadata-server",
            oidc_client_secret="oidc-client-secret-value",
            oidc_redirect_uri="https://openmetadata.example.org/callback",
            oidc_signing_key_path=self.key_path,
            hub_public_url="https://play.example.org",
            hub_internal_url="http://hub.jupyter.svc.cluster.local:8081",
            hub_oauth_client_id="service-openmetadata",
            hub_oauth_client_secret="hub-oauth-secret-value",
            state_cookie_secret="state-cookie-secret-value",
            username_email_domain="github.example.org",
            id_token_ttl_seconds=900,
            refresh_idle_ttl_seconds=3600,
            refresh_absolute_ttl_seconds=7200,
        )
        hub = _FakeHubClient(
            users_by_code
            or {
                "hub-code-1": ("hub-tok-1", {"name": "researcher@uni.example.org"}),
                "hub-code-gh": ("hub-tok-gh", {"name": "admin"}),
            }
        )
        broker = bridge.OidcBroker(cfg, self.signer, hub, clock=lambda: self.now)
        return cfg, hub, broker

    def _verify_rs256(self, token: str) -> None:
        header_b64, payload_b64, sig_b64 = token.split(".")
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = bridge.b64url_decode(sig_b64)
        with tempfile.NamedTemporaryFile() as sig_file:
            sig_file.write(sig)
            sig_file.flush()
            proc = subprocess.run(
                [
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-verify",
                    str(self.pub_path),
                    "-signature",
                    sig_file.name,
                ],
                input=signing_input,
                capture_output=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))

    def test_discovery_and_jwks_contract(self):
        _, _, broker = self._make_broker(internal_oidc_endpoints=True)
        doc = broker.discovery_document()
        self.assertEqual(doc["issuer"], "https://openmetadata.example.org/jh-auth")
        self.assertEqual(
            doc["authorization_endpoint"],
            "https://openmetadata.example.org/jh-auth/authorize",
        )
        self.assertEqual(
            doc["token_endpoint"], "http://openmetadata-jh-auth:8080/jh-auth/token"
        )
        self.assertEqual(
            doc["jwks_uri"],
            "http://openmetadata-jh-auth:8080/jh-auth/.well-known/jwks.json",
        )
        self.assertNotIn("authorization_response_iss_parameter_supported", doc)
        self.assertEqual(doc["code_challenge_methods_supported"], ["S256"])

        jwks = broker.jwks_document()
        self.assertEqual(len(jwks["keys"]), 1)
        jwk = jwks["keys"][0]
        self.assertEqual(jwk["kty"], "RSA")
        self.assertEqual(jwk["alg"], "RS256")
        self.assertEqual(jwk["kid"], self.signer.kid)
        self.assertTrue(jwk["n"] and jwk["e"])

    def test_full_code_flow_pkce_refresh_rotation_and_revocation(self):
        cfg, hub, broker = self._make_broker()
        verifier, challenge = _pkce_pair()

        hub_redirect, cookie = broker.start_authorize(
            {
                "client_id": [cfg.oidc_client_id],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "response_type": ["code"],
                "scope": ["openid email profile"],
                "state": ["om-state-1"],
                "nonce": ["om-nonce-1"],
                "code_challenge": [challenge],
                "code_challenge_method": ["S256"],
            }
        )
        self.assertIsNotNone(cookie)
        hub_q = parse_qs(urlsplit(hub_redirect).query)
        hub_state = hub_q["state"][0]
        self.assertNotEqual(hub_state, "om-state-1")

        om_redirect = broker.handle_hub_callback(
            {"code": ["hub-code-1"], "state": [hub_state]}, cookie
        )
        om_q = parse_qs(urlsplit(om_redirect).query)
        self.assertEqual(om_q["state"], ["om-state-1"])
        oidc_code = om_q["code"][0]

        tok = broker.handle_token(
            {
                "grant_type": ["authorization_code"],
                "code": [oidc_code],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "code_verifier": [verifier],
                "client_id": [cfg.oidc_client_id],
                "client_secret": [cfg.oidc_client_secret],
            },
            authorization_header=None,
        )
        self._verify_rs256(tok["id_token"])
        header, payload, _ = _decode_jwt(tok["id_token"])
        self.assertEqual(header["kid"], self.signer.kid)
        self.assertEqual(payload["iss"], cfg.issuer)
        self.assertEqual(payload["aud"], cfg.oidc_client_id)
        self.assertEqual(payload["azp"], cfg.oidc_client_id)
        self.assertEqual(payload["nonce"], "om-nonce-1")
        self.assertEqual(payload["sub"], "aaf:researcher@uni.example.org")
        self.assertEqual(payload["email"], "researcher@uni.example.org")
        self.assertIs(payload["email_verified"], True)
        self.assertEqual(payload["exp"] - payload["iat"], 900)

        # Authorization code replay must fail.
        with self.assertRaises(bridge.TokenError) as replay_ctx:
            broker.handle_token(
                {
                    "grant_type": ["authorization_code"],
                    "code": [oidc_code],
                    "redirect_uri": [cfg.oidc_redirect_uri],
                    "code_verifier": [verifier],
                    "client_id": [cfg.oidc_client_id],
                    "client_secret": [cfg.oidc_client_secret],
                },
                authorization_header=None,
            )
        self.assertEqual(replay_ctx.exception.error, "invalid_grant")

        # Refresh token rotation succeeds and mints a fresh ID token via Basic auth.
        self.now += 600
        basic_hdr = "Basic " + base64.b64encode(
            f"{cfg.oidc_client_id}:{cfg.oidc_client_secret}".encode("utf-8")
        ).decode("ascii")
        rt1 = tok["refresh_token"]
        tok2 = broker.handle_token(
            {"grant_type": ["refresh_token"], "refresh_token": [rt1]},
            authorization_header=basic_hdr,
        )
        self._verify_rs256(tok2["id_token"])
        _, payload2, _ = _decode_jwt(tok2["id_token"])
        self.assertEqual(payload2["sub"], "aaf:researcher@uni.example.org")
        self.assertGreater(payload2["exp"], payload["exp"])
        rt2 = tok2["refresh_token"]
        self.assertNotEqual(rt1, rt2)

        # Replaying old rotated refresh token revokes the entire family (including rt2).
        with self.assertRaises(bridge.TokenError) as rt_replay:
            broker.handle_token(
                {"grant_type": ["refresh_token"], "refresh_token": [rt1]},
                authorization_header=basic_hdr,
            )
        self.assertEqual(rt_replay.exception.error, "invalid_grant")
        with self.assertRaises(bridge.TokenError) as revoked_rt2:
            broker.handle_token(
                {"grant_type": ["refresh_token"], "refresh_token": [rt2]},
                authorization_header=basic_hdr,
            )
        self.assertEqual(revoked_rt2.exception.error, "invalid_grant")

    def test_refresh_fails_when_hub_revokes_user(self):
        cfg, hub, broker = self._make_broker()
        verifier, challenge = _pkce_pair()
        hub_redirect, cookie = broker.start_authorize(
            {
                "client_id": [cfg.oidc_client_id],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "response_type": ["code"],
                "scope": ["openid email"],
                "state": ["st"],
                "nonce": ["nn"],
                "code_challenge": [challenge],
                "code_challenge_method": ["S256"],
            }
        )
        hub_state = parse_qs(urlsplit(hub_redirect).query)["state"][0]
        om_redirect = broker.handle_hub_callback(
            {"code": ["hub-code-gh"], "state": [hub_state]}, cookie
        )
        oidc_code = parse_qs(urlsplit(om_redirect).query)["code"][0]
        tok = broker.handle_token(
            {
                "grant_type": ["authorization_code"],
                "code": [oidc_code],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "code_verifier": [verifier],
                "client_id": [cfg.oidc_client_id],
                "client_secret": [cfg.oidc_client_secret],
            },
            authorization_header=None,
        )
        _, payload, _ = _decode_jwt(tok["id_token"])
        self.assertEqual(payload["email"], "admin@github.example.org")
        self.assertEqual(payload["sub"], "github:admin")
        self.assertIs(payload["email_verified"], False)

        hub.revoked_tokens.add("hub-tok-gh")
        with self.assertRaises(bridge.TokenError) as ctx:
            broker.handle_token(
                {
                    "grant_type": ["refresh_token"],
                    "refresh_token": [tok["refresh_token"]],
                    "client_id": [cfg.oidc_client_id],
                    "client_secret": [cfg.oidc_client_secret],
                },
                authorization_header=None,
            )
        self.assertEqual(ctx.exception.error, "invalid_grant")

    def test_orcid_oidc_code_token_and_refresh_flow(self):
        cfg, _, broker = self._make_broker(
            users_by_code={
                "hub-code-orcid": ("hub-tok-orcid", {"name": "orcid_0000-0002-1694-233x"}),
            }
        )
        verifier, challenge = _pkce_pair()
        hub_redirect, cookie = broker.start_authorize(
            {
                "client_id": [cfg.oidc_client_id],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "response_type": ["code"],
                "scope": ["openid email profile"],
                "state": ["st-orcid"],
                "nonce": ["nn-orcid"],
                "code_challenge": [challenge],
                "code_challenge_method": ["S256"],
            }
        )
        hub_state = parse_qs(urlsplit(hub_redirect).query)["state"][0]
        om_redirect = broker.handle_hub_callback(
            {"code": ["hub-code-orcid"], "state": [hub_state]}, cookie
        )
        oidc_code = parse_qs(urlsplit(om_redirect).query)["code"][0]
        tok = broker.handle_token(
            {
                "grant_type": ["authorization_code"],
                "code": [oidc_code],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "code_verifier": [verifier],
                "client_id": [cfg.oidc_client_id],
                "client_secret": [cfg.oidc_client_secret],
            },
            authorization_header=None,
        )
        self._verify_rs256(tok["id_token"])
        _, payload, _ = _decode_jwt(tok["id_token"])
        self.assertEqual(payload["sub"], "orcid:0000-0002-1694-233X")
        self.assertEqual(payload["email"], "orcid_0000-0002-1694-233x@github.example.org")
        self.assertIs(payload["email_verified"], False)

        # Refresh preserves exact orcid:<id> sub and email_verified=False.
        self.now += 600
        tok2 = broker.handle_token(
            {
                "grant_type": ["refresh_token"],
                "refresh_token": [tok["refresh_token"]],
                "client_id": [cfg.oidc_client_id],
                "client_secret": [cfg.oidc_client_secret],
            },
            authorization_header=None,
        )
        self._verify_rs256(tok2["id_token"])
        _, payload2, _ = _decode_jwt(tok2["id_token"])
        self.assertEqual(payload2["sub"], "orcid:0000-0002-1694-233X")
        self.assertIs(payload2["email_verified"], False)

    def test_transient_hub_outage_does_not_revoke_refresh_session(self):
        cfg, hub, broker = self._make_broker()
        verifier, challenge = _pkce_pair()
        hub_redirect, cookie = broker.start_authorize(
            {
                "client_id": [cfg.oidc_client_id],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "response_type": ["code"],
                "scope": ["openid email"],
                "state": ["st-out"],
                "nonce": ["nn-out"],
                "code_challenge": [challenge],
                "code_challenge_method": ["S256"],
            }
        )
        hub_state = parse_qs(urlsplit(hub_redirect).query)["state"][0]
        om_redirect = broker.handle_hub_callback(
            {"code": ["hub-code-1"], "state": [hub_state]}, cookie
        )
        oidc_code = parse_qs(urlsplit(om_redirect).query)["code"][0]
        tok = broker.handle_token(
            {
                "grant_type": ["authorization_code"],
                "code": [oidc_code],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "code_verifier": [verifier],
                "client_id": [cfg.oidc_client_id],
                "client_secret": [cfg.oidc_client_secret],
            },
            authorization_header=None,
        )

        orig_fetch = hub.fetch_user

        def _outage(_token):
            raise bridge.BridgeError(502, "Hub temporarily unreachable")

        hub.fetch_user = _outage
        with self.assertRaises(bridge.TokenError) as ctx:
            broker.handle_token(
                {
                    "grant_type": ["refresh_token"],
                    "refresh_token": [tok["refresh_token"]],
                    "client_id": [cfg.oidc_client_id],
                    "client_secret": [cfg.oidc_client_secret],
                },
                authorization_header=None,
            )
        self.assertEqual(ctx.exception.error, "temporarily_unavailable")
        self.assertEqual(ctx.exception.status, 503)

        # Once Hub recovers, the same refresh token still works.
        hub.fetch_user = orig_fetch
        tok2 = broker.handle_token(
            {
                "grant_type": ["refresh_token"],
                "refresh_token": [tok["refresh_token"]],
                "client_id": [cfg.oidc_client_id],
                "client_secret": [cfg.oidc_client_secret],
            },
            authorization_header=None,
        )
        self._verify_rs256(tok2["id_token"])

    def test_cookie_parser_handles_malformed_unrelated_cookies_and_non_ascii(self):
        # Unrelated malformed/space/quote cookies must not break extraction.
        header = 'bad{=1; space=foo bar; quote="unterminated; __Host-om_jh_oauth_state=abc.def'
        self.assertEqual(
            bridge.parse_named_cookie(header, "__Host-om_jh_oauth_state"),
            "abc.def",
        )
        # Ambiguous duplicate state cookies must be rejected.
        dup = "__Host-om_jh_oauth_state=a.b; __Host-om_jh_oauth_state=c.d"
        self.assertIsNone(bridge.parse_named_cookie(dup, "__Host-om_jh_oauth_state"))

        # Non-ASCII client_id must return clean BridgeError(400), not TypeError.
        cfg, _, broker = self._make_broker()
        _, challenge = _pkce_pair()
        with self.assertRaises(bridge.BridgeError) as ctx:
            broker.start_authorize(
                {
                    "client_id": ["clïent-é"],
                    "redirect_uri": [cfg.oidc_redirect_uri],
                    "response_type": ["code"],
                    "scope": ["openid"],
                    "state": ["s1"],
                    "nonce": ["n1"],
                    "code_challenge": [challenge],
                    "code_challenge_method": ["S256"],
                }
            )
        self.assertEqual(ctx.exception.status, 400)

    def test_signer_rejects_ec_and_rsapss_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            ec_key = pathlib.Path(tmp) / "ec.pem"
            subprocess.run(
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ec_key)],
                check=True,
                capture_output=True,
            )
            with self.assertRaises(RuntimeError):
                bridge.OpenSslRsaSigner(ec_key)

            pss_key = pathlib.Path(tmp) / "pss.pem"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(pss_key)],
                check=True,
                capture_output=True,
            )
            with self.assertRaises(RuntimeError):
                bridge.OpenSslRsaSigner(pss_key)

    def test_rejects_redirect_uri_mismatch_tampered_cookie_and_prompt_none(self):
        cfg, _, broker = self._make_broker()
        _, challenge = _pkce_pair()

        with self.assertRaises(bridge.BridgeError) as ctx:
            broker.start_authorize(
                {
                    "client_id": [cfg.oidc_client_id],
                    "redirect_uri": ["https://evil.example.org/callback"],
                    "response_type": ["code"],
                    "scope": ["openid"],
                    "state": ["s1"],
                    "nonce": ["n1"],
                    "code_challenge": [challenge],
                    "code_challenge_method": ["S256"],
                }
            )
        self.assertEqual(ctx.exception.status, 400)

        prompt_redirect, prompt_cookie = broker.start_authorize(
            {
                "client_id": [cfg.oidc_client_id],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "response_type": ["code"],
                "scope": ["openid"],
                "state": ["s-silent"],
                "nonce": ["n-silent"],
                "code_challenge": [challenge],
                "code_challenge_method": ["S256"],
                "prompt": ["none"],
            }
        )
        self.assertIsNone(prompt_cookie)
        self.assertEqual(
            parse_qs(urlsplit(prompt_redirect).query),
            {"error": ["login_required"], "state": ["s-silent"]},
        )

        hub_redirect, _ = broker.start_authorize(
            {
                "client_id": [cfg.oidc_client_id],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "response_type": ["code"],
                "scope": ["openid"],
                "state": ["s2"],
                "nonce": ["n2"],
                "code_challenge": [challenge],
                "code_challenge_method": ["S256"],
            }
        )
        hub_state = parse_qs(urlsplit(hub_redirect).query)["state"][0]
        with self.assertRaises(bridge.BridgeError) as bad_cookie:
            broker.handle_hub_callback(
                {"code": ["hub-code-1"], "state": [hub_state]}, "tampered.cookie"
            )
        self.assertEqual(bad_cookie.exception.status, 400)

    def _issue_oidc_code(
        self,
        cfg: bridge.BridgeConfig,
        broker: bridge.OidcBroker,
        *,
        hub_code: str = "hub-code-1",
        verifier: str = "a" * 48,
    ) -> tuple[str, str]:
        verifier, challenge = _pkce_pair(verifier)
        hub_redirect, cookie = broker.start_authorize(
            {
                "client_id": [cfg.oidc_client_id],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "response_type": ["code"],
                "scope": ["openid email profile"],
                "state": ["st-fc"],
                "nonce": ["nn-fc"],
                "code_challenge": [challenge],
                "code_challenge_method": ["S256"],
            }
        )
        hub_state = parse_qs(urlsplit(hub_redirect).query)["state"][0]
        om_redirect = broker.handle_hub_callback(
            {"code": [hub_code], "state": [hub_state]}, cookie
        )
        oidc_code = parse_qs(urlsplit(om_redirect).query)["code"][0]
        return oidc_code, verifier

    def test_token_endpoint_rejects_wrong_pkce_verifier(self):
        cfg, _, broker = self._make_broker()
        oidc_code, _ = self._issue_oidc_code(cfg, broker, verifier="a" * 48)
        with self.assertRaises(bridge.TokenError) as ctx:
            broker.handle_token(
                {
                    "grant_type": ["authorization_code"],
                    "code": [oidc_code],
                    "redirect_uri": [cfg.oidc_redirect_uri],
                    "code_verifier": ["b" * 48],
                    "client_id": [cfg.oidc_client_id],
                    "client_secret": [cfg.oidc_client_secret],
                },
                authorization_header=None,
            )
        self.assertEqual(ctx.exception.error, "invalid_grant")
        self.assertEqual(ctx.exception.status, 400)

    def test_token_endpoint_rejects_wrong_or_missing_client_secret(self):
        cfg, _, broker = self._make_broker()
        oidc_code, verifier = self._issue_oidc_code(cfg, broker)
        wrong_basic = "Basic " + base64.b64encode(
            f"{cfg.oidc_client_id}:wrong-secret".encode("utf-8")
        ).decode("ascii")
        cases = (
            (
                "wrong_form_secret",
                {
                    "grant_type": ["authorization_code"],
                    "code": [oidc_code],
                    "redirect_uri": [cfg.oidc_redirect_uri],
                    "code_verifier": [verifier],
                    "client_id": [cfg.oidc_client_id],
                    "client_secret": ["wrong-secret"],
                },
                None,
            ),
            (
                "missing_secret",
                {
                    "grant_type": ["authorization_code"],
                    "code": [oidc_code],
                    "redirect_uri": [cfg.oidc_redirect_uri],
                    "code_verifier": [verifier],
                    "client_id": [cfg.oidc_client_id],
                },
                None,
            ),
            (
                "wrong_basic_secret",
                {
                    "grant_type": ["authorization_code"],
                    "code": [oidc_code],
                    "redirect_uri": [cfg.oidc_redirect_uri],
                    "code_verifier": [verifier],
                },
                wrong_basic,
            ),
        )
        for label, params, auth_hdr in cases:
            with self.subTest(case=label):
                with self.assertRaises(bridge.TokenError) as ctx:
                    broker.handle_token(params, authorization_header=auth_hdr)
                self.assertEqual(ctx.exception.error, "invalid_client")
                self.assertEqual(ctx.exception.status, 401)

    def test_token_endpoint_rejects_expired_auth_code(self):
        cfg, _, broker = self._make_broker()
        oidc_code, verifier = self._issue_oidc_code(cfg, broker)
        self.now += bridge.AUTH_CODE_TTL_SECONDS + 1
        with self.assertRaises(bridge.TokenError) as ctx:
            broker.handle_token(
                {
                    "grant_type": ["authorization_code"],
                    "code": [oidc_code],
                    "redirect_uri": [cfg.oidc_redirect_uri],
                    "code_verifier": [verifier],
                    "client_id": [cfg.oidc_client_id],
                    "client_secret": [cfg.oidc_client_secret],
                },
                authorization_header=None,
            )
        self.assertEqual(ctx.exception.error, "invalid_grant")

    def test_token_endpoint_rejects_expired_refresh_tokens_idle_and_absolute(self):
        # Idle TTL expiry (configured to 3600s in _make_broker).
        cfg, _, broker = self._make_broker()
        oidc_code, verifier = self._issue_oidc_code(cfg, broker)
        tok = broker.handle_token(
            {
                "grant_type": ["authorization_code"],
                "code": [oidc_code],
                "redirect_uri": [cfg.oidc_redirect_uri],
                "code_verifier": [verifier],
                "client_id": [cfg.oidc_client_id],
                "client_secret": [cfg.oidc_client_secret],
            },
            authorization_header=None,
        )
        self.now += cfg.refresh_idle_ttl_seconds + 1
        with self.assertRaises(bridge.TokenError) as idle_ctx:
            broker.handle_token(
                {
                    "grant_type": ["refresh_token"],
                    "refresh_token": [tok["refresh_token"]],
                    "client_id": [cfg.oidc_client_id],
                    "client_secret": [cfg.oidc_client_secret],
                },
                authorization_header=None,
            )
        self.assertEqual(idle_ctx.exception.error, "invalid_grant")

        # Absolute TTL expiry (configured to 7200s): keep refreshing within idle TTL
        # until absolute TTL is exceeded.
        cfg2, _, broker2 = self._make_broker()
        oidc_code2, verifier2 = self._issue_oidc_code(cfg2, broker2)
        tok2 = broker2.handle_token(
            {
                "grant_type": ["authorization_code"],
                "code": [oidc_code2],
                "redirect_uri": [cfg2.oidc_redirect_uri],
                "code_verifier": [verifier2],
                "client_id": [cfg2.oidc_client_id],
                "client_secret": [cfg2.oidc_client_secret],
            },
            authorization_header=None,
        )
        rt = tok2["refresh_token"]
        for _ in range(2):
            self.now += 3000  # < 3600s idle TTL; total elapsed reaches 6000s (< 7200s absolute)
            refreshed = broker2.handle_token(
                {
                    "grant_type": ["refresh_token"],
                    "refresh_token": [rt],
                    "client_id": [cfg2.oidc_client_id],
                    "client_secret": [cfg2.oidc_client_secret],
                },
                authorization_header=None,
            )
            rt = refreshed["refresh_token"]
        # Advance 1201s (well under 3600s idle TTL, but total 7201s > 7200s absolute TTL).
        self.now += 1201
        with self.assertRaises(bridge.TokenError) as abs_ctx:
            broker2.handle_token(
                {
                    "grant_type": ["refresh_token"],
                    "refresh_token": [rt],
                    "client_id": [cfg2.oidc_client_id],
                    "client_secret": [cfg2.oidc_client_secret],
                },
                authorization_header=None,
            )
        self.assertEqual(abs_ctx.exception.error, "invalid_grant")

    def test_from_env_rejects_reused_secrets(self):
        env = {
            "PUBLIC_ORIGIN": "https://openmetadata.example.org",
            "OIDC_CLIENT_ID": "openmetadata-server",
            "OIDC_CLIENT_SECRET": "same-secret",
            "OIDC_REDIRECT_URI": "https://openmetadata.example.org/callback",
            "OIDC_SIGNING_KEY_PATH": str(self.key_path),
            "HUB_PUBLIC_URL": "https://play.example.org",
            "HUB_INTERNAL_URL": "http://hub.jupyter.svc.cluster.local:8081",
            "HUB_OAUTH_CLIENT_ID": "service-openmetadata",
            "HUB_OAUTH_CLIENT_SECRET": "same-secret",
            "STATE_COOKIE_SECRET": "different-secret",
        }
        with self.assertRaises(RuntimeError):
            bridge.BridgeConfig.from_env(env)

    def test_http_handler_roundtrip(self):
        cfg, _, broker = self._make_broker()
        server = ThreadingHTTPServer(("127.0.0.1", 0), bridge.make_handler(broker))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        opener = build_opener(_NoRedirect)
        try:
            with opener.open(f"http://127.0.0.1:{port}/jh-auth/healthz") as resp:
                self.assertEqual(resp.status, 200)
            with opener.open(
                f"http://127.0.0.1:{port}/jh-auth/.well-known/openid-configuration"
            ) as resp:
                self.assertEqual(resp.status, 200)
                doc = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(doc["issuer"], cfg.issuer)

            verifier, challenge = _pkce_pair()
            auth_q = urlencode(
                {
                    "client_id": cfg.oidc_client_id,
                    "redirect_uri": cfg.oidc_redirect_uri,
                    "response_type": "code",
                    "scope": "openid email profile",
                    "state": "http-state",
                    "nonce": "http-nonce",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }
            )
            with self.assertRaises(HTTPError) as auth_resp:
                opener.open(f"http://127.0.0.1:{port}/jh-auth/authorize?{auth_q}")
            self.assertEqual(auth_resp.exception.code, 302)
            self.assertEqual(auth_resp.exception.headers.get("Referrer-Policy"), "no-referrer")
            self.assertEqual(auth_resp.exception.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(auth_resp.exception.headers.get("X-Frame-Options"), "DENY")
            set_cookie = auth_resp.exception.headers.get("Set-Cookie", "")
            self.assertIn("__Host-om_jh_oauth_state=", set_cookie)
            self.assertIn("Path=/", set_cookie)
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("Secure", set_cookie)
            cookie_pair = set_cookie.split(";", 1)[0]
            hub_state = parse_qs(urlsplit(auth_resp.exception.headers["Location"]).query)["state"][0]

            # Flooding unauthenticated /authorize calls must NOT evict the legitimate pending login
            for i in range(1100):
                broker.start_authorize(
                    {
                        "client_id": [cfg.oidc_client_id],
                        "redirect_uri": [cfg.oidc_redirect_uri],
                        "response_type": ["code"],
                        "scope": ["openid"],
                        "state": [f"flood-{i}"],
                        "nonce": [f"nonce-{i}"],
                        "code_challenge": [challenge],
                        "code_challenge_method": ["S256"],
                    }
                )

            cb_req = Request(
                f"http://127.0.0.1:{port}/jh-auth/callback?{urlencode({'code': 'hub-code-1', 'state': hub_state})}",
                headers={"Cookie": cookie_pair},
            )
            with self.assertRaises(HTTPError) as cb_resp:
                opener.open(cb_req)
            self.assertEqual(cb_resp.exception.code, 302)
            self.assertEqual(cb_resp.exception.headers.get("Referrer-Policy"), "no-referrer")
            oidc_code = parse_qs(urlsplit(cb_resp.exception.headers["Location"]).query)["code"][0]

            # Replaying the same callback state must be rejected
            with self.assertRaises(HTTPError) as replay_resp:
                opener.open(cb_req)
            self.assertEqual(replay_resp.exception.code, 400)
            self.assertEqual(replay_resp.exception.headers.get("Cache-Control"), "no-store")
            self.assertEqual(replay_resp.exception.headers.get("Referrer-Policy"), "no-referrer")
            error = replay_resp.exception.read().decode("utf-8")
            self.assertIn("<main>", error)
            self.assertIn("start a new sign-in", error)
            self.assertIn(f'href="{cfg.hub_public_url}/hub/home"', error)
            self.assertNotIn(hub_state, error)
            self.assertNotIn("hub-code-1", error)

            tok_req = Request(
                f"http://127.0.0.1:{port}/jh-auth/token",
                data=urlencode(
                    {
                        "grant_type": "authorization_code",
                        "code": oidc_code,
                        "redirect_uri": cfg.oidc_redirect_uri,
                        "code_verifier": verifier,
                        "client_id": cfg.oidc_client_id,
                        "client_secret": cfg.oidc_client_secret,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
            )
            with opener.open(tok_req) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self._verify_rs256(body["id_token"])
                self.assertTrue(body["refresh_token"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

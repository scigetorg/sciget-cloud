"""JupyterHub OAuth2 -> OIDC confidential broker & Ares ForwardAuth verifier for OMOP VRE.

Adapts JupyterHub's OAuth2 endpoints (/hub/api/oauth2/authorize, internal
/hub/api/oauth2/token, and /hub/api/user) into:

1. A single-client OIDC provider for OHDSI WebAPI 3 (`security.auth.oidc`):
   - GET  <prefix>/.well-known/openid-configuration   (internal ClusterIP by default)
   - GET  <prefix>/.well-known/jwks.json              (internal ClusterIP by default)
   - GET  <prefix>/authorize                          (public, browser-facing)
   - GET  <prefix>/callback                           (public, Hub OAuth2 callback)
   - POST <prefix>/token                              (internal ClusterIP by default)
   - GET  <prefix>/healthz                            (internal probes)

2. An optional Traefik ForwardAuth session verifier for OHDSI Ares (`/ares/`):
   - GET  <prefix>/verify                             (internal ClusterIP ONLY)
   - GET  <prefix>/ares-login                         (public, starts Hub OAuth2 flow)
   (Shares the single registered JupyterHub OAuth2 callback `<prefix>/callback`.)

Security properties:
  - Enforces exact preconfigured OIDC redirect_uri, confidential client auth,
    nonce echo, and PKCE S256 (mandatory by default; relaxed for confidential
    Spring Security clients ONLY when ALLOW_CONFIDENTIAL_NO_PKCE=true, while
    still validating PKCE whenever a code_challenge was sent).
  - Separates browser-bound Hub OAuth state (signed __Host- cookie) from client
    OIDC state, with replay tracking.
  - Short-lived RS256 ID tokens with RFC 7638 `kid`, exact `iss`/`aud`/`azp`,
    and domain-disjoint namespaced `sub` (`aaf:<email>` vs `github:<username>`).
  - Rotating opaque refresh tokens with family replay revocation, idle/absolute
    TTL caps, and live `/hub/api/user` re-verification on every refresh.
  - Ares ForwardAuth uses a host-bound `__Host-` session cookie backed by
    in-memory session records periodically re-validated against `/hub/api/user`,
    returns 401 for non-navigation requests, and restricts `next` strictly to
    same-origin `/ares` paths.
  - Stdlib-only Python 3.12 + `/usr/bin/openssl` (verified via startup RS256
    self-test); never logs credentials, codes, cookies, or tokens.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import html
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, unquote_plus, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirectHandler(HTTPRedirectHandler):
    """Never follow HTTP redirects on internal Hub API calls (prevents leaking credentials)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, f"Unexpected redirect ({msg})", headers, fp)


_NO_REDIRECT_OPENER = build_opener(_NoRedirectHandler())


LOG = logging.getLogger("omop_jh_oidc")

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)
DOMAIN_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+$")
GITHUB_USERNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}$")
PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")

PLAIN_STATE_COOKIE_NAME = "omop_jh_oauth_state"
HOST_STATE_COOKIE_NAME = "__Host-omop_jh_oauth_state"
PLAIN_ARES_COOKIE_NAME = "omop_ares_session"
HOST_ARES_COOKIE_NAME = "__Host-omop_ares_session"

MAX_CONSUMED_STATES = 4096
MAX_AUTH_CODES = 1024
MAX_REFRESH_SESSIONS = 4096
MAX_REFRESH_SESSIONS_PER_USER = 8
MAX_ARES_SESSIONS = 4096
MAX_ARES_SESSIONS_PER_USER = 8
MAX_REPLAY_TOKENS_PER_FAMILY = 128
MAX_CONCURRENT_REQUESTS = 256
AUTH_CODE_TTL_SECONDS = 60
MIN_ID_TOKEN_TTL_SECONDS = 120


def _const_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def parse_named_cookie(raw_header: str | None, target_name: str) -> str | None:
    """Extract a single named cookie safely; returns None if absent or duplicated."""
    if not raw_header:
        return None
    matches: list[str] = []
    for part in raw_header.split(";"):
        name, sep, value = part.partition("=")
        if not sep:
            continue
        if name.strip() == target_name:
            val = value.strip()
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            matches.append(val)
    if len(matches) != 1:
        return None
    return matches[0]


def sanitize_ares_next_path(
    raw: str | None,
    allowed_prefixes: tuple[str, ...] = ("/ares",),
) -> str:
    """Restrict post-login ForwardAuth redirects strictly to allowlisted same-origin prefixes."""
    prefixes = tuple(
        p.rstrip("/") for p in allowed_prefixes if isinstance(p, str) and p.startswith("/") and len(p.rstrip("/")) > 1
    ) or ("/ares",)
    default_next = f"{prefixes[0]}/"
    if not raw or not isinstance(raw, str):
        return default_next
    candidate = raw.strip()
    if any(ch in candidate for ch in ("\r", "\n", "\x00", "\\")):
        return default_next
    parsed = urlsplit(candidate)
    if parsed.scheme or parsed.netloc:
        return default_next
    path = parsed.path or ""
    if not any(path == p or path.startswith(f"{p}/") for p in prefixes):
        return default_next
    if path.startswith("//"):
        return default_next
    # Reject dot-segments (raw or percent-encoded) so browsers cannot normalize
    # `/ares/../other` or `/shiny/%2e%2e/other` outside allowlisted prefixes.
    decoded_path = unquote(path)
    if any(ch in decoded_path for ch in ("\r", "\n", "\x00", "\\")):
        return default_next
    for seg in path.split("/") + decoded_path.split("/"):
        if seg in (".", ".."):
            return default_next
    rebuilt = path
    if parsed.query:
        rebuilt = f"{rebuilt}?{parsed.query}"
    return rebuilt[:512]


class BridgeError(RuntimeError):
    """Error with an HTTP status code and safe user-facing message."""

    def __init__(self, status: int, user_message: str, log_message: str | None = None):
        super().__init__(log_message or user_message)
        self.status = status
        self.user_message = user_message
        self.log_message = log_message or user_message


class TokenError(RuntimeError):
    """OAuth2/OIDC token endpoint error response (RFC 6749 Section 5.2)."""

    def __init__(
        self,
        error: str,
        description: str,
        status: int = HTTPStatus.BAD_REQUEST,
    ):
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.status = status


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _int_to_b64url(value: int) -> str:
    if value <= 0:
        raise ValueError("RSA parameter must be a positive integer")
    byte_len = (value.bit_length() + 7) // 8
    return b64url_encode(value.to_bytes(byte_len, "big"))


def _parse_openssl_rsa_key(key_path: Path) -> tuple[str, str, str]:
    """Extract (n_b64, e_b64, kid) from an unencrypted standard RSA PEM key."""
    proc = subprocess.run(
        ["openssl", "pkey", "-in", str(key_path), "-passin", "pass:", "-text", "-noout"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"openssl failed to inspect RSA signing key ({key_path}): {proc.stderr.strip()}"
        )

    pub_asn1 = subprocess.run(
        ["openssl", "pkey", "-in", str(key_path), "-passin", "pass:", "-pubout", "-outform", "DER"],
        capture_output=True,
        check=False,
        timeout=10,
    )
    if pub_asn1.returncode != 0 or not pub_asn1.stdout:
        raise RuntimeError(f"openssl failed to export public key from {key_path}")
    asn1_parse = subprocess.run(
        ["openssl", "asn1parse", "-inform", "DER"],
        input=pub_asn1.stdout,
        capture_output=True,
        check=False,
        timeout=10,
    )
    if asn1_parse.returncode != 0 or b":rsaEncryption" not in asn1_parse.stdout:
        raise RuntimeError(
            f"OIDC signing key ({key_path}) must be a standard rsaEncryption RSA key"
        )

    lines = proc.stdout.splitlines()
    modulus_hex: list[str] = []
    in_modulus = False
    exponent: int | None = None

    for line in lines:
        stripped = line.strip()
        if stripped.lower().startswith("modulus:"):
            in_modulus = True
            continue
        if in_modulus:
            if re.fullmatch(r"[0-9a-fA-F:]+", stripped):
                modulus_hex.append(stripped.replace(":", ""))
                continue
            in_modulus = False
        exp_match = re.match(r"^publicExponent:\s*(\d+)\b", stripped)
        if exp_match:
            exponent = int(exp_match.group(1))

    if not modulus_hex or exponent is None:
        raise RuntimeError(f"Could not parse RSA modulus/publicExponent from {key_path}")

    modulus_bytes = bytes.fromhex("".join(modulus_hex)).lstrip(b"\x00")
    if len(modulus_bytes) < 256:
        raise RuntimeError(
            f"RSA signing key modulus is too short ({len(modulus_bytes) * 8} bits; minimum 2048)"
        )

    n_b64 = b64url_encode(modulus_bytes)
    e_b64 = _int_to_b64url(exponent)
    thumbprint_input = json.dumps(
        {"e": e_b64, "kty": "RSA", "n": n_b64},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    kid = b64url_encode(hashlib.sha256(thumbprint_input).digest())[:16]
    return n_b64, e_b64, kid


class OpenSslRsaSigner:
    """RS256 JWT signer backed by /usr/bin/openssl and a mounted PEM private key."""

    def __init__(self, key_path: Path):
        self.key_path = Path(key_path)
        if not self.key_path.is_file():
            raise RuntimeError(f"OIDC signing key file not found: {self.key_path}")
        self.n_b64, self.e_b64, self.kid = _parse_openssl_rsa_key(self.key_path)
        self._self_test()

    def jwk(self) -> dict[str, str]:
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": self.kid,
            "n": self.n_b64,
            "e": self.e_b64,
        }

    def sign_jwt(self, claims: dict[str, Any]) -> str:
        header = {"alg": "RS256", "typ": "JWT", "kid": self.kid}
        header_b64 = b64url_encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        payload_b64 = b64url_encode(
            json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(self.key_path), "-passin", "pass:"],
            input=signing_input,
            capture_output=True,
            check=False,
            timeout=10,
        )
        if proc.returncode != 0 or not proc.stdout:
            raise RuntimeError("openssl RS256 signing failed")
        sig_b64 = b64url_encode(proc.stdout)
        return f"{header_b64}.{payload_b64}.{sig_b64}"

    def _self_test(self) -> None:
        pub_proc = subprocess.run(
            ["openssl", "pkey", "-in", str(self.key_path), "-passin", "pass:", "-pubout"],
            capture_output=True,
            check=False,
            timeout=10,
        )
        if pub_proc.returncode != 0 or not pub_proc.stdout:
            raise RuntimeError("openssl failed to derive public key during self-test")

        probe = b"omop-jh-oidc-self-test"
        sig_proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(self.key_path), "-passin", "pass:"],
            input=probe,
            capture_output=True,
            check=False,
            timeout=10,
        )
        if sig_proc.returncode != 0 or not sig_proc.stdout:
            raise RuntimeError("openssl RS256 self-test signing failed")

        with tempfile.TemporaryDirectory() as tmpdir:
            pub_file = Path(tmpdir) / "pub.pem"
            sig_file = Path(tmpdir) / "probe.sig"
            pub_file.write_bytes(pub_proc.stdout)
            sig_file.write_bytes(sig_proc.stdout)
            ver_proc = subprocess.run(
                [
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-verify",
                    str(pub_file),
                    "-signature",
                    str(sig_file),
                ],
                input=probe,
                capture_output=True,
                check=False,
                timeout=10,
            )
            if ver_proc.returncode != 0:
                raise RuntimeError("openssl RS256 self-test verification failed")


@dataclass(frozen=True)
class ResolvedIdentity:
    sub: str
    email: str
    preferred_username: str
    name: str


def normalize_email(raw_email: str | None) -> str:
    if not isinstance(raw_email, str):
        raise BridgeError(
            HTTPStatus.FORBIDDEN,
            "JupyterHub did not return a valid email address for your account.",
            "JupyterHub username is not a string",
        )
    email = raw_email.strip().lower()
    if not email or len(email) > 254 or not EMAIL_RE.match(email):
        raise BridgeError(
            HTTPStatus.FORBIDDEN,
            "Your JupyterHub account username is not a valid email address.",
            "JupyterHub username failed email validation",
        )
    return email


def _display_name_from_local(local: str) -> str:
    clean = local.split("+", 1)[0]
    parts = [p for p in re.split(r"[._\-\s]+", clean) if p]
    if not parts:
        return local[:64] or "User"
    return " ".join(p.capitalize() for p in parts[:4])[:64]


def resolve_user_identity(
    raw_username: str | None,
    *,
    username_email_domain: str = "",
    allow_provision_domains: tuple[str, ...] = (),
) -> ResolvedIdentity:
    """Map a JupyterHub username to a stable, domain-disjoint OIDC identity."""
    if not isinstance(raw_username, str):
        raise BridgeError(
            HTTPStatus.FORBIDDEN,
            "JupyterHub did not return a valid username for your account.",
            "JupyterHub username is not a string",
        )
    username = raw_username.strip().lower()
    synthetic_domain = username_email_domain.strip().lower().lstrip("@")

    if "@" in username:
        email = normalize_email(username)
        domain = email.rsplit("@", 1)[1]
        if synthetic_domain and domain == synthetic_domain:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Your JupyterHub account email domain is reserved for non-email accounts.",
                f"Rejected direct email username in reserved synthetic domain: {synthetic_domain}",
            )
        if allow_provision_domains and domain not in allow_provision_domains:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Your email domain is not permitted to access OMOP VRE services.",
                f"Rejected email outside allowlist: {domain}",
            )
        local = email.split("@", 1)[0]
        return ResolvedIdentity(
            sub=f"aaf:{email}",
            email=email,
            preferred_username=email,
            name=_display_name_from_local(local),
        )

    if not synthetic_domain:
        email = normalize_email(username)
        return ResolvedIdentity(
            sub=f"aaf:{email}",
            email=email,
            preferred_username=email,
            name=_display_name_from_local(email.split("@", 1)[0]),
        )

    if (
        not username
        or username.startswith("aaf_")
        or not GITHUB_USERNAME_RE.match(username)
    ):
        raise BridgeError(
            HTTPStatus.FORBIDDEN,
            "Your JupyterHub account username cannot be mapped to an OMOP VRE account.",
            "JupyterHub non-email username failed validation",
        )
    if allow_provision_domains and synthetic_domain not in allow_provision_domains:
        raise BridgeError(
            HTTPStatus.FORBIDDEN,
            "Your account domain is not permitted to access OMOP VRE services.",
            f"Rejected synthetic domain outside allowlist: {synthetic_domain}",
        )
    email = normalize_email(f"{username}@{synthetic_domain}")
    return ResolvedIdentity(
        sub=f"github:{username}",
        email=email,
        preferred_username=email,
        name=username,
    )


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes"}


@dataclass(frozen=True)
class BridgeConfig:
    listen_host: str
    listen_port: int
    path_prefix: str
    public_origin: str
    internal_origin: str
    internal_oidc_endpoints: bool
    oidc_client_id: str
    oidc_client_secret: str
    oidc_redirect_uri: str
    oidc_signing_key_path: Path
    hub_public_url: str
    hub_internal_url: str
    hub_oauth_client_id: str
    hub_oauth_client_secret: str
    state_cookie_secret: str
    allow_confidential_no_pkce: bool = False
    ares_forwardauth_enabled: bool = False
    forwardauth_allowed_prefixes: tuple[str, ...] = ("/ares",)
    ares_session_ttl_seconds: int = 28800
    ares_revalidate_seconds: int = 300
    allow_provision_domains: tuple[str, ...] = ()
    username_email_domain: str = ""
    id_token_ttl_seconds: int = 900
    refresh_idle_ttl_seconds: int = 28800
    refresh_absolute_ttl_seconds: int = 86400
    state_ttl_seconds: int = 300
    http_timeout_seconds: int = 15

    @property
    def normalized_prefix(self) -> str:
        prefix = self.path_prefix.rstrip("/")
        return prefix if prefix.startswith("/") else f"/{prefix}"

    @property
    def issuer(self) -> str:
        return f"{self.public_origin.rstrip('/')}{self.normalized_prefix}"

    @property
    def authorization_endpoint(self) -> str:
        return f"{self.issuer}/authorize"

    @property
    def hub_callback_uri(self) -> str:
        return f"{self.issuer}/callback"

    @property
    def backend_base(self) -> str:
        if self.internal_oidc_endpoints:
            return f"{self.internal_origin.rstrip('/')}{self.normalized_prefix}"
        return self.issuer

    @property
    def token_endpoint(self) -> str:
        return f"{self.backend_base}/token"

    @property
    def jwks_uri(self) -> str:
        return f"{self.backend_base}/.well-known/jwks.json"

    @property
    def cookie_secure(self) -> bool:
        return urlsplit(self.public_origin).scheme.lower() == "https"

    @property
    def state_cookie_name(self) -> str:
        return HOST_STATE_COOKIE_NAME if self.cookie_secure else PLAIN_STATE_COOKIE_NAME

    @property
    def ares_cookie_name(self) -> str:
        return HOST_ARES_COOKIE_NAME if self.cookie_secure else PLAIN_ARES_COOKIE_NAME

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "BridgeConfig":
        src = os.environ if env is None else env

        def req(name: str) -> str:
            val = (src.get(name) or "").strip()
            if not val:
                raise RuntimeError(f"Required environment variable {name} is unset or empty")
            return val

        public_origin = req("PUBLIC_ORIGIN").rstrip("/")
        internal_origin = (
            src.get("INTERNAL_ORIGIN") or "http://omop-jh-auth:8080"
        ).strip().rstrip("/")
        path_prefix = (src.get("PATH_PREFIX") or "/jh-auth").strip() or "/jh-auth"
        internal_oidc_endpoints = _parse_bool(src.get("INTERNAL_OIDC_ENDPOINTS"), default=True)
        allow_confidential_no_pkce = _parse_bool(
            src.get("ALLOW_CONFIDENTIAL_NO_PKCE"), default=False
        )
        ares_forwardauth_enabled = _parse_bool(
            src.get("ARES_FORWARDAUTH_ENABLED"), default=False
        )
        raw_prefixes = (src.get("FORWARDAUTH_ALLOWED_PREFIXES") or "/ares").strip()
        allowed_prefixes_list: list[str] = []
        for item in raw_prefixes.split(","):
            p = item.strip().rstrip("/")
            if not p:
                continue
            if not re.fullmatch(r"/[a-z0-9_-]+", p):
                raise RuntimeError(f"Invalid FORWARDAUTH_ALLOWED_PREFIXES entry: {item!r}")
            if p not in allowed_prefixes_list:
                allowed_prefixes_list.append(p)
        forwardauth_allowed_prefixes = tuple(allowed_prefixes_list) or ("/ares",)

        allow_raw = (src.get("ALLOW_PROVISION_DOMAINS") or "").strip()
        allow_domains = tuple(
            sorted({d.strip().lower().lstrip("@") for d in allow_raw.split(",") if d.strip()})
        )
        for d in allow_domains:
            if not DOMAIN_RE.match(d):
                raise RuntimeError(f"Invalid domain in ALLOW_PROVISION_DOMAINS: {d!r}")

        synthetic = (src.get("USERNAME_EMAIL_DOMAIN") or "").strip().lower().lstrip("@")
        if synthetic and not DOMAIN_RE.match(synthetic):
            raise RuntimeError(f"Invalid USERNAME_EMAIL_DOMAIN: {synthetic!r}")

        id_ttl = int((src.get("ID_TOKEN_TTL_SECONDS") or "900").strip())
        if id_ttl < MIN_ID_TOKEN_TTL_SECONDS:
            raise RuntimeError(
                f"ID_TOKEN_TTL_SECONDS must be >= {MIN_ID_TOKEN_TTL_SECONDS} (got {id_ttl})"
            )
        idle_ttl = int((src.get("REFRESH_IDLE_TTL_SECONDS") or "28800").strip())
        abs_ttl = int((src.get("REFRESH_ABSOLUTE_TTL_SECONDS") or "86400").strip())
        if idle_ttl <= 0 or abs_ttl <= 0 or idle_ttl > abs_ttl:
            raise RuntimeError("Invalid refresh TTL configuration")

        ares_ttl = int((src.get("ARES_SESSION_TTL_SECONDS") or "28800").strip())
        ares_reval = int((src.get("ARES_REVALIDATE_SECONDS") or "300").strip())
        if ares_ttl <= 0 or ares_reval <= 0:
            raise RuntimeError("Invalid Ares session TTL configuration")

        oidc_secret = req("OIDC_CLIENT_SECRET")
        hub_secret = req("HUB_OAUTH_CLIENT_SECRET")
        cookie_secret = req("STATE_COOKIE_SECRET")
        if (
            _const_eq(oidc_secret, hub_secret)
            or _const_eq(oidc_secret, cookie_secret)
            or _const_eq(hub_secret, cookie_secret)
        ):
            raise RuntimeError(
                "OIDC_CLIENT_SECRET, HUB_OAUTH_CLIENT_SECRET, and STATE_COOKIE_SECRET must be distinct"
            )

        return cls(
            listen_host=(src.get("LISTEN_HOST") or "0.0.0.0").strip(),
            listen_port=int((src.get("LISTEN_PORT") or "8080").strip()),
            path_prefix=path_prefix,
            public_origin=public_origin,
            internal_origin=internal_origin,
            internal_oidc_endpoints=internal_oidc_endpoints,
            oidc_client_id=req("OIDC_CLIENT_ID"),
            oidc_client_secret=oidc_secret,
            oidc_redirect_uri=req("OIDC_REDIRECT_URI"),
            oidc_signing_key_path=Path(req("OIDC_SIGNING_KEY_PATH")),
            hub_public_url=req("HUB_PUBLIC_URL").rstrip("/"),
            hub_internal_url=req("HUB_INTERNAL_URL").rstrip("/"),
            hub_oauth_client_id=req("HUB_OAUTH_CLIENT_ID"),
            hub_oauth_client_secret=hub_secret,
            state_cookie_secret=cookie_secret,
            allow_confidential_no_pkce=allow_confidential_no_pkce,
            ares_forwardauth_enabled=ares_forwardauth_enabled,
            forwardauth_allowed_prefixes=forwardauth_allowed_prefixes,
            ares_session_ttl_seconds=ares_ttl,
            ares_revalidate_seconds=ares_reval,
            allow_provision_domains=allow_domains,
            username_email_domain=synthetic,
            id_token_ttl_seconds=id_ttl,
            refresh_idle_ttl_seconds=idle_ttl,
            refresh_absolute_ttl_seconds=abs_ttl,
        )


@dataclass
class PendingTxn:
    flow: str  # "oidc" or "ares"
    hub_state: str
    oidc_state: str
    oidc_nonce: str
    code_challenge: str
    redirect_uri: str
    client_id: str
    ares_next: str
    expires_at: float


def sign_pending_txn_cookie(txn: PendingTxn, secret: str) -> str:
    payload = b64url_encode(
        json.dumps(
            {
                "f": txn.flow,
                "h": txn.hub_state,
                "s": txn.oidc_state,
                "n": txn.oidc_nonce,
                "c": txn.code_challenge,
                "r": txn.redirect_uri,
                "i": txn.client_id,
                "a": txn.ares_next,
                "e": txn.expires_at,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    sig = hmac.new(secret.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_pending_txn_cookie(
    cookie_value: str, expected_hub_state: str, secret: str
) -> PendingTxn | None:
    if not cookie_value or "." not in cookie_value:
        return None
    payload, sig_part = cookie_value.rsplit(".", 1)
    expected_sig = hmac.new(
        secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not _const_eq(sig_part, expected_sig):
        return None
    try:
        data = json.loads(b64url_decode(payload).decode("utf-8"))
        if not isinstance(data, dict):
            return None
        hub_state = data["h"]
        flow = str(data.get("f", "oidc"))
        if flow not in ("oidc", "ares"):
            return None
        if not isinstance(hub_state, str) or not _const_eq(hub_state, expected_hub_state):
            return None
        return PendingTxn(
            flow=flow,
            hub_state=hub_state,
            oidc_state=str(data.get("s", "")),
            oidc_nonce=str(data.get("n", "")),
            code_challenge=str(data.get("c", "")),
            redirect_uri=str(data.get("r", "")),
            client_id=str(data.get("i", "")),
            ares_next=str(data.get("a", "/ares/")),
            expires_at=float(data["e"]),
        )
    except (ValueError, KeyError, TypeError):
        return None


def sign_ares_session_cookie(session_id: str, secret: str) -> str:
    # Domain-separate HMAC input from OAuth state cookies.
    mac_input = f"ares-session:{session_id}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), mac_input, hashlib.sha256).hexdigest()
    return f"{session_id}.{sig}"


def verify_ares_session_cookie(cookie_value: str | None, secret: str) -> str | None:
    if not cookie_value or "." not in cookie_value:
        return None
    session_id, sig_part = cookie_value.rsplit(".", 1)
    if not session_id:
        return None
    mac_input = f"ares-session:{session_id}".encode("utf-8")
    expected_sig = hmac.new(secret.encode("utf-8"), mac_input, hashlib.sha256).hexdigest()
    if not _const_eq(sig_part, expected_sig):
        return None
    return session_id


@dataclass
class AuthCodeRecord:
    code: str
    client_id: str
    redirect_uri: str
    nonce: str
    code_challenge: str
    identity: ResolvedIdentity
    hub_access_token: str
    expires_at: float


@dataclass
class RefreshSession:
    family_id: str
    current_token: str
    identity: ResolvedIdentity
    hub_access_token: str
    idle_expires_at: float
    absolute_expires_at: float
    revoked: bool = False
    retired_tokens: list[str] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass
class AresSession:
    session_id: str
    identity: ResolvedIdentity
    hub_access_token: str
    expires_at: float
    last_verified_at: float
    lock: threading.Lock = field(default_factory=threading.Lock)


class HubClient:
    """Minimal HTTP client for JupyterHub's internal OAuth2 and user endpoints."""

    def __init__(self, config: BridgeConfig):
        self.config = config

    def exchange_code(self, code: str) -> str:
        payload = urlencode(
            {
                "client_id": self.config.hub_oauth_client_id,
                "client_secret": self.config.hub_oauth_client_secret,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.config.hub_callback_uri,
            }
        ).encode("utf-8")
        req = Request(
            f"{self.config.hub_internal_url}/hub/api/oauth2/token",
            data=payload,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=self.config.http_timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (HTTPError, URLError, ValueError, OSError) as exc:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Could not verify your JupyterHub login.",
                f"Hub token exchange failed: {type(exc).__name__}",
            ) from exc

        access_token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(access_token, str) or not access_token.strip():
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "JupyterHub did not issue a valid access token.",
                "Hub token exchange returned no access_token",
            )
        return access_token.strip()

    def fetch_user(self, access_token: str) -> dict[str, Any]:
        req = Request(
            f"{self.config.hub_internal_url}/hub/api/user",
            headers={
                "Authorization": f"token {access_token}",
                "Accept": "application/json",
            },
            method="GET",
        )
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=self.config.http_timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            raise BridgeError(
                HTTPStatus.UNAUTHORIZED if exc.code in (401, 403) else HTTPStatus.BAD_GATEWAY,
                "Your JupyterHub session is no longer valid.",
                f"Hub /hub/api/user returned HTTP {exc.code}",
            ) from exc
        except (URLError, ValueError, OSError) as exc:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Could not reach JupyterHub to verify your identity.",
                f"Hub /hub/api/user request failed: {type(exc).__name__}",
            ) from exc

        if not isinstance(body, dict):
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unexpected response from JupyterHub.",
                "Hub /hub/api/user returned non-object JSON",
            )
        return body


class OidcBroker:
    """Core OIDC & Ares ForwardAuth state machine, isolated from HTTP transport."""

    def __init__(
        self,
        config: BridgeConfig,
        signer: Any,
        hub_client: Any,
        *,
        clock: Callable[[], float] = time.time,
    ):
        self.config = config
        self.signer = signer
        self.hub_client = hub_client
        self._clock = clock
        self._lock = threading.Lock()
        self._consumed_states: dict[str, float] = {}
        self._codes: dict[str, AuthCodeRecord] = {}
        self._refresh_by_token: dict[str, str] = {}
        self._refresh_families: dict[str, RefreshSession] = {}
        self._ares_sessions: dict[str, AresSession] = {}

    def discovery_document(self) -> dict[str, Any]:
        return {
            "issuer": self.config.issuer,
            "authorization_endpoint": self.config.authorization_endpoint,
            "token_endpoint": self.config.token_endpoint,
            "jwks_uri": self.config.jwks_uri,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_post",
                "client_secret_basic",
            ],
            "scopes_supported": ["openid", "email", "profile"],
            "claims_supported": [
                "sub",
                "iss",
                "aud",
                "azp",
                "exp",
                "iat",
                "nonce",
                "email",
                "email_verified",
                "preferred_username",
                "name",
            ],
        }

    def jwks_document(self) -> dict[str, Any]:
        return {"keys": [self.signer.jwk()]}

    def _sweep_locked(self, now: float) -> None:
        self._consumed_states = {
            k: exp for k, exp in self._consumed_states.items() if exp > now
        }
        self._codes = {k: v for k, v in self._codes.items() if v.expires_at > now}
        self._ares_sessions = {
            k: v for k, v in self._ares_sessions.items() if v.expires_at > now
        }
        expired_families = [
            fid
            for fid, sess in self._refresh_families.items()
            if sess.revoked or sess.absolute_expires_at <= now or sess.idle_expires_at <= now
        ]
        for fid in expired_families:
            self._refresh_families.pop(fid, None)
        if expired_families:
            expired_set = set(expired_families)
            self._refresh_by_token = {
                tok: fid for tok, fid in self._refresh_by_token.items() if fid not in expired_set
            }

    def start_authorize(self, params: dict[str, list[str]]) -> tuple[str, str | None]:
        """Validate OIDC authorize request; return (redirect_url, state_cookie_value_or_None)."""
        def single(name: str) -> str:
            vals = params.get(name) or []
            if len(vals) > 1:
                raise BridgeError(
                    HTTPStatus.BAD_REQUEST,
                    f"Duplicate {name} parameter.",
                    f"Duplicate OAuth authorize parameter: {name}",
                )
            return vals[0].strip() if vals else ""

        client_id = single("client_id")
        redirect_uri = single("redirect_uri")
        response_type = single("response_type")
        scope = single("scope")
        oidc_state = single("state")
        oidc_nonce = single("nonce")
        code_challenge = single("code_challenge")
        code_challenge_method = single("code_challenge_method")
        prompt = single("prompt")

        if not _const_eq(client_id, self.config.oidc_client_id):
            raise BridgeError(HTTPStatus.BAD_REQUEST, "Unknown OIDC client_id.")
        if not _const_eq(redirect_uri, self.config.oidc_redirect_uri):
            raise BridgeError(HTTPStatus.BAD_REQUEST, "Unregistered redirect_uri.")

        if response_type != "code":
            return self._oidc_error_redirect(redirect_uri, "unsupported_response_type", oidc_state), None

        scopes = set(scope.split())
        if "openid" not in scopes:
            return self._oidc_error_redirect(redirect_uri, "invalid_scope", oidc_state), None

        if not oidc_state or len(oidc_state) > 512:
            return self._oidc_error_redirect(redirect_uri, "invalid_request", oidc_state), None

        if not oidc_nonce or len(oidc_nonce) > 512:
            return self._oidc_error_redirect(redirect_uri, "invalid_request", oidc_state), None

        if code_challenge or code_challenge_method:
            if code_challenge_method != "S256" or not PKCE_CHALLENGE_RE.match(code_challenge):
                return self._oidc_error_redirect(redirect_uri, "invalid_request", oidc_state), None
        elif not self.config.allow_confidential_no_pkce:
            return self._oidc_error_redirect(redirect_uri, "invalid_request", oidc_state), None

        if prompt == "none":
            return self._oidc_error_redirect(redirect_uri, "login_required", oidc_state), None

        now = self._clock()
        hub_state = secrets.token_urlsafe(32)
        txn = PendingTxn(
            flow="oidc",
            hub_state=hub_state,
            oidc_state=oidc_state,
            oidc_nonce=oidc_nonce,
            code_challenge=code_challenge,
            redirect_uri=redirect_uri,
            client_id=client_id,
            ares_next="",
            expires_at=now + self.config.state_ttl_seconds,
        )
        return self._hub_authorize_redirect(hub_state), sign_pending_txn_cookie(
            txn, self.config.state_cookie_secret
        )

    def start_ares_login(self, raw_next: str | None) -> tuple[str, str]:
        """Start JupyterHub OAuth2 login for an Ares ForwardAuth session."""
        if not self.config.ares_forwardauth_enabled:
            raise BridgeError(HTTPStatus.NOT_FOUND, "Ares authentication is not enabled.")
        safe_next = sanitize_ares_next_path(raw_next, self.config.forwardauth_allowed_prefixes)
        now = self._clock()
        hub_state = secrets.token_urlsafe(32)
        txn = PendingTxn(
            flow="ares",
            hub_state=hub_state,
            oidc_state="",
            oidc_nonce="",
            code_challenge="",
            redirect_uri="",
            client_id="",
            ares_next=safe_next,
            expires_at=now + self.config.state_ttl_seconds,
        )
        return self._hub_authorize_redirect(hub_state), sign_pending_txn_cookie(
            txn, self.config.state_cookie_secret
        )

    def _hub_authorize_redirect(self, hub_state: str) -> str:
        hub_auth_query = urlencode(
            {
                "client_id": self.config.hub_oauth_client_id,
                "redirect_uri": self.config.hub_callback_uri,
                "response_type": "code",
                "state": hub_state,
            }
        )
        return f"{self.config.hub_public_url}/hub/api/oauth2/authorize?{hub_auth_query}"

    def handle_hub_callback(
        self, params: dict[str, list[str]], state_cookie_value: str | None
    ) -> tuple[str, str | None]:
        """Complete Hub OAuth2 leg; return (redirect_url, optional_ares_session_cookie)."""
        def single(name: str) -> str:
            vals = params.get(name) or []
            if len(vals) > 1:
                raise BridgeError(
                    HTTPStatus.BAD_REQUEST,
                    f"Duplicate {name} parameter.",
                    f"Duplicate Hub callback parameter: {name}",
                )
            return vals[0].strip() if vals else ""

        hub_error = single("error")
        hub_state = single("state")
        hub_code = single("code")

        if not hub_state:
            raise BridgeError(HTTPStatus.BAD_REQUEST, "Missing OAuth state parameter.")
        txn = verify_pending_txn_cookie(
            state_cookie_value or "", hub_state, self.config.state_cookie_secret
        )
        if txn is None:
            raise BridgeError(
                HTTPStatus.BAD_REQUEST,
                "Login state check failed. Please retry signing in.",
                "State cookie mismatch on Hub callback",
            )

        now = self._clock()
        if txn.expires_at <= now:
            raise BridgeError(
                HTTPStatus.BAD_REQUEST,
                "Your login request expired. Please retry signing in.",
                "Expired pending transaction",
            )
        with self._lock:
            self._sweep_locked(now)
            if hub_state in self._consumed_states:
                raise BridgeError(
                    HTTPStatus.BAD_REQUEST,
                    "Your login request expired. Please retry signing in.",
                    "Replayed pending transaction",
                )
            if len(self._consumed_states) >= MAX_CONSUMED_STATES:
                oldest = min(self._consumed_states.items(), key=lambda item: item[1])[0]
                self._consumed_states.pop(oldest, None)
            self._consumed_states[hub_state] = txn.expires_at

        if txn.flow == "ares":
            if not self.config.ares_forwardauth_enabled:
                raise BridgeError(HTTPStatus.NOT_FOUND, "Ares authentication is not enabled.")
            if hub_error or not hub_code:
                raise BridgeError(
                    HTTPStatus.FORBIDDEN,
                    "JupyterHub sign-in was cancelled or denied.",
                    "Hub denied Ares login",
                )
            hub_access_token = self.hub_client.exchange_code(hub_code)
            hub_user = self.hub_client.fetch_user(hub_access_token)
            identity = resolve_user_identity(
                hub_user.get("name"),
                username_email_domain=self.config.username_email_domain,
                allow_provision_domains=self.config.allow_provision_domains,
            )
            session_id = secrets.token_urlsafe(32)
            sess = AresSession(
                session_id=session_id,
                identity=identity,
                hub_access_token=hub_access_token,
                expires_at=now + self.config.ares_session_ttl_seconds,
                last_verified_at=now,
            )
            with self._lock:
                self._sweep_locked(now)
                user_sids = [
                    (sid, s.expires_at)
                    for sid, s in self._ares_sessions.items()
                    if s.identity.sub == identity.sub
                ]
                if len(user_sids) >= MAX_ARES_SESSIONS_PER_USER:
                    user_sids.sort(key=lambda item: item[1])
                    for evict_sid, _ in user_sids[: len(user_sids) - MAX_ARES_SESSIONS_PER_USER + 1]:
                        self._ares_sessions.pop(evict_sid, None)
                if len(self._ares_sessions) >= MAX_ARES_SESSIONS:
                    oldest_sid = min(
                        self._ares_sessions.items(), key=lambda item: item[1].expires_at
                    )[0]
                    self._ares_sessions.pop(oldest_sid, None)
                self._ares_sessions[session_id] = sess
            signed_cookie = sign_ares_session_cookie(
                session_id, self.config.state_cookie_secret
            )
            return sanitize_ares_next_path(txn.ares_next, self.config.forwardauth_allowed_prefixes), signed_cookie

        if hub_error or not hub_code:
            return self._oidc_error_redirect(txn.redirect_uri, "access_denied", txn.oidc_state), None

        hub_access_token = self.hub_client.exchange_code(hub_code)
        hub_user = self.hub_client.fetch_user(hub_access_token)
        identity = resolve_user_identity(
            hub_user.get("name"),
            username_email_domain=self.config.username_email_domain,
            allow_provision_domains=self.config.allow_provision_domains,
        )

        oidc_code = secrets.token_urlsafe(32)
        record = AuthCodeRecord(
            code=oidc_code,
            client_id=txn.client_id,
            redirect_uri=txn.redirect_uri,
            nonce=txn.oidc_nonce,
            code_challenge=txn.code_challenge,
            identity=identity,
            hub_access_token=hub_access_token,
            expires_at=now + AUTH_CODE_TTL_SECONDS,
        )
        with self._lock:
            self._sweep_locked(now)
            if len(self._codes) >= MAX_AUTH_CODES:
                oldest = min(self._codes.items(), key=lambda item: item[1].expires_at)[0]
                self._codes.pop(oldest, None)
            self._codes[oidc_code] = record

        query = urlencode({"code": oidc_code, "state": txn.oidc_state})
        return f"{txn.redirect_uri}?{query}", None

    def verify_ares_session(self, cookie_value: str | None) -> ResolvedIdentity | None:
        """Verify Ares ForwardAuth session cookie; periodically re-check /hub/api/user."""
        if not self.config.ares_forwardauth_enabled:
            return None
        session_id = verify_ares_session_cookie(cookie_value, self.config.state_cookie_secret)
        if not session_id:
            return None

        now = self._clock()
        with self._lock:
            self._sweep_locked(now)
            sess = self._ares_sessions.get(session_id)
        if sess is None or sess.expires_at <= now:
            return None

        with sess.lock:
            now = self._clock()
            if sess.expires_at <= now:
                with self._lock:
                    self._ares_sessions.pop(session_id, None)
                return None
            if now - sess.last_verified_at >= self.config.ares_revalidate_seconds:
                try:
                    hub_user = self.hub_client.fetch_user(sess.hub_access_token)
                    refreshed = resolve_user_identity(
                        hub_user.get("name"),
                        username_email_domain=self.config.username_email_domain,
                        allow_provision_domains=self.config.allow_provision_domains,
                    )
                except BridgeError as exc:
                    if exc.status >= 500:
                        raise
                    with self._lock:
                        self._ares_sessions.pop(session_id, None)
                    return None
                if not _const_eq(refreshed.sub, sess.identity.sub):
                    with self._lock:
                        self._ares_sessions.pop(session_id, None)
                    return None
                sess.identity = refreshed
                sess.last_verified_at = now
            return sess.identity

    def handle_token(
        self, form_params: dict[str, list[str]], authorization_header: str | None
    ) -> dict[str, Any]:
        """Handle OIDC token endpoint (`authorization_code` and `refresh_token`)."""
        def single(name: str) -> str:
            vals = form_params.get(name) or []
            if len(vals) > 1:
                raise TokenError("invalid_request", f"Duplicate {name} parameter")
            return vals[0].strip() if vals else ""

        for key in ("client_id", "client_secret"):
            if len(form_params.get(key) or []) > 1:
                raise TokenError("invalid_request", f"Duplicate {key} parameter")

        client_id, client_secret = self._extract_client_credentials(
            form_params, authorization_header
        )
        if not (
            _const_eq(client_id, self.config.oidc_client_id)
            and _const_eq(client_secret, self.config.oidc_client_secret)
        ):
            raise TokenError(
                "invalid_client",
                "Client authentication failed",
                status=HTTPStatus.UNAUTHORIZED,
            )

        grant_type = single("grant_type")
        if grant_type == "authorization_code":
            return self._exchange_auth_code(
                code=single("code"),
                redirect_uri=single("redirect_uri"),
                code_verifier=single("code_verifier"),
                client_id=client_id,
            )
        if grant_type == "refresh_token":
            return self._exchange_refresh_token(refresh_token=single("refresh_token"))
        raise TokenError("unsupported_grant_type", "Unsupported grant_type")

    def _extract_client_credentials(
        self, form_params: dict[str, list[str]], authorization_header: str | None
    ) -> tuple[str, str]:
        if authorization_header and authorization_header.lower().startswith("basic "):
            encoded = authorization_header[6:].strip()
            try:
                decoded = base64.b64decode(encoded).decode("utf-8")
            except Exception as exc:
                raise TokenError(
                    "invalid_client",
                    "Malformed Basic authorization header",
                    status=HTTPStatus.UNAUTHORIZED,
                ) from exc
            if ":" not in decoded:
                raise TokenError(
                    "invalid_client",
                    "Malformed Basic authorization header",
                    status=HTTPStatus.UNAUTHORIZED,
                )
            cid, csec = decoded.split(":", 1)
            return unquote_plus(cid), unquote_plus(csec)

        cid = (form_params.get("client_id") or [""])[0].strip()
        csec = (form_params.get("client_secret") or [""])[0].strip()
        return cid, csec

    def _exchange_auth_code(
        self, *, code: str, redirect_uri: str, code_verifier: str, client_id: str
    ) -> dict[str, Any]:
        if not code:
            raise TokenError("invalid_grant", "Missing authorization code")

        now = self._clock()
        with self._lock:
            self._sweep_locked(now)
            record = self._codes.pop(code, None)

        if record is None or record.expires_at <= now:
            raise TokenError("invalid_grant", "Authorization code is invalid or expired")
        if not _const_eq(record.client_id, client_id):
            raise TokenError("invalid_grant", "Authorization code client mismatch")
        if not _const_eq(record.redirect_uri, redirect_uri):
            raise TokenError("invalid_grant", "Authorization code redirect_uri mismatch")
        if record.code_challenge:
            if not PKCE_VERIFIER_RE.match(code_verifier):
                raise TokenError("invalid_grant", "Missing or invalid PKCE code_verifier")
            computed = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
            if not _const_eq(computed, record.code_challenge):
                raise TokenError("invalid_grant", "PKCE verification failed")
        elif not self.config.allow_confidential_no_pkce:
            raise TokenError("invalid_grant", "PKCE is required")

        id_token = self._mint_id_token(record.identity, nonce=record.nonce, now=now)
        refresh_token = self._create_refresh_session(
            record.identity, record.hub_access_token, now=now
        )
        return {
            "access_token": secrets.token_urlsafe(32),
            "token_type": "Bearer",
            "expires_in": self.config.id_token_ttl_seconds,
            "id_token": id_token,
            "refresh_token": refresh_token,
            "scope": "openid email profile",
        }

    def _exchange_refresh_token(self, *, refresh_token: str) -> dict[str, Any]:
        if not refresh_token:
            raise TokenError("invalid_grant", "Missing refresh_token")

        now = self._clock()
        with self._lock:
            self._sweep_locked(now)
            family_id = self._refresh_by_token.get(refresh_token)
            if family_id is None:
                raise TokenError("invalid_grant", "Refresh token is invalid or expired")
            session = self._refresh_families.get(family_id)
            if session is None or session.revoked:
                raise TokenError("invalid_grant", "Refresh session has been revoked")

        with session.lock:
            now = self._clock()
            with self._lock:
                session_now = self._refresh_families.get(family_id)
                if session_now is not session or session.revoked:
                    raise TokenError("invalid_grant", "Refresh session has been revoked")
                if not _const_eq(session.current_token, refresh_token):
                    session.revoked = True
                    self._revoke_family_locked(family_id)
                    raise TokenError("invalid_grant", "Refresh token replay detected")
                if session.absolute_expires_at <= now or session.idle_expires_at <= now:
                    self._revoke_family_locked(family_id)
                    raise TokenError("invalid_grant", "Refresh session expired")
                hub_token = session.hub_access_token
                expected_sub = session.identity.sub

            try:
                hub_user = self.hub_client.fetch_user(hub_token)
                refreshed_identity = resolve_user_identity(
                    hub_user.get("name"),
                    username_email_domain=self.config.username_email_domain,
                    allow_provision_domains=self.config.allow_provision_domains,
                )
            except BridgeError as exc:
                if exc.status >= 500:
                    raise TokenError(
                        "temporarily_unavailable",
                        "JupyterHub is temporarily unavailable",
                        status=HTTPStatus.SERVICE_UNAVAILABLE,
                    ) from exc
                with self._lock:
                    session.revoked = True
                    self._revoke_family_locked(family_id)
                raise TokenError(
                    "invalid_grant", "JupyterHub session is no longer active"
                ) from exc

            if not _const_eq(refreshed_identity.sub, expected_sub):
                with self._lock:
                    session.revoked = True
                    self._revoke_family_locked(family_id)
                raise TokenError("invalid_grant", "JupyterHub subject mismatch")

            now = self._clock()
            if session.absolute_expires_at <= now or session.idle_expires_at <= now:
                with self._lock:
                    self._revoke_family_locked(family_id)
                raise TokenError("invalid_grant", "Refresh session expired")
            id_token = self._mint_id_token(refreshed_identity, nonce=None, now=now)
            new_refresh_token = secrets.token_urlsafe(32)

            with self._lock:
                if (
                    self._refresh_families.get(family_id) is not session
                    or session.revoked
                    or not _const_eq(session.current_token, refresh_token)
                    or session.absolute_expires_at <= now
                    or session.idle_expires_at <= now
                ):
                    self._revoke_family_locked(family_id)
                    raise TokenError("invalid_grant", "Refresh session is no longer valid")
                session.retired_tokens.append(refresh_token)
                while len(session.retired_tokens) > MAX_REPLAY_TOKENS_PER_FAMILY:
                    evicted = session.retired_tokens.pop(0)
                    self._refresh_by_token.pop(evicted, None)
                session.current_token = new_refresh_token
                session.identity = refreshed_identity
                session.idle_expires_at = min(
                    session.absolute_expires_at, now + self.config.refresh_idle_ttl_seconds
                )
                self._refresh_by_token[new_refresh_token] = family_id

            return {
                "access_token": secrets.token_urlsafe(32),
                "token_type": "Bearer",
                "expires_in": self.config.id_token_ttl_seconds,
                "id_token": id_token,
                "refresh_token": new_refresh_token,
                "scope": "openid email profile",
            }

    def _create_refresh_session(
        self, identity: ResolvedIdentity, hub_access_token: str, *, now: float
    ) -> str:
        family_id = secrets.token_urlsafe(16)
        token = secrets.token_urlsafe(32)
        session = RefreshSession(
            family_id=family_id,
            current_token=token,
            identity=identity,
            hub_access_token=hub_access_token,
            idle_expires_at=now + self.config.refresh_idle_ttl_seconds,
            absolute_expires_at=now + self.config.refresh_absolute_ttl_seconds,
        )
        with self._lock:
            self._sweep_locked(now)
            user_fids = [
                (fid, s.idle_expires_at)
                for fid, s in self._refresh_families.items()
                if s.identity.sub == identity.sub
            ]
            if len(user_fids) >= MAX_REFRESH_SESSIONS_PER_USER:
                user_fids.sort(key=lambda item: item[1])
                for evict_fid, _ in user_fids[: len(user_fids) - MAX_REFRESH_SESSIONS_PER_USER + 1]:
                    self._revoke_family_locked(evict_fid)
            if len(self._refresh_families) >= MAX_REFRESH_SESSIONS:
                oldest_fid = min(
                    self._refresh_families.items(), key=lambda item: item[1].idle_expires_at
                )[0]
                self._revoke_family_locked(oldest_fid)
            self._refresh_families[family_id] = session
            self._refresh_by_token[token] = family_id
        return token

    def _revoke_family_locked(self, family_id: str) -> None:
        self._refresh_families.pop(family_id, None)
        self._refresh_by_token = {
            tok: fid for tok, fid in self._refresh_by_token.items() if fid != family_id
        }

    def _mint_id_token(
        self, identity: ResolvedIdentity, *, nonce: str | None, now: float
    ) -> str:
        iat = int(now)
        exp = iat + self.config.id_token_ttl_seconds
        claims: dict[str, Any] = {
            "iss": self.config.issuer,
            "sub": identity.sub,
            "aud": self.config.oidc_client_id,
            "azp": self.config.oidc_client_id,
            "iat": iat,
            "exp": exp,
            "email": identity.email,
            # Assert email_verified only for institutional AAF accounts, never synthetic GitHub addresses.
            "email_verified": identity.sub.startswith("aaf:"),
            "preferred_username": identity.preferred_username,
            "name": identity.name,
        }
        if nonce:
            claims["nonce"] = nonce
        return self.signer.sign_jwt(claims)

    @staticmethod
    def _oidc_error_redirect(redirect_uri: str, error: str, state: str) -> str:
        params: dict[str, str] = {"error": error}
        if state:
            params["state"] = state
        return f"{redirect_uri}?{urlencode(params)}"


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a bounded concurrent worker semaphore."""

    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, max_workers: int = MAX_CONCURRENT_REQUESTS):
        self._concurrency = threading.Semaphore(max_workers)
        super().__init__(server_address, RequestHandlerClass)

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency.release()

    def process_request(self, request, client_address) -> None:
        if not self._concurrency.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._concurrency.release()
            raise


def _is_browser_navigation(headers: Any) -> bool:
    sec_mode = (headers.get("Sec-Fetch-Mode") or "").strip().lower()
    if sec_mode:
        return sec_mode == "navigate"
    accept = (headers.get("Accept") or "").lower()
    method = (headers.get("X-Forwarded-Method") or "GET").strip().upper()
    return method in ("GET", "HEAD") and "text/html" in accept


def make_handler(broker: OidcBroker) -> type[BaseHTTPRequestHandler]:
    prefix = broker.config.normalized_prefix

    class OidcRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "omop-jh-auth"
        sign_in_application = "OMOP VRE"
        sys_version = ""
        timeout = 5

        def version_string(self) -> str:
            return self.server_version

        def log_message(self, fmt: str, *args: Any) -> None:
            path_only = urlsplit(getattr(self, "path", "")).path
            LOG.info("%s %s", getattr(self, "command", "?"), path_only)

        def _send_security_headers(self) -> None:
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")

        def send_error(
            self,
            code: int,
            message: str | None = None,
            explain: str | None = None,
        ) -> None:
            """Override stdlib error page so unhandled methods keep security headers & fixed body."""
            # When parse_request() rejects a malformed request line, stdlib leaves
            # request_version at "HTTP/0.9", causing send_response() to omit status
            # line and headers. Upgrade to protocol_version so security headers send.
            if getattr(self, "request_version", "HTTP/0.9") == "HTTP/0.9":
                self.request_version = self.protocol_version
            try:
                shortmsg = HTTPStatus(code).phrase
            except ValueError:
                shortmsg = "Error"
            body = f"{code} {shortmsg}\n".encode("ascii")
            self.send_response(code, shortmsg)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self.send_header("Connection", "close")
            self.close_connection = True
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if getattr(self, "command", None) != "HEAD" and code >= 200 and code not in (204, 304):
                self.wfile.write(body)

        def _send_json(
            self,
            status: int,
            body: dict[str, Any],
            *,
            cache: str = "no-store",
            close: bool = False,
        ) -> None:
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", cache)
            self.send_header("Pragma", "no-cache")
            self._send_security_headers()
            self.send_header("Connection", "close")
            self.close_connection = True
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_error_html(self, status: int, message: str) -> None:
            safe = html.escape(message, quote=True)
            application = html.escape(self.sign_in_application)
            advice = (
                f"Ask your project administrator to check your access to {application}."
                if status == HTTPStatus.FORBIDDEN
                else f"Return to {application} to start a new sign-in."
            )
            hub = broker.config.hub_public_url
            home = (
                f'<p><a href="{html.escape(hub, quote=True)}/hub/home">Return to the Hub</a></p>'
                if hub.startswith("https://") else ""
            )
            body = (
                "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                "<meta name='viewport' content='width=device-width, initial-scale=1'>"
                f"<title>{application} Sign-In Error</title></head>"
                f"<body><main><h1>Sign-in error</h1><p>{safe}</p>"
                f"<p>{advice}</p>{home}</main></body></html>"
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self.send_header("Connection", "close")
            self.close_connection = True
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _format_cookie(self, name: str, value: str, *, max_age: int) -> str:
            parts = [
                f"{name}={value}",
                "HttpOnly",
                "SameSite=Lax",
                "Path=/",
                f"Max-Age={max_age}",
            ]
            if broker.config.cookie_secure:
                parts.append("Secure")
            return "; ".join(parts)

        def _read_state_cookie(self) -> str | None:
            return parse_named_cookie(
                self.headers.get("Cookie"), broker.config.state_cookie_name
            )

        def _read_ares_cookie(self) -> str | None:
            return parse_named_cookie(
                self.headers.get("Cookie"), broker.config.ares_cookie_name
            )

        def do_GET(self) -> None:  # noqa: N802
            # Always close connections after responding and reject bodies on GET
            # to eliminate HTTP/1.1 request-smuggling desync on pooled proxies.
            self.close_connection = True
            if self.headers.get("Transfer-Encoding"):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_request", "error_description": "Request body not allowed on GET"},
                    close=True,
                )
                return
            cl_headers = self.headers.get_all("Content-Length") or []
            if len(cl_headers) > 1:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_request", "error_description": "Duplicate Content-Length"},
                    close=True,
                )
                return
            if cl_headers:
                try:
                    cl_val = int(cl_headers[0].strip())
                except ValueError:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "invalid_request", "error_description": "Invalid Content-Length"},
                        close=True,
                    )
                    return
                if cl_val != 0:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "invalid_request", "error_description": "Request body not allowed on GET"},
                        close=True,
                    )
                    return
            try:
                self._handle_get()
            except Exception as exc:
                LOG.error("unexpected GET error: %s", type(exc).__name__)
                self._send_error_html(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    "An unexpected error occurred while signing in.",
                )

        def _handle_get(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            params = parse_qs(parsed.query, keep_blank_values=True)

            if path == f"{prefix}/healthz":
                self._send_json(HTTPStatus.OK, {"status": "ok"})
                return
            if path == f"{prefix}/.well-known/openid-configuration":
                self._send_json(
                    HTTPStatus.OK,
                    broker.discovery_document(),
                    cache="public, max-age=300",
                )
                return
            if path == f"{prefix}/.well-known/jwks.json":
                self._send_json(
                    HTTPStatus.OK,
                    broker.jwks_document(),
                    cache="public, max-age=300",
                )
                return
            if path == f"{prefix}/verify":
                if not broker.config.ares_forwardauth_enabled:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"}, close=True)
                    return
                try:
                    identity = broker.verify_ares_session(self._read_ares_cookie())
                except BridgeError:
                    self._send_json(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {"error": "temporarily_unavailable"},
                        close=True,
                    )
                    return
                if identity is not None:
                    self.send_response(HTTPStatus.OK)
                    self.send_header("X-Forwarded-User", identity.sub)
                    self.send_header("Cache-Control", "no-store")
                    self._send_security_headers()
                    self.send_header("Connection", "close")
                    self.close_connection = True
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if not _is_browser_navigation(self.headers):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"}, close=True)
                    return
                forwarded_uri = sanitize_ares_next_path(
                    self.headers.get("X-Forwarded-Uri"),
                    broker.config.forwardauth_allowed_prefixes,
                )
                login_url = f"{broker.config.issuer.rstrip('/')}/ares-login?{urlencode({'next': forwarded_uri})}"
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", login_url)
                self.send_header("Cache-Control", "no-store")
                self._send_security_headers()
                self.send_header("Connection", "close")
                self.close_connection = True
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == f"{prefix}/ares-login":
                next_vals = params.get("next") or []
                if len(next_vals) > 1:
                    self._send_error_html(HTTPStatus.BAD_REQUEST, "Duplicate next parameter.")
                    return
                default_next = f"{broker.config.forwardauth_allowed_prefixes[0]}/"
                raw_next = next_vals[0] if next_vals else default_next
                try:
                    redirect_url, cookie_val = broker.start_ares_login(raw_next)
                except BridgeError as exc:
                    LOG.warning("ares-login failed: %s", exc.log_message)
                    self._send_error_html(exc.status, exc.user_message)
                    return
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", redirect_url)
                self.send_header("Cache-Control", "no-store")
                self._send_security_headers()
                self.send_header(
                    "Set-Cookie",
                    self._format_cookie(
                        broker.config.state_cookie_name,
                        cookie_val,
                        max_age=broker.config.state_ttl_seconds,
                    ),
                )
                self.send_header("Connection", "close")
                self.close_connection = True
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == f"{prefix}/authorize":
                try:
                    redirect_url, cookie_val = broker.start_authorize(params)
                except BridgeError as exc:
                    LOG.warning("authorize failed: %s", exc.log_message)
                    self._send_error_html(exc.status, exc.user_message)
                    return
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", redirect_url)
                self.send_header("Cache-Control", "no-store")
                self._send_security_headers()
                if cookie_val is not None:
                    self.send_header(
                        "Set-Cookie",
                        self._format_cookie(
                            broker.config.state_cookie_name,
                            cookie_val,
                            max_age=broker.config.state_ttl_seconds,
                        ),
                    )
                self.send_header("Connection", "close")
                self.close_connection = True
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == f"{prefix}/callback":
                try:
                    redirect_url, ares_cookie = broker.handle_hub_callback(
                        params, self._read_state_cookie()
                    )
                except BridgeError as exc:
                    LOG.warning("callback failed: %s", exc.log_message)
                    self._send_error_html(exc.status, exc.user_message)
                    return
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", redirect_url)
                self.send_header("Cache-Control", "no-store")
                self._send_security_headers()
                self.send_header(
                    "Set-Cookie",
                    self._format_cookie(broker.config.state_cookie_name, "", max_age=0),
                )
                if ares_cookie is not None:
                    self.send_header(
                        "Set-Cookie",
                        self._format_cookie(
                            broker.config.ares_cookie_name,
                            ares_cookie,
                            max_age=broker.config.ares_session_ttl_seconds,
                        ),
                    )
                self.send_header("Connection", "close")
                self.close_connection = True
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            if parsed.path != f"{prefix}/token":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"}, close=True)
                return

            if self.headers.get("Transfer-Encoding"):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "error": "invalid_request",
                        "error_description": "Transfer-Encoding is not supported",
                    },
                    close=True,
                )
                return

            cl_headers = self.headers.get_all("Content-Length") or []
            if len(cl_headers) > 1:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_request", "error_description": "Duplicate Content-Length"},
                    close=True,
                )
                return
            raw_cl = cl_headers[0] if cl_headers else None
            try:
                content_len = int((raw_cl or "0").strip())
            except ValueError:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_request", "error_description": "Invalid Content-Length"},
                    close=True,
                )
                return
            if content_len < 0 or content_len > 65536:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_request", "error_description": "Invalid Content-Length"},
                    close=True,
                )
                return
            body_bytes = self.rfile.read(content_len)
            if len(body_bytes) != content_len:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_request", "error_description": "Incomplete request body"},
                    close=True,
                )
                return
            raw_body = body_bytes.decode("utf-8", errors="replace")
            form_params = parse_qs(raw_body, keep_blank_values=True)

            try:
                token_resp = broker.handle_token(
                    form_params, self.headers.get("Authorization")
                )
            except TokenError as exc:
                LOG.warning("token request rejected: %s", exc.error)
                self._send_json(
                    exc.status,
                    {"error": exc.error, "error_description": exc.description},
                )
                return
            except Exception as exc:
                LOG.error("unexpected token error: %s", type(exc).__name__)
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": "server_error", "error_description": "Internal error"},
                )
                return

            self._send_json(HTTPStatus.OK, token_resp)

    return OidcRequestHandler


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stdout,
    )
    config = BridgeConfig.from_env()
    signer = OpenSslRsaSigner(config.oidc_signing_key_path)
    broker = OidcBroker(config, signer, HubClient(config))
    server = BoundedThreadingHTTPServer(
        (config.listen_host, config.listen_port),
        make_handler(broker),
    )
    LOG.info(
        "omop-jh-auth listening on %s:%s (issuer=%s kid=%s ares_forwardauth=%s)",
        config.listen_host,
        config.listen_port,
        config.issuer,
        signer.kid,
        config.ares_forwardauth_enabled,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

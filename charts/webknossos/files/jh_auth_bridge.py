"""JupyterHub OAuth2 login bridge for WEBKNOSSOS.

Authenticates Play Australia users against JupyterHub's built-in OAuth2
provider, verifies their email identity via /hub/api/user, auto-provisions an
activated password-less WEBKNOSSOS account in the target organization when
missing, mints a real WEBKNOSSOS Silhouette session cookie via the dedicated
superuser service account's /api/auth/switch endpoint using the user's browser
fingerprint headers, verifies the minted session via /api/user, and revokes the
bridge superuser cookie server-side via /api/auth/logoutEverywhere.

Stdlib-only (Python 3.12+) so the container needs no third-party dependencies.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from email.message import Message
import hashlib
import hmac
import html
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
import unicodedata
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, OpenerDirector, Request, build_opener


LOG = logging.getLogger("webknossos_jh_auth")

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
DOMAIN_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+$")
# GitHub usernames: 1-39 chars of ASCII alphanumerics or single interior hyphens.
GITHUB_USERNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}$", re.ASCII)
# ORCID usernames: reserved orcid_<0000-0000-0000-000x> namespace (underscore keeps it disjoint from GitHub).
ORCID_USERNAME_RE = re.compile(
    r"^orcid_([0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9x])$", re.ASCII
)


def _orcid_check_digit(digits_15: str) -> str:
    total = 0
    for ch in digits_15:
        total = (total + int(ch)) * 2
    remainder = total % 11
    result = (12 - remainder) % 11
    return "X" if result == 10 else str(result)


def _has_valid_orcid_checksum(orcid_id_upper: str) -> bool:
    digits = orcid_id_upper.replace("-", "")
    return len(digits) == 16 and digits[15] == _orcid_check_digit(digits[:15])
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9\- ]+")
PLAIN_STATE_COOKIE_NAME = "wk_jh_oauth_state"
HOST_STATE_COOKIE_NAME = "__Host-wk_jh_oauth_state"
DEFAULT_WK_AUTH_COOKIE_NAME = "id"
COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
MAX_WK_COOKIE_LEN = 4096
DEFAULT_ROOT_SESSION_TIMEOUT_SECONDS = 3
MAX_SESSION_CHECK_RESPONSE_BYTES = 65536
LOCAL_LOGIN_PATH = "/auth/login"
MAX_FINGERPRINT_HEADER_LEN = 512
MAX_CONCURRENT_REQUESTS = 64
OAUTH_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _parse_bool_env(raw: str | None, *, default: bool = False, key: str = "") -> bool:
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if not cleaned:
        return default
    if cleaned in ("true", "1", "yes", "on"):
        return True
    if cleaned in ("false", "0", "no", "off"):
        return False
    raise ValueError(f"Invalid boolean value for {key or 'setting'}: {raw!r}")


class BridgeError(RuntimeError):
    """Error with an HTTP status code and safe user-facing message."""

    def __init__(self, status: int, user_message: str, log_message: str | None = None):
        super().__init__(log_message or user_message)
        self.status = status
        self.user_message = user_message
        self.log_message = log_message or user_message


@dataclass(frozen=True)
class BrowserFingerprint:
    """Browser headers hashed by Silhouette's DefaultFingerprintGenerator."""

    user_agent: str = ""
    accept_language: str | None = None
    accept_charset: str | None = None

    @classmethod
    def from_headers(cls, headers: Any) -> "BrowserFingerprint":
        def clean(raw: str | None) -> str | None:
            if raw is None:
                return None
            cleaned = raw.replace("\r", "").replace("\n", "").strip()
            if not cleaned:
                return None
            return cleaned[:MAX_FINGERPRINT_HEADER_LEN]

        return cls(
            user_agent=clean(headers.get("User-Agent")) or "",
            accept_language=clean(headers.get("Accept-Language")),
            accept_charset=clean(headers.get("Accept-Charset")),
        )


@dataclass(frozen=True)
class BridgeConfig:
    listen_host: str
    listen_port: int
    path_prefix: str
    wk_public_origin: str
    wk_internal_url: str
    wk_organization_id: str
    wk_bridge_email: str
    wk_bridge_password: str
    hub_public_url: str
    hub_internal_url: str
    oauth_client_id: str
    oauth_client_secret: str
    state_cookie_secret: str
    wk_auth_cookie_name: str = DEFAULT_WK_AUTH_COOKIE_NAME
    state_ttl_seconds: int = 300
    http_timeout_seconds: int = 15
    root_session_timeout_seconds: int | float = DEFAULT_ROOT_SESSION_TIMEOUT_SECONDS
    default_next: str = "/dashboard"
    allow_provision_domains: tuple[str, ...] = ()
    allow_privileged_emails: tuple[str, ...] = ()
    username_email_domain: str = ""
    root_landing_enabled: bool = False

    def __post_init__(self) -> None:
        if not COOKIE_NAME_RE.match(self.wk_auth_cookie_name):
            raise ValueError(
                f"WK_AUTH_COOKIE_NAME is not a valid cookie name: {self.wk_auth_cookie_name!r}"
            )
        if self.wk_auth_cookie_name.lower() in (
            PLAIN_STATE_COOKIE_NAME.lower(),
            HOST_STATE_COOKIE_NAME.lower(),
        ):
            raise ValueError(
                "WK_AUTH_COOKIE_NAME must be distinct from the bridge OAuth state cookie name"
            )

    @property
    def wk_public_host(self) -> str:
        return urlsplit(self.wk_public_origin).netloc

    @property
    def cookie_secure(self) -> bool:
        return urlsplit(self.wk_public_origin).scheme.lower() == "https"

    @property
    def state_cookie_name(self) -> str:
        # Use __Host- prefix on HTTPS origins so sibling subdomains on the
        # parent domain (e.g. play.example.org) cannot toss cookies.
        return HOST_STATE_COOKIE_NAME if self.cookie_secure else PLAIN_STATE_COOKIE_NAME

    @property
    def state_cookie_path(self) -> str:
        # __Host- cookies require Path=/.
        return "/" if self.cookie_secure else self.path_prefix

    @property
    def redirect_uri(self) -> str:
        return f"{self.wk_public_origin.rstrip('/')}{self.path_prefix}/callback"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "BridgeConfig":
        src = os.environ if env is None else env

        def require(key: str) -> str:
            val = src.get(key, "").strip()
            if not val:
                raise ValueError(f"Missing required environment variable: {key}")
            return val

        raw_prefix = src.get("PATH_PREFIX", "/jh-auth").strip() or "/jh-auth"
        if not raw_prefix.startswith("/"):
            raw_prefix = "/" + raw_prefix
        path_prefix = raw_prefix.rstrip("/") or "/jh-auth"

        domains_raw = src.get("ALLOW_PROVISION_DOMAINS", "").strip()
        domains = tuple(
            d.strip().lower().lstrip("@")
            for d in domains_raw.split(",")
            if d.strip()
        )

        privileged_raw = src.get("WK_ALLOW_PRIVILEGED_EMAILS", "").strip()
        privileged_emails = tuple(
            e.strip().lower()
            for e in privileged_raw.split(",")
            if e.strip()
        )

        cookie_name = (
            src.get("WK_AUTH_COOKIE_NAME", DEFAULT_WK_AUTH_COOKIE_NAME).strip()
            or DEFAULT_WK_AUTH_COOKIE_NAME
        )

        username_email_domain = (
            src.get("WK_USERNAME_EMAIL_DOMAIN", "").strip().lower().lstrip("@")
        )

        cfg = cls(
            listen_host=src.get("LISTEN_HOST", "0.0.0.0").strip() or "0.0.0.0",
            listen_port=int(src.get("LISTEN_PORT", "8080")),
            path_prefix=path_prefix,
            wk_public_origin=require("WK_PUBLIC_ORIGIN").rstrip("/"),
            wk_internal_url=require("WK_INTERNAL_URL").rstrip("/"),
            wk_organization_id=require("WK_ORGANIZATION_ID"),
            wk_bridge_email=require("WK_BRIDGE_EMAIL").lower(),
            wk_bridge_password=require("WK_BRIDGE_PASSWORD"),
            hub_public_url=require("HUB_PUBLIC_URL").rstrip("/"),
            hub_internal_url=require("HUB_INTERNAL_URL").rstrip("/"),
            oauth_client_id=require("OAUTH_CLIENT_ID"),
            oauth_client_secret=require("OAUTH_CLIENT_SECRET"),
            state_cookie_secret=require("STATE_COOKIE_SECRET"),
            wk_auth_cookie_name=cookie_name,
            state_ttl_seconds=max(60, int(src.get("STATE_TTL_SECONDS", "300"))),
            http_timeout_seconds=max(3, int(src.get("HTTP_TIMEOUT_SECONDS", "15"))),
            root_session_timeout_seconds=max(
                1,
                int(
                    src.get(
                        "ROOT_SESSION_TIMEOUT_SECONDS",
                        str(DEFAULT_ROOT_SESSION_TIMEOUT_SECONDS),
                    )
                ),
            ),
            default_next=src.get("WK_DEFAULT_NEXT", "/dashboard").strip() or "/dashboard",
            allow_provision_domains=domains,
            allow_privileged_emails=privileged_emails,
            username_email_domain=username_email_domain,
            root_landing_enabled=_parse_bool_env(
                src.get("ROOT_LANDING_ENABLED"),
                default=False,
                key="ROOT_LANDING_ENABLED",
            ),
        )
        if not cfg.wk_public_host:
            raise ValueError("WK_PUBLIC_ORIGIN must include scheme and host")
        if len(cfg.state_cookie_secret) < 16:
            raise ValueError("STATE_COOKIE_SECRET must be at least 16 characters")
        if cfg.username_email_domain:
            if not DOMAIN_RE.match(cfg.username_email_domain):
                raise ValueError(
                    f"WK_USERNAME_EMAIL_DOMAIN is not a valid domain: {cfg.username_email_domain!r}"
                )
            bridge_domain = cfg.wk_bridge_email.rsplit("@", 1)[-1]
            if cfg.username_email_domain == bridge_domain:
                raise ValueError(
                    "WK_USERNAME_EMAIL_DOMAIN must be distinct from the WK_BRIDGE_EMAIL domain"
                )
        return cfg


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Message
    body: bytes

    def get_set_cookies(self) -> list[str]:
        return list(self.headers.get_all("Set-Cookie") or [])


class HttpClient:
    """Minimal stdlib HTTP client that never follows redirects automatically."""

    def __init__(self, timeout_seconds: int = 15):
        self.timeout_seconds = timeout_seconds
        self._opener: OpenerDirector = build_opener(_NoRedirectHandler())

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout_seconds: int | float | None = None,
        max_response_bytes: int | None = None,
    ) -> HttpResponse:
        req = Request(url, data=body, headers=headers or {}, method=method)
        # Ensure urllib does not inject Python-urllib/x.y when caller passes User-Agent="".
        if headers and "User-Agent" in headers:
            req.add_unredirected_header("User-Agent", headers["User-Agent"])
        timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds

        def read_bounded(stream: Any) -> bytes:
            if max_response_bytes is None:
                return stream.read()
            data = stream.read(max_response_bytes + 1)
            if len(data) > max_response_bytes:
                raise BridgeError(
                    HTTPStatus.BAD_GATEWAY,
                    "Received oversized response from upstream authentication service.",
                    f"Upstream response for {urlsplit(url).path} exceeded {max_response_bytes} bytes",
                )
            return data

        try:
            with self._opener.open(req, timeout=timeout) as resp:
                return HttpResponse(
                    status=resp.status,
                    headers=resp.headers,
                    body=read_bounded(resp),
                )
        except HTTPError as exc:
            try:
                err_body = (
                    exc.read(max_response_bytes)
                    if max_response_bytes is not None
                    else exc.read()
                )
            finally:
                exc.close()
            return HttpResponse(
                status=exc.code,
                headers=exc.headers,
                body=err_body,
            )
        except TimeoutError as exc:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Upstream authentication service timed out. Please try again.",
                f"Upstream request timed out for {urlsplit(url).path}",
            ) from exc
        except URLError as exc:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to reach upstream authentication service. Please try again.",
                f"Upstream request error for {urlsplit(url).path}: {exc.reason}",
            ) from exc


def sanitize_next_path(candidate: str | None, *, default: str, path_prefix: str) -> str:
    """Allow only safe relative on-site paths; reject open redirects and loops."""
    if not candidate:
        return default
    raw = candidate.strip()
    if not raw or len(raw) > 512:
        return default
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return default
    if not raw.startswith("/") or raw.startswith("//") or raw.startswith("/\\"):
        return default
    if "\\" in raw:
        return default
    parsed = urlsplit(raw)
    if parsed.scheme or parsed.netloc:
        return default
    if parsed.path == path_prefix or parsed.path.startswith(path_prefix + "/"):
        return default
    return raw


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def sign_state_cookie(secret: str, *, state: str, next_path: str, expires_at: int) -> str:
    payload = json.dumps(
        {"s": state, "n": next_path, "exp": expires_at},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    payload_b64 = _b64url_encode(payload)
    sig = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_state_cookie(
    secret: str,
    token: str | None,
    *,
    expected_state: str,
    now: int | None = None,
) -> dict[str, Any]:
    if not token or "." not in token or not expected_state:
        raise BridgeError(
            HTTPStatus.BAD_REQUEST,
            "Login session state is missing or expired. Please sign in again.",
            "Missing OAuth state cookie or query state",
        )
    parts = token.split(".")
    if len(parts) != 2:
        raise BridgeError(
            HTTPStatus.BAD_REQUEST,
            "Invalid login session state. Please sign in again.",
            "Malformed OAuth state cookie",
        )
    payload_b64, sig_b64 = parts
    expected_sig = _b64url_encode(
        hmac.new(
            secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise BridgeError(
            HTTPStatus.BAD_REQUEST,
            "Invalid login session signature. Please sign in again.",
            "OAuth state cookie HMAC mismatch",
        )
    try:
        data = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise BridgeError(
            HTTPStatus.BAD_REQUEST,
            "Corrupted login session state. Please sign in again.",
            "Failed to decode OAuth state cookie payload",
        ) from exc

    if not isinstance(data, dict):
        raise BridgeError(
            HTTPStatus.BAD_REQUEST,
            "Invalid login session state. Please sign in again.",
            "OAuth state cookie payload is not a JSON object",
        )

    cookie_state = data.get("s")
    expires_at = data.get("exp")
    if not isinstance(cookie_state, str) or not isinstance(expires_at, int):
        raise BridgeError(
            HTTPStatus.BAD_REQUEST,
            "Invalid login session state. Please sign in again.",
            "OAuth state cookie missing required fields",
        )

    current_time = int(time.time()) if now is None else now
    if expires_at < current_time:
        raise BridgeError(
            HTTPStatus.BAD_REQUEST,
            "Your login request expired. Please sign in again.",
            "OAuth state cookie expired",
        )

    if not hmac.compare_digest(cookie_state, expected_state):
        raise BridgeError(
            HTTPStatus.BAD_REQUEST,
            "Login state mismatch (possible cross-site request). Please sign in again.",
            "OAuth state parameter mismatch",
        )

    return data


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


@dataclass(frozen=True)
class ResolvedIdentity:
    sub: str
    email: str
    provider: str
    email_verified: bool


def resolve_user_identity(
    raw_username: str | None, *, username_email_domain: str = ""
) -> ResolvedIdentity:
    """Map a JupyterHub username to a provider-disjoint WEBKNOSSOS identity.

    - Email-based usernames (AAF accounts) keep their verified email address
      with ``sub = "aaf:<email>"`` and ``email_verified = True``, while
      rejecting direct emails claiming the reserved synthetic domain.
    - ORCID usernames (``orcid_<0000-0000-0000-000x>``) map to
      ``orcid_<0000-0000-0000-000x>@<username_email_domain>`` with
      ``sub = "orcid:<0000-0000-0000-000X>"`` and ``email_verified = False``.
      Because GitHub usernames cannot contain underscores, ORCID synthetic
      addresses cannot collide with GitHub accounts or AAF emails.
    - Non-email GitHub usernames map to ``<username>@<username_email_domain>``
      with ``sub = "github:<username>"`` and ``email_verified = False``.
    """
    if not isinstance(raw_username, str):
        raise BridgeError(
            HTTPStatus.FORBIDDEN,
            "JupyterHub did not return a valid email address for your account.",
            "JupyterHub username is not a string",
        )
    username = raw_username.strip().lower()
    synthetic_domain = username_email_domain.strip().lower().lstrip("@")

    # Check the reserved orcid_ namespace BEFORE AAF email classification so
    # malformed values such as `orcid_invalid@example.org` are always rejected.
    if username.startswith("orcid_"):
        match = ORCID_USERNAME_RE.match(username)
        if not match:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Your JupyterHub ORCID username cannot be mapped to a WEBKNOSSOS account.",
                "JupyterHub orcid_ username failed format validation",
            )
        orcid_id_lower = match.group(1)
        orcid_id_canonical = orcid_id_lower.upper()
        if not _has_valid_orcid_checksum(orcid_id_canonical):
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Your JupyterHub ORCID username has an invalid ORCID checksum.",
                "JupyterHub orcid_ username failed ISO 7064 MOD 11-2 checksum",
            )
        if not synthetic_domain:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Non-email ORCID accounts are not enabled for WEBKNOSSOS.",
                "Rejected orcid_ username because WK_USERNAME_EMAIL_DOMAIN is unset",
            )
        email = normalize_email(f"orcid_{orcid_id_lower}@{synthetic_domain}")
        return ResolvedIdentity(
            sub=f"orcid:{orcid_id_canonical}",
            email=email,
            provider="orcid",
            email_verified=False,
        )

    if "@" in username:
        email = normalize_email(username)
        if synthetic_domain and email.rsplit("@", 1)[1] == synthetic_domain:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Your JupyterHub account email domain is reserved for non-email accounts.",
                f"Rejected direct email username in reserved synthetic domain: {synthetic_domain}",
            )
        return ResolvedIdentity(
            sub=f"aaf:{email}",
            email=email,
            provider="aaf",
            email_verified=True,
        )

    if not synthetic_domain:
        email = normalize_email(username)
        return ResolvedIdentity(
            sub=f"aaf:{email}",
            email=email,
            provider="aaf",
            email_verified=True,
        )

    if (
        not username
        or username.startswith("aaf_")
        or not GITHUB_USERNAME_RE.match(username)
    ):
        raise BridgeError(
            HTTPStatus.FORBIDDEN,
            "Your JupyterHub account username cannot be mapped to a WEBKNOSSOS account.",
            "JupyterHub non-email username failed validation",
        )
    email = normalize_email(f"{username}@{synthetic_domain}")
    return ResolvedIdentity(
        sub=f"github:{username}",
        email=email,
        provider="github",
        email_verified=False,
    )


def resolve_user_email(
    raw_username: str | None, *, username_email_domain: str = ""
) -> str:
    """Map a JupyterHub username to a WEBKNOSSOS email address."""
    return resolve_user_identity(
        raw_username, username_email_domain=username_email_domain
    ).email


def derive_names_from_email(email: str) -> tuple[str, str]:
    """Derive clean WEBKNOSSOS firstName/lastName passing TextUtils.normalizeStrong."""
    local = email.split("@", 1)[0]
    local = local.split("+", 1)[0]
    ascii_local = unicodedata.normalize("NFKD", local).encode("ascii", "ignore").decode("ascii")
    tokens = [
        SAFE_NAME_RE.sub("", part).strip(" -")
        for part in re.split(r"[._\-\s]+", ascii_local)
    ]
    tokens = [t[:40] for t in tokens if t]

    def clean_case(token: str) -> str:
        # Capitalize cleanly so WEBKNOSSOS suspicious-case-switch check never triggers.
        return token[:1].upper() + token[1:].lower()

    if len(tokens) >= 2:
        first = clean_case(tokens[0])
        last = clean_case(" ".join(tokens[1:])[:60])
    elif len(tokens) == 1:
        first = clean_case(tokens[0])
        last = "User"
    else:
        first = "SciGet"
        last = "User"

    first = SAFE_NAME_RE.sub("", first).strip() or "SciGet"
    last = SAFE_NAME_RE.sub("", last).strip() or "User"
    return first, last


def _is_valid_cookie_value(value: str) -> bool:
    """Validate a single cookie value before sending it in an outbound Cookie header."""
    if not value or len(value) > MAX_WK_COOKIE_LEN:
        return False
    return all(33 <= ord(ch) <= 126 and ch not in ';,\\"' for ch in value)


def parse_request_cookie(cookie_header: str | None, name: str) -> str | None:
    """Extract a single cookie value from a raw Cookie header safely.

    Fails closed (returns None) if multiple cookies share `name` (ambiguous header).
    """
    if not cookie_header:
        return None
    matches: list[str] = []
    for part in cookie_header.split(";"):
        chunk = part.strip()
        if not chunk or "=" not in chunk:
            continue
        k, v = chunk.split("=", 1)
        if k.strip() == name:
            matches.append(v.strip().strip('"'))
    if len(matches) != 1:
        return None
    return matches[0]


def extract_single_auth_set_cookie(
    set_cookie_headers: list[str], cookie_name: str
) -> tuple[str, str] | None:
    """Return (raw_header, value) iff exactly one non-empty cookie_name Set-Cookie exists."""
    matches: list[tuple[str, str]] = []
    for header in set_cookie_headers:
        jar = SimpleCookie()
        try:
            jar.load(header)
        except Exception:
            continue
        if cookie_name in jar:
            morsel = jar[cookie_name]
            val = morsel.value
            max_age_raw = morsel.get("max-age", "")
            # Ignore explicit cookie-clearing headers (empty value or Max-Age=0).
            if not val or max_age_raw == "0":
                continue
            matches.append((header, val))
    if len(matches) != 1:
        return None
    return matches[0]


def is_privileged_user(user_obj: dict[str, Any]) -> bool:
    return bool(
        user_obj.get("isAdmin")
        or user_obj.get("isOrganizationOwner")
        or user_obj.get("isSuperUser")
    )


class AuthBridge:
    """Core OAuth2 + WEBKNOSSOS provisioning and session-minting workflow."""

    def __init__(
        self,
        config: BridgeConfig,
        http_client: HttpClient | None = None,
        *,
        sleep_fn: Callable[[float], None] = time.sleep,
    ):
        self.config = config
        self.http = http_client or HttpClient(timeout_seconds=config.http_timeout_seconds)
        self._sleep = sleep_fn
        self._bridge_lock = threading.Lock()
        self._last_bridge_revoke_monotonic = 0.0

    def build_login_redirect(self, next_param: str | None) -> tuple[str, str]:
        next_path = sanitize_next_path(
            next_param,
            default=self.config.default_next,
            path_prefix=self.config.path_prefix,
        )
        state = secrets.token_urlsafe(32)
        expires_at = int(time.time()) + self.config.state_ttl_seconds
        cookie_val = sign_state_cookie(
            self.config.state_cookie_secret,
            state=state,
            next_path=next_path,
            expires_at=expires_at,
        )
        set_cookie = self._format_state_cookie(cookie_val, max_age=self.config.state_ttl_seconds)
        params = urlencode(
            {
                "client_id": self.config.oauth_client_id,
                "redirect_uri": self.config.redirect_uri,
                "response_type": "code",
                "state": state,
            }
        )
        authorize_url = f"{self.config.hub_public_url}/hub/api/oauth2/authorize?{params}"
        return authorize_url, set_cookie

    def clear_state_cookie_header(self) -> str:
        return self._format_state_cookie("", max_age=0)

    def authenticated_root_redirect_target(self) -> str:
        """Return a safe non-root on-site redirect target for signed-in `/` visits."""
        target = sanitize_next_path(
            self.config.default_next,
            default="/dashboard",
            path_prefix=self.config.path_prefix,
        )
        if (urlsplit(target).path.rstrip("/") or "/") == "/":
            return "/dashboard"
        return target

    def has_active_wk_session(
        self,
        *,
        cookie_header: str | None,
        fingerprint: BrowserFingerprint,
    ) -> bool:
        """Verify whether the caller holds an active WEBKNOSSOS session.

        Reads ONLY the configured WEBKNOSSOS auth cookie (never reading,
        logging, or forwarding the bridge OAuth state cookie or unrelated
        cookies) and validates it server-side against WEBKNOSSOS `/api/user`
        with the caller's Silhouette browser fingerprint headers. Fails closed
        to False on missing, malformed, expired, revoked, or unverifiable
        sessions so unauthenticated visitors see the sign-in landing page.
        """
        wk_cookie = parse_request_cookie(cookie_header, self.config.wk_auth_cookie_name)
        if not wk_cookie or not _is_valid_cookie_value(wk_cookie):
            return False

        try:
            resp = self.http.request(
                "GET",
                f"{self.config.wk_internal_url}/api/user",
                headers=self._wk_headers(fingerprint=fingerprint, cookie=wk_cookie),
                timeout_seconds=self.config.root_session_timeout_seconds,
                max_response_bytes=MAX_SESSION_CHECK_RESPONSE_BYTES,
            )
        except BridgeError as exc:
            LOG.warning("Root session check could not reach WEBKNOSSOS: %s", exc.log_message)
            return False
        except Exception as exc:
            LOG.warning("Root session check failed unexpectedly: %s", type(exc).__name__)
            return False

        if resp.status != HTTPStatus.OK:
            if resp.status >= 500:
                LOG.warning("Root session check /api/user returned status %s", resp.status)
            return False

        if len(resp.body) > MAX_SESSION_CHECK_RESPONSE_BYTES:
            LOG.warning(
                "Root session check /api/user response exceeded %d bytes",
                MAX_SESSION_CHECK_RESPONSE_BYTES,
            )
            return False

        try:
            profile = json.loads(resp.body.decode("utf-8"))
        except Exception:
            LOG.warning("Root session check /api/user returned invalid JSON")
            return False

        if not isinstance(profile, dict):
            return False
        if not str(profile.get("id") or "").strip():
            return False
        if profile.get("isActive") is not True:
            return False
        if profile.get("isAnonymous") is True:
            return False
        actual_email = str(profile.get("email") or "").strip().lower()
        if actual_email and actual_email == self.config.wk_bridge_email:
            return False
        return True

    def _format_state_cookie(self, value: str, *, max_age: int) -> str:
        parts = [
            f"{self.config.state_cookie_name}={value}",
            f"Path={self.config.state_cookie_path}",
            f"Max-Age={max_age}",
            "HttpOnly",
            "SameSite=Lax",
        ]
        if self.config.cookie_secure:
            parts.append("Secure")
        return "; ".join(parts)

    def _wk_headers(
        self,
        *,
        fingerprint: BrowserFingerprint,
        cookie: str | None = None,
        json_body: bool = False,
    ) -> dict[str, str]:
        headers = {
            "Host": self.config.wk_public_host,
            "Origin": self.config.wk_public_origin,
            "Referer": f"{self.config.wk_public_origin}/",
            "Accept": "application/json",
            "User-Agent": fingerprint.user_agent,
        }
        if fingerprint.accept_language is not None:
            headers["Accept-Language"] = fingerprint.accept_language
        if fingerprint.accept_charset is not None:
            headers["Accept-Charset"] = fingerprint.accept_charset
        if json_body:
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = f"{self.config.wk_auth_cookie_name}={cookie}"
        return headers

    def _check_privileged_allowed(self, email: str, user_obj: dict[str, Any]) -> None:
        if is_privileged_user(user_obj) and email not in self.config.allow_privileged_emails:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Privileged WEBKNOSSOS accounts must be explicitly linked by an administrator before using SSO.",
                f"Refused SSO login for unallowlisted privileged account {email}",
            )

    def exchange_code_for_email(self, code: str) -> str:
        token_url = f"{self.config.hub_internal_url}/hub/api/oauth2/token"
        form_body = urlencode(
            {
                "client_id": self.config.oauth_client_id,
                "client_secret": self.config.oauth_client_secret,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.config.redirect_uri,
            }
        ).encode("utf-8")
        token_resp = self.http.request(
            "POST",
            token_url,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            body=form_body,
        )
        if token_resp.status != HTTPStatus.OK:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "JupyterHub rejected the login code. Please try signing in again.",
                f"JupyterHub token exchange failed with status {token_resp.status}",
            )
        try:
            token_data = json.loads(token_resp.body.decode("utf-8"))
        except Exception as exc:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Received invalid response from JupyterHub.",
                "Failed to parse JupyterHub token JSON",
            ) from exc

        access_token = token_data.get("access_token") if isinstance(token_data, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "JupyterHub did not return an access token.",
                "JupyterHub token response missing access_token",
            )

        user_url = f"{self.config.hub_internal_url}/hub/api/user"
        user_resp = self.http.request(
            "GET",
            user_url,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
        )
        if user_resp.status != HTTPStatus.OK:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Failed to verify your JupyterHub identity. Please try again.",
                f"JupyterHub /hub/api/user returned status {user_resp.status}",
            )
        try:
            user_data = json.loads(user_resp.body.decode("utf-8"))
        except Exception as exc:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Received invalid user profile from JupyterHub.",
                "Failed to parse JupyterHub user JSON",
            ) from exc

        if not isinstance(user_data, dict):
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Received invalid user profile from JupyterHub.",
                "JupyterHub user response is not a JSON object",
            )

        email = resolve_user_email(
            user_data.get("name"),
            username_email_domain=self.config.username_email_domain,
        )
        if email == self.config.wk_bridge_email:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "This account cannot sign in through the SSO bridge.",
                "Refused login attempt for bridge service account",
            )
        if self.config.allow_provision_domains:
            domain = email.rsplit("@", 1)[1]
            if domain not in self.config.allow_provision_domains:
                raise BridgeError(
                    HTTPStatus.FORBIDDEN,
                    "Your email domain is not authorized for WEBKNOSSOS.",
                    f"Rejected login for disallowed domain: {domain}",
                )
        return email

    def _wk_bridge_login(self, fingerprint: BrowserFingerprint) -> str:
        # Ensure strict monotonic ordering after a prior logoutEverywhere timestamp.
        elapsed = time.monotonic() - self._last_bridge_revoke_monotonic
        if self._last_bridge_revoke_monotonic > 0 and elapsed < 0.025:
            self._sleep(0.025 - elapsed)

        resp = self.http.request(
            "POST",
            f"{self.config.wk_internal_url}/api/auth/login",
            headers=self._wk_headers(fingerprint=fingerprint, json_body=True),
            body=json.dumps(
                {
                    "email": self.config.wk_bridge_email,
                    "password": self.config.wk_bridge_password,
                }
            ).encode("utf-8"),
        )
        if resp.status != HTTPStatus.OK:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "WEBKNOSSOS authentication bridge is not ready. Please contact an administrator.",
                f"WEBKNOSSOS bridge login failed with status {resp.status}",
            )
        extracted = extract_single_auth_set_cookie(
            resp.get_set_cookies(), self.config.wk_auth_cookie_name
        )
        if not extracted:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "WEBKNOSSOS authentication bridge did not receive a session cookie.",
                f"WEBKNOSSOS bridge login missing single {self.config.wk_auth_cookie_name!r} cookie",
            )
        return extracted[1]

    def _wk_bridge_revoke(self, bridge_cookie: str, fingerprint: BrowserFingerprint) -> bool:
        """Server-side revoke the stateless bridge superuser cookie via logoutEverywhere."""
        revoked = False
        delays = (0.1, 0.2, 0.0)
        try:
            for attempt, delay in enumerate(delays, start=1):
                try:
                    resp = self.http.request(
                        "POST",
                        f"{self.config.wk_internal_url}/api/auth/logoutEverywhere",
                        headers=self._wk_headers(
                            fingerprint=fingerprint, cookie=bridge_cookie, json_body=True
                        ),
                        body=b"{}",
                    )
                    if resp.status == HTTPStatus.OK:
                        revoked = True
                        break
                    LOG.warning(
                        "Bridge logoutEverywhere attempt %d returned status %s",
                        attempt,
                        resp.status,
                    )
                except Exception as exc:
                    LOG.warning("Bridge logoutEverywhere attempt %d failed: %s", attempt, exc)
                if delay > 0:
                    self._sleep(delay)
        finally:
            self._last_bridge_revoke_monotonic = time.monotonic()
        return revoked

    def _wk_find_user(
        self, bridge_cookie: str, email: str, fingerprint: BrowserFingerprint
    ) -> dict[str, Any] | None:
        resp = self.http.request(
            "GET",
            f"{self.config.wk_internal_url}/api/users",
            headers=self._wk_headers(fingerprint=fingerprint, cookie=bridge_cookie),
        )
        if resp.status != HTTPStatus.OK:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to check WEBKNOSSOS user directory.",
                f"WEBKNOSSOS GET /api/users failed with status {resp.status}",
            )
        try:
            users = json.loads(resp.body.decode("utf-8"))
        except Exception as exc:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Invalid response from WEBKNOSSOS user directory.",
                "Failed to parse WEBKNOSSOS /api/users JSON",
            ) from exc

        if not isinstance(users, list):
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Invalid response from WEBKNOSSOS user directory.",
                "WEBKNOSSOS /api/users did not return a JSON list",
            )

        for entry in users:
            if not isinstance(entry, dict):
                continue
            entry_email = entry.get("email")
            if isinstance(entry_email, str) and entry_email.strip().lower() == email:
                return entry
        return None

    def _wk_create_user(
        self, bridge_cookie: str, email: str, fingerprint: BrowserFingerprint
    ) -> str:
        first_name, last_name = derive_names_from_email(email)
        org_segment = quote(self.config.wk_organization_id, safe="")
        payload = {
            "firstName": first_name,
            "lastName": last_name,
            "email": email,
            "autoActivate": True,
        }
        resp = self.http.request(
            "POST",
            f"{self.config.wk_internal_url}/api/auth/createUserInOrganization/{org_segment}",
            headers=self._wk_headers(
                fingerprint=fingerprint, cookie=bridge_cookie, json_body=True
            ),
            body=json.dumps(payload).encode("utf-8"),
        )
        if resp.status == HTTPStatus.OK:
            created_id = resp.body.decode("utf-8", errors="replace").strip().strip('"')
            LOG.info(
                "Provisioned new WEBKNOSSOS user %s in org %s",
                email,
                self.config.wk_organization_id,
            )
            if created_id:
                return created_id
            existing = self._wk_find_user(bridge_cookie, email, fingerprint)
            resolved_id = str(existing.get("id") or "").strip() if existing else ""
            if resolved_id:
                return resolved_id
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to confirm your newly provisioned WEBKNOSSOS account ID. Please try again.",
                f"WEBKNOSSOS createUserInOrganization returned empty id and lookup found none for {email}",
            )

        if resp.status == HTTPStatus.BAD_REQUEST:
            # WEBKNOSSOS inserts multiusers before users, so a concurrent
            # signup can briefly return 400 Email.taken before the org user row
            # becomes visible in /api/users. Retry with short bounded backoff.
            for delay in (0.1, 0.2, 0.3, 0.5):
                existing = self._wk_find_user(bridge_cookie, email, fingerprint)
                if existing is not None:
                    if existing.get("isActive") is not True:
                        raise BridgeError(
                            HTTPStatus.FORBIDDEN,
                            "Your WEBKNOSSOS account is deactivated. Please contact an administrator.",
                            f"Refused deactivated WEBKNOSSOS account {email} after concurrent create",
                        )
                    self._check_privileged_allowed(email, existing)
                    existing_id = str(existing.get("id") or "").strip()
                    if not existing_id:
                        raise BridgeError(
                            HTTPStatus.BAD_GATEWAY,
                            "Unable to verify your WEBKNOSSOS account ID. Please contact an administrator.",
                            f"WEBKNOSSOS directory entry missing id for {email}",
                        )
                    return existing_id
                self._sleep(delay)

        raise BridgeError(
            HTTPStatus.BAD_GATEWAY,
            "Unable to provision your WEBKNOSSOS account. Please contact an administrator.",
            f"WEBKNOSSOS createUserInOrganization returned status {resp.status}",
        )

    def _wk_switch_user(
        self, bridge_cookie: str, email: str, fingerprint: BrowserFingerprint
    ) -> tuple[str, str]:
        resp = self.http.request(
            "GET",
            f"{self.config.wk_internal_url}/api/auth/switch?{urlencode({'to': email})}",
            headers=self._wk_headers(fingerprint=fingerprint, cookie=bridge_cookie),
        )
        if resp.status not in (
            HTTPStatus.OK,
            HTTPStatus.FOUND,
            HTTPStatus.SEE_OTHER,
            HTTPStatus.TEMPORARY_REDIRECT,
        ):
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to establish a WEBKNOSSOS session. Please try again.",
                f"WEBKNOSSOS /api/auth/switch returned status {resp.status}",
            )
        extracted = extract_single_auth_set_cookie(
            resp.get_set_cookies(), self.config.wk_auth_cookie_name
        )
        if not extracted:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to establish a WEBKNOSSOS session. Please try again.",
                f"WEBKNOSSOS /api/auth/switch did not return a single {self.config.wk_auth_cookie_name!r} cookie",
            )
        set_cookie_header, new_cookie_val = extracted
        if hmac.compare_digest(new_cookie_val, bridge_cookie):
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to establish a WEBKNOSSOS session. Please try again.",
                "WEBKNOSSOS /api/auth/switch returned the bridge cookie instead of a user cookie",
            )
        return set_cookie_header, new_cookie_val

    def _wk_verify_user_session(
        self,
        user_cookie: str,
        *,
        expected_email: str,
        expected_user_id: str,
        fingerprint: BrowserFingerprint,
    ) -> None:
        """Verify minted cookie works with the browser fingerprint and targets the right org/user."""
        if not expected_user_id:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to verify your WEBKNOSSOS account ID.",
                f"Missing expected_user_id during verification for {expected_email}",
            )

        resp = self.http.request(
            "GET",
            f"{self.config.wk_internal_url}/api/user",
            headers=self._wk_headers(fingerprint=fingerprint, cookie=user_cookie),
        )
        if resp.status != HTTPStatus.OK:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to verify your new WEBKNOSSOS session. Please try again.",
                f"Minted WEBKNOSSOS session verification /api/user returned status {resp.status}",
            )
        try:
            profile = json.loads(resp.body.decode("utf-8"))
        except Exception as exc:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to verify your new WEBKNOSSOS session.",
                "Failed to parse WEBKNOSSOS /api/user verification JSON",
            ) from exc

        if not isinstance(profile, dict):
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to verify your new WEBKNOSSOS session.",
                "WEBKNOSSOS /api/user returned non-object JSON",
            )

        actual_email = str(profile.get("email") or "").strip().lower()
        actual_org = str(profile.get("organization") or "").strip()
        actual_id = str(profile.get("id") or "").strip()

        if actual_email != expected_email or actual_email == self.config.wk_bridge_email:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "WEBKNOSSOS session identity did not match your JupyterHub account.",
                f"Minted session email mismatch: expected {expected_email}, got {actual_email}",
            )
        if actual_org != self.config.wk_organization_id:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Your WEBKNOSSOS account is not active in the expected organization.",
                f"Minted session organization mismatch for {expected_email}: expected {self.config.wk_organization_id}, got {actual_org}",
            )
        if actual_id != expected_user_id:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "WEBKNOSSOS session user did not match the expected organization account.",
                f"Minted session user id mismatch for {expected_email}: expected {expected_user_id}, got {actual_id}",
            )
        if profile.get("isActive") is not True:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Your WEBKNOSSOS account is deactivated. Please contact an administrator.",
                f"Minted session for {expected_email} reported isActive != true",
            )
        self._check_privileged_allowed(expected_email, profile)

        # Verify linked organization memberships so an unallowlisted user cannot
        # leverage a regular membership in Scigetorg to switch into a privileged
        # membership in another organization via /api/auth/switchOrganization.
        orgs_resp = self.http.request(
            "GET",
            f"{self.config.wk_internal_url}/api/organizations?compact=true",
            headers=self._wk_headers(fingerprint=fingerprint, cookie=user_cookie),
        )
        if orgs_resp.status != HTTPStatus.OK:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to verify your WEBKNOSSOS organization memberships.",
                f"WEBKNOSSOS /api/organizations?compact=true returned status {orgs_resp.status}",
            )
        try:
            orgs_data = json.loads(orgs_resp.body.decode("utf-8"))
        except Exception as exc:
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to verify your WEBKNOSSOS organization memberships.",
                "Failed to parse WEBKNOSSOS /api/organizations JSON",
            ) from exc

        if not isinstance(orgs_data, list):
            raise BridgeError(
                HTTPStatus.BAD_GATEWAY,
                "Unable to verify your WEBKNOSSOS organization memberships.",
                "WEBKNOSSOS /api/organizations did not return a JSON list",
            )

        org_ids = {
            str(item.get("id") or "").strip()
            for item in orgs_data
            if isinstance(item, dict) and str(item.get("id") or "").strip()
        }
        if self.config.wk_organization_id not in org_ids:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Your WEBKNOSSOS account is not a member of the expected organization.",
                f"Minted session for {expected_email} missing {self.config.wk_organization_id} in /api/organizations",
            )
        other_orgs = org_ids - {self.config.wk_organization_id}
        if other_orgs and expected_email not in self.config.allow_privileged_emails:
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                "Multi-organization WEBKNOSSOS accounts must be explicitly linked by an administrator before using SSO.",
                f"Refused multi-organization account {expected_email} with additional orgs {sorted(other_orgs)}",
            )

    def provision_and_mint_session(
        self, email: str, fingerprint: BrowserFingerprint
    ) -> list[str]:
        with self._bridge_lock:
            bridge_cookie = self._wk_bridge_login(fingerprint)
            revoked = False
            had_error = False
            try:
                existing = self._wk_find_user(bridge_cookie, email, fingerprint)
                if existing is not None:
                    if existing.get("isActive") is not True:
                        raise BridgeError(
                            HTTPStatus.FORBIDDEN,
                            "Your WEBKNOSSOS account is deactivated. Please contact an administrator.",
                            f"Refused login for deactivated WEBKNOSSOS account {email}",
                        )
                    self._check_privileged_allowed(email, existing)
                    expected_user_id = str(existing.get("id") or "").strip()
                    if not expected_user_id:
                        raise BridgeError(
                            HTTPStatus.BAD_GATEWAY,
                            "Unable to verify your WEBKNOSSOS account ID. Please contact an administrator.",
                            f"WEBKNOSSOS directory entry missing id for {email}",
                        )
                else:
                    expected_user_id = self._wk_create_user(bridge_cookie, email, fingerprint)

                user_set_cookie_header, user_cookie_val = self._wk_switch_user(
                    bridge_cookie, email, fingerprint
                )
            except Exception:
                had_error = True
                raise
            finally:
                # Always server-side revoke the stateless bridge superuser cookie immediately.
                revoked = self._wk_bridge_revoke(bridge_cookie, fingerprint)
                if not revoked and not had_error:
                    raise BridgeError(
                        HTTPStatus.BAD_GATEWAY,
                        "Unable to finalize WEBKNOSSOS authentication safely. Please try again.",
                        "Refused to issue user cookie because bridge superuser revocation was not confirmed",
                    )

        # Verify minted session outside the bridge lock (uses only the user's cookie).
        self._wk_verify_user_session(
            user_cookie_val,
            expected_email=email,
            expected_user_id=expected_user_id,
            fingerprint=fingerprint,
        )
        LOG.info("Authenticated %s into WEBKNOSSOS via JupyterHub OAuth2", email)
        return [user_set_cookie_header]

    def handle_callback(
        self,
        *,
        query_params: dict[str, list[str]],
        cookie_header: str | None,
        fingerprint: BrowserFingerprint | None = None,
    ) -> tuple[str, list[str]]:
        if "error" in query_params:
            raw_err = (query_params["error"][0] if query_params["error"] else "").strip()
            err = raw_err if OAUTH_ERROR_CODE_RE.fullmatch(raw_err) else "access_denied"
            raise BridgeError(
                HTTPStatus.FORBIDDEN,
                f"JupyterHub login was cancelled or denied ({err}).",
                f"JupyterHub OAuth callback returned error={err}",
            )

        code = (query_params.get("code") or [""])[0].strip()
        state = (query_params.get("state") or [""])[0].strip()
        if not code or not state:
            raise BridgeError(
                HTTPStatus.BAD_REQUEST,
                "Missing authorization code or state from JupyterHub. Please sign in again.",
                "OAuth callback missing code or state",
            )

        state_token = parse_request_cookie(cookie_header, self.config.state_cookie_name)

        state_data = verify_state_cookie(
            self.config.state_cookie_secret,
            state_token,
            expected_state=state,
        )
        next_path = sanitize_next_path(
            state_data.get("n") if isinstance(state_data.get("n"), str) else None,
            default=self.config.default_next,
            path_prefix=self.config.path_prefix,
        )

        email = self.exchange_code_for_email(code)
        user_cookies = self.provision_and_mint_session(
            email, fingerprint or BrowserFingerprint()
        )
        return next_path, user_cookies


_STRICT_NON_HTML_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"

_LANDING_CSS = (
    ":root{color-scheme:light;}"
    "*{box-sizing:border-box;}"
    "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
    "padding:1.5rem;background:#f4f6fa;color:#111827;"
    "font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
    "-webkit-font-smoothing:antialiased;}"
    ".card{width:100%;max-width:25rem;background:#ffffff;border:1px solid #d9e0ec;"
    "border-radius:12px;padding:2rem 1.75rem;box-shadow:0 8px 24px rgba(43,58,103,0.08);"
    "text-align:center;}"
    ".brand{display:inline-flex;align-items:center;gap:0.45rem;padding:0.25rem 0.7rem;"
    "border-radius:999px;background:#eef1f7;color:#2b3a67;font-size:0.78rem;"
    "font-weight:600;letter-spacing:0.04em;text-transform:uppercase;}"
    ".brand-dot{width:0.5rem;height:0.5rem;border-radius:50%;background:#6779af;display:inline-block;}"
    "h1{margin:1rem 0 0.5rem;font-size:1.5rem;font-weight:700;letter-spacing:-0.01em;color:#1b2544;}"
    ".subtitle{margin:0 0 1.75rem;font-size:0.95rem;line-height:1.5;color:#4b5563;}"
    ".btn-primary{display:block;width:100%;padding:0.8rem 1.15rem;border-radius:8px;"
    "background:#2b3a67;color:#ffffff;font-size:0.98rem;font-weight:600;text-decoration:none;"
    "transition:background-color 0.15s ease;}"
    ".btn-primary:hover{background:#1f2b4f;}"
    ".btn-primary:focus-visible{outline:3px solid #6779af;outline-offset:2px;}"
    ".divider{margin:1.5rem 0 1rem;border:0;border-top:1px solid #e5e7eb;}"
    "details{margin-top:1rem;color:#374151;font-size:0.95rem;line-height:1.5;}"
    "summary{cursor:pointer;text-decoration:underline;}"
    ".secondary-link{display:inline-block;font-size:0.84rem;color:#6b7280;"
    "text-decoration:none;padding:0.25rem 0.4rem;border-radius:4px;}"
    ".secondary-link:hover{color:#2b3a67;text-decoration:underline;}"
    ".secondary-link:focus-visible{outline:2px solid #6779af;outline-offset:2px;}"
)

_ERROR_CSS = (
    "body{font-family:system-ui,-apple-system,sans-serif;max-width:34rem;"
    "margin:4rem auto;padding:0 1.25rem;color:#1f2937;}"
    ".card{border:1px solid #d1d5db;border-radius:8px;padding:1.5rem;background:#fff;}"
    "h1{font-size:1.25rem;margin-top:0;}"
    "a.btn{display:inline-block;margin-top:1rem;padding:0.6rem 1rem;"
    "background:#2563eb;color:#fff;text-decoration:none;border-radius:6px;}"
)


def _style_csp(css: str) -> str:
    digest = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
    return (
        f"default-src 'none'; style-src 'sha256-{digest}'; img-src 'none'; "
        "script-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
    )


_LANDING_CSP = _style_csp(_LANDING_CSS)
_ERROR_CSP = _style_csp(_ERROR_CSS)


def _render_landing_page(login_path: str, local_login_path: str = LOCAL_LOGIN_PATH) -> bytes:
    escaped_login = html.escape(login_path, quote=True)
    escaped_local = html.escape(local_login_path, quote=True)
    body = (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "  <title>Sign in — WEBKNOSSOS | SciGet</title>\n"
        f"  <style>{_LANDING_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <main class="card">\n'
        '    <div class="brand"><span class="brand-dot" aria-hidden="true"></span>SciGet</div>\n'
        "    <h1>WEBKNOSSOS</h1>\n"
        '    <p class="subtitle">Sign in with your SciGetHub account to view and annotate 3D microscopy datasets.</p>\n'
        f'    <a class="btn-primary" href="{escaped_login}">Sign in with SciGetHub</a>\n'
        "    <details><summary>Can’t see your datasets?</summary>\n"
        "      <p>If your folder is empty, ask your project administrator to check "
        "your team membership and access to the dataset.</p></details>\n"
        '    <hr class="divider">\n'
        f'    <a class="secondary-link" href="{escaped_local}">Local admin sign-in</a>\n'
        "  </main>\n"
        "</body>\n"
        "</html>\n"
    )
    return body.encode("utf-8")


def _render_error_page(status: int, message: str, login_path: str) -> bytes:
    escaped_msg = html.escape(message)
    escaped_login = html.escape(login_path, quote=True)
    advice = (
        "Ask your project administrator to check your access to WEBKNOSSOS."
        if status == HTTPStatus.FORBIDDEN
        else "Start a new sign-in. If the problem continues, contact your project administrator."
    )
    body = (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "  <title>WEBKNOSSOS Sign-In Error</title>\n"
        f"  <style>{_ERROR_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <main class="card">\n'
        f"    <h1>Sign-in could not be completed ({status})</h1>\n"
        f"    <p>{escaped_msg}</p>\n"
        f"    <p>{advice}</p>\n"
        f'    <a class="btn" href="{escaped_login}">Try signing in with SciGetHub again</a>\n'
        "  </main>\n"
        "</body>\n"
        "</html>\n"
    )
    return body.encode("utf-8")


def make_handler(bridge: AuthBridge) -> type[BaseHTTPRequestHandler]:
    prefix = bridge.config.path_prefix

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(bridge.config.http_timeout_seconds)

        def log_message(self, format: str, *args: Any) -> None:
            # Never log raw query strings (which contain OAuth codes and states).
            # Skip high-frequency kubelet health checks and idle keep-alive timeouts.
            path_only = urlsplit(getattr(self, "path", "") or "").path.rstrip("/") or "/"
            if path_only == f"{prefix}/healthz":
                return
            if len(args) < 2 or not args[1]:
                LOG.debug("HTTP handler notice on %s", path_only)
                return
            LOG.info("%s %s %s", self.command, path_only, args[1])

        def _has_disallowed_body_headers(self) -> bool:
            if not hasattr(self.headers, "get_all"):
                return False
            cl_headers = self.headers.get_all("Content-Length") or []
            return bool(
                self.headers.get_all("Transfer-Encoding")
                or len(cl_headers) > 1
                or (len(cl_headers) == 1 and cl_headers[0].strip() != "0")
            )

        def handle_expect_100(self) -> bool:
            self.close_connection = True
            if self.command in ("GET", "HEAD") and self._has_disallowed_body_headers():
                self.send_error(HTTPStatus.BAD_REQUEST)
            else:
                self.send_error(HTTPStatus.EXPECTATION_FAILED)
            return False

        def parse_request(self) -> bool:
            if not super().parse_request():
                return False
            if self.command in ("GET", "HEAD") and self._has_disallowed_body_headers():
                self.close_connection = True
                self.send_error(HTTPStatus.BAD_REQUEST)
                return False
            return True

        def send_error(
            self,
            code: int,
            message: str | None = None,
            explain: str | None = None,
        ) -> None:
            """Override stdlib error page so unhandled methods keep security headers."""
            if getattr(self, "request_version", "HTTP/0.9") == "HTTP/0.9":
                self.request_version = self.protocol_version
            try:
                shortmsg = HTTPStatus(code).phrase
            except ValueError:
                shortmsg = "Error"
            body = f"{code} {shortmsg}\n".encode("ascii")
            self.send_response(code, shortmsg)
            self._send_security_headers()
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.close_connection = True
            self.end_headers()
            if getattr(self, "command", None) != "HEAD" and code >= 200 and code not in (204, 304):
                self.wfile.write(body)
            self.wfile.flush()

        def do_HEAD(self) -> None:  # noqa: N802
            raw_path = self.path.split("?", 1)[0].split("#", 1)[0]
            if bridge.config.root_landing_enabled and raw_path == "/":
                self._handle_root(head_only=True)
                return
            parsed = urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path == f"{prefix}/healthz":
                self.send_response(HTTPStatus.OK)
                self._send_security_headers()
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", "3")
                self.end_headers()
                return
            self.send_response(HTTPStatus.NOT_FOUND)
            self._send_security_headers()
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _send_security_headers(self, *, csp: str = _STRICT_NON_HTML_CSP) -> None:
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Content-Security-Policy", csp)

        def _send_text(self, status: int, text: str) -> None:
            payload = text.encode("utf-8")
            self.send_response(status)
            self._send_security_headers()
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _send_error_html(self, status: int, message: str, *, clear_state: bool = False) -> None:
            payload = _render_error_page(status, message, f"{prefix}/login")
            self.send_response(status)
            self._send_security_headers(csp=_ERROR_CSP)
            if clear_state:
                self.send_header("Set-Cookie", bridge.clear_state_cookie_header())
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _handle_root(self, *, head_only: bool) -> None:
            fingerprint = BrowserFingerprint.from_headers(self.headers)
            cookie_headers = self.headers.get_all("Cookie") or []
            joined_cookies = "; ".join(cookie_headers) if cookie_headers else None
            if bridge.has_active_wk_session(
                cookie_header=joined_cookies,
                fingerprint=fingerprint,
            ):
                target = bridge.authenticated_root_redirect_target()
                self.send_response(HTTPStatus.FOUND)
                self._send_security_headers()
                self.send_header("Vary", "Cookie")
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            payload = _render_landing_page(f"{prefix}/login", LOCAL_LOGIN_PATH)
            self.send_response(HTTPStatus.OK)
            self._send_security_headers(csp=_LANDING_CSP)
            self.send_header("Vary", "Cookie")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if not head_only:
                self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802
            raw_path = self.path.split("?", 1)[0].split("#", 1)[0]
            if bridge.config.root_landing_enabled and raw_path == "/":
                self._handle_root(head_only=False)
                return
            parsed = urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            query = parse_qs(parsed.query, keep_blank_values=False)

            if path == f"{prefix}/healthz":
                self._send_text(HTTPStatus.OK, "ok\n")
                return

            if path in (prefix, f"{prefix}/login"):
                next_param = (query.get("next") or [None])[0]
                authorize_url, state_cookie = bridge.build_login_redirect(next_param)
                self.send_response(HTTPStatus.FOUND)
                self._send_security_headers()
                self.send_header("Set-Cookie", state_cookie)
                self.send_header("Location", authorize_url)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if path == f"{prefix}/callback":
                try:
                    fingerprint = BrowserFingerprint.from_headers(self.headers)
                    next_path, user_cookies = bridge.handle_callback(
                        query_params=query,
                        cookie_header=self.headers.get("Cookie"),
                        fingerprint=fingerprint,
                    )
                except BridgeError as exc:
                    LOG.warning("OAuth callback error (%s): %s", exc.status, exc.log_message)
                    self._send_error_html(exc.status, exc.user_message, clear_state=True)
                    return
                except Exception:
                    LOG.exception("Unhandled error in OAuth callback")
                    self._send_error_html(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        "An unexpected error occurred while signing you in. Please try again.",
                        clear_state=True,
                    )
                    return

                self.send_response(HTTPStatus.FOUND)
                self._send_security_headers()
                self.send_header("Set-Cookie", bridge.clear_state_cookie_header())
                for cookie_hdr in user_cookies:
                    self.send_header("Set-Cookie", cookie_hdr)
                self.send_header("Location", next_path)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            self._send_text(HTTPStatus.NOT_FOUND, "not found\n")

    return Handler


class BridgeHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]):
        self._concurrency = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        super().__init__(server_address, handler_cls)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._concurrency.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    b"Content-Length: 19\r\n"
                    b"Connection: close\r\n\r\n"
                    b"service unavailable"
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

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            try:
                request.settimeout(30)
            except OSError:
                pass
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency.release()


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stdout,
    )
    config = BridgeConfig.from_env()
    bridge = AuthBridge(config)
    server = BridgeHTTPServer((config.listen_host, config.listen_port), make_handler(bridge))
    LOG.info(
        "Starting WEBKNOSSOS JupyterHub OAuth2 bridge on %s:%d (prefix=%s, org=%s, root_landing=%s)",
        config.listen_host,
        config.listen_port,
        config.path_prefix,
        config.wk_organization_id,
        config.root_landing_enabled,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

"""Multi-provider login supporting AAF, GitHub, and opt-in ORCID OAuth2/OIDC."""
import base64
import json
import re
import time
from urllib.parse import urlsplit

from oauthenticator.generic import GenericOAuthenticator
from jupyterhub.utils import url_path_join

try:
    from oauthenticator.oauth2 import OAuthenticator as _BaseOAuthenticator
except ImportError:  # pragma: no cover - lightweight unit test stubs
    _BaseOAuthenticator = GenericOAuthenticator

try:
    from traitlets import Bool as _Bool
    from traitlets import Unicode as _Unicode
    from traitlets import default as _default
    from traitlets import validate as _validate
    from traitlets.config import Config as _TraitletsConfig
except ImportError:  # pragma: no cover - lightweight unit test stubs
    _Bool = None
    _Unicode = None
    _default = None
    _validate = None
    _TraitletsConfig = None


ORCID_ID_RE = re.compile(r"^[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9X]$", re.ASCII)
ORCID_USERNAME_RE = re.compile(r"^orcid_([0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9x])$", re.ASCII)
ALLOWED_ORCID_SCOPES = frozenset({"openid", "/authenticate"})
DEFAULT_ORCID_ISSUER = "https://orcid.org"
DEFAULT_ORCID_AUTHORIZE_URL = f"{DEFAULT_ORCID_ISSUER}/oauth/authorize"
DEFAULT_ORCID_TOKEN_URL = f"{DEFAULT_ORCID_ISSUER}/oauth/token"
DEFAULT_ORCID_USERDATA_URL = f"{DEFAULT_ORCID_ISSUER}/oauth/userinfo"


class ORCIDIdTokenExpiredError(ValueError):
    """Raised when an ORCID OpenID Connect id_token has passed its exp claim."""


def _orcid_check_digit(digits_15):
    """Compute the ISO 7064 MOD 11-2 check digit for the first 15 ORCID digits."""
    total = 0
    for ch in digits_15:
        total = (total + int(ch)) * 2
    remainder = total % 11
    result = (12 - remainder) % 11
    return "X" if result == 10 else str(result)


def is_orcid_username(username):
    """Return True for any username in the reserved orcid_ namespace."""
    normalized = (username or "").strip().lower()
    return normalized.startswith("orcid_")


def is_aaf_username(username):
    """Return True for AAF identities (email-based on SciGet, or legacy aaf_)."""
    normalized = (username or "").strip().lower()
    if normalized.startswith("orcid_"):
        return False
    return normalized.startswith("aaf_") or "@" in normalized


def validate_orcid_id(value):
    """Strictly validate an ASCII ORCID iD and its ISO 7064 MOD 11-2 checksum."""
    if not isinstance(value, str):
        raise ValueError("ORCID identity did not return a valid ORCID iD")
    cleaned = value.strip()
    if not ORCID_ID_RE.fullmatch(cleaned):
        raise ValueError("ORCID identity returned an invalid ORCID iD format")
    digits = cleaned.replace("-", "")
    if digits[15] != _orcid_check_digit(digits[:15]):
        raise ValueError("ORCID identity failed ISO 7064 MOD 11-2 checksum validation")
    return cleaned


def format_orcid_username(orcid_id):
    """Format a validated ORCID iD into the reserved Hub username namespace."""
    validated = validate_orcid_id(orcid_id)
    return f"orcid_{validated.lower()}"


def _b64url_decode(value):
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _normalize_https_origin(url, label, *, require_root_path=False):
    raw = (url or "").strip()
    parsed = urlsplit(raw)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"ORCID {label} must be an https:// URL without credentials")
    if require_root_path and parsed.path not in ("", "/"):
        raise ValueError(f"ORCID {label} must be an origin URL without a path")
    return f"{parsed.scheme}://{parsed.netloc}".lower()


def _validate_orcid_scopes(scopes):
    if not isinstance(scopes, (list, tuple)) or not scopes:
        raise ValueError("ORCID scope must be a non-empty list of minimal scopes")
    cleaned = []
    for item in scopes:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("ORCID scope entries must be non-empty strings")
        scope = item.strip()
        if scope not in ALLOWED_ORCID_SCOPES:
            raise ValueError(
                f"ORCID scope {scope!r} is not allowed; use 'openid' and/or '/authenticate'"
            )
        if scope not in cleaned:
            cleaned.append(scope)
    return cleaned


def _parse_and_validate_orcid_id_token(
    id_token, *, expected_issuer, expected_client_id, now=None
):
    """Decode and validate an ORCID OpenID Connect id_token received from token_url."""
    if not isinstance(id_token, str) or id_token.count(".") != 2:
        raise ValueError("ORCID token response returned a malformed id_token")
    header_b64, payload_b64, sig_b64 = id_token.split(".")
    if not header_b64 or not payload_b64 or not sig_b64:
        raise ValueError("ORCID id_token is missing required JWT segments")
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise ValueError("ORCID id_token could not be decoded") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("ORCID id_token header and claims must be JSON objects")

    alg = header.get("alg")
    if not isinstance(alg, str) or not alg.strip() or alg.strip().lower() == "none":
        raise ValueError("ORCID id_token uses a disallowed signing algorithm")

    iss = str(claims.get("iss") or "").rstrip("/").lower()
    if iss != expected_issuer.rstrip("/").lower():
        raise ValueError(
            f"ORCID id_token issuer mismatch: expected {expected_issuer!r}, got {iss!r}"
        )

    # OIDC Core 3.1.3.7: reject untrusted additional audiences and verify azp if present.
    aud = claims.get("aud")
    if isinstance(aud, str):
        aud_ok = aud == expected_client_id
    elif isinstance(aud, list):
        aud_ok = len(aud) == 1 and aud[0] == expected_client_id
    else:
        aud_ok = False
    if not aud_ok:
        raise ValueError("ORCID id_token audience must contain only the configured client_id")

    if "azp" in claims and claims["azp"] is not None:
        azp = claims["azp"]
        if not isinstance(azp, str) or azp != expected_client_id:
            raise ValueError("ORCID id_token azp does not match configured client_id")

    current_time = time.time() if now is None else float(now)
    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        raise ValueError("ORCID id_token is missing numeric exp claim")
    if float(exp) < current_time - 60:
        raise ORCIDIdTokenExpiredError("ORCID id_token is expired")

    nbf = claims.get("nbf")
    if nbf is not None:
        if isinstance(nbf, bool) or not isinstance(nbf, (int, float)) or float(nbf) > current_time + 60:
            raise ValueError("ORCID id_token is not yet valid")

    sub = validate_orcid_id(claims.get("sub"))
    return sub, claims


def validate_orcid_token_response(
    token_info, *, expected_issuer, expected_client_id, scopes, now=None
):
    """Validate an ORCID OAuth2/OIDC token endpoint response and return (orcid_id, claims)."""
    if not isinstance(token_info, dict):
        raise ValueError("ORCID token endpoint did not return a JSON object")
    if token_info.get("error"):
        raise ValueError("ORCID token endpoint returned an OAuth error")
    access_token = token_info.get("access_token")
    if not isinstance(access_token, str) or not access_token.strip():
        raise ValueError("ORCID token response is missing access_token")
    token_type = token_info.get("token_type")
    if token_type is not None and str(token_type).strip().lower() != "bearer":
        raise ValueError("ORCID token response returned an unexpected token_type")

    token_orcid = None
    if "orcid" in token_info and token_info["orcid"] is not None:
        token_orcid = validate_orcid_id(token_info["orcid"])

    id_token_sub = None
    id_token_claims = None
    raw_id_token = token_info.get("id_token")
    if "openid" in scopes:
        if not raw_id_token:
            raise ValueError("ORCID OpenID token response is missing id_token")
        id_token_sub, id_token_claims = _parse_and_validate_orcid_id_token(
            raw_id_token,
            expected_issuer=expected_issuer,
            expected_client_id=expected_client_id,
            now=now,
        )
    elif raw_id_token:
        id_token_sub, id_token_claims = _parse_and_validate_orcid_id_token(
            raw_id_token,
            expected_issuer=expected_issuer,
            expected_client_id=expected_client_id,
            now=now,
        )

    if token_orcid and id_token_sub and token_orcid != id_token_sub:
        raise ValueError("ORCID token response orcid and id_token sub do not match")

    orcid_id = id_token_sub or token_orcid
    if not orcid_id:
        raise ValueError("ORCID token response did not include a verified ORCID iD")
    return orcid_id, id_token_claims


_BLOCKED_ORCID_CONFIG_SECTIONS = frozenset(
    {
        "OAuthenticator",
        "GenericOAuthenticator",
        "GitHubOAuthenticator",
        "CILogonOAuthenticator",
    }
)


def _isolated_provider_config(config, section_name):
    """Return a config containing only Authenticator and the target section.

    Strips shared OAuthenticator and sibling provider sections (Generic, GitHub,
    CILogon) so credentials, TLS flags, and URLs can never leak into
    ORCIDOAuthenticator — whether installed via dual_auth.install() or
    instantiated directly.
    """
    if not config:
        return config
    if _TraitletsConfig is not None and isinstance(config, _TraitletsConfig):
        isolated = _TraitletsConfig()
        for key in ("Authenticator", section_name):
            if key in config and key not in _BLOCKED_ORCID_CONFIG_SECTIONS:
                isolated[key] = config[key]
        return isolated
    if isinstance(config, dict):
        return {
            key: config[key]
            for key in ("Authenticator", section_name)
            if key in config and key not in _BLOCKED_ORCID_CONFIG_SECTIONS
        }
    return config


class AAFOAuthenticator(GenericOAuthenticator):
    async def authenticate(self, handler, data=None, **kwargs):
        result = await super().authenticate(handler, data, **kwargs)
        if result:
            normalized = self.normalize_username(result["name"])
            if is_orcid_username(normalized):
                raise ValueError("AAF identity cannot use the reserved ORCID namespace")
            if not is_aaf_username(normalized):
                raise ValueError("AAF identity must return an email address")
        return result


class ORCIDOAuthenticator(_BaseOAuthenticator):
    """Opt-in ORCID OAuth2 / OpenID Connect authenticator."""

    login_service = "ORCID"
    user_auth_state_key = "oauth_user"
    # Never inherit generic OAUTH_* environment variables from another provider.
    client_id_env = ""
    client_secret_env = ""
    validate_server_cert_env = ""

    if _Unicode is not None:
        expected_issuer = _Unicode("", config=True)
        oauth_callback_url = _Unicode("", config=True)
        userdata_token_method = _Unicode("header", config=True)
    if _Bool is not None:
        basic_auth = _Bool(False, config=True)
        validate_server_cert = _Bool(True, config=True)

    # Override old-style OAuthenticator default hooks so OAUTH_CLIENT_ID,
    # OAUTH_CLIENT_SECRET, and OAUTH_TLS_VERIFY env vars are never read.
    def _client_id_default(self):
        return ""

    def _client_secret_default(self):
        return ""

    def _validate_server_cert_default(self):
        return True

    if _default is not None:
        @_default("client_id")
        def _default_client_id(self):
            return ""

        @_default("client_secret")
        def _default_client_secret(self):
            return ""

        @_default("validate_server_cert")
        def _default_validate_server_cert(self):
            return True

        @_default("authorize_url")
        def _default_authorize_url(self):
            return DEFAULT_ORCID_AUTHORIZE_URL

        @_default("token_url")
        def _default_token_url(self):
            return DEFAULT_ORCID_TOKEN_URL

        @_default("userdata_url")
        def _default_userdata_url(self):
            try:
                origin = _normalize_https_origin(self.token_url, "token_url")
            except ValueError:
                origin = DEFAULT_ORCID_ISSUER
            return f"{origin}/oauth/userinfo"

        @_default("scope")
        def _default_scope(self):
            return ["openid"]

        @_default("logout_redirect_url")
        def _default_logout_redirect_url(self):
            return ""

        @_default("oauth_callback_url")
        def _default_oauth_callback_url(self):
            return ""

        @_default("basic_auth")
        def _default_basic_auth(self):
            return False

        @_default("userdata_token_method")
        def _default_userdata_token_method(self):
            return "header"

    if _validate is not None:
        @_validate("validate_server_cert")
        def _validate_server_cert_must_be_true(self, proposal):
            if proposal.value is not True:
                raise ValueError(
                    "ORCID OAuth requires TLS certificate verification (validate_server_cert=True)"
                )
            return True

    def __init__(self, **kwargs):
        if kwargs.get("validate_server_cert") is False:
            raise ValueError(
                "ORCID OAuth requires TLS certificate verification (validate_server_cert=True)"
            )
        if "config" in kwargs and kwargs["config"] is not None:
            kwargs["config"] = _isolated_provider_config(
                kwargs["config"], "ORCIDOAuthenticator"
            )
        elif (
            kwargs.get("parent") is not None
            and getattr(kwargs["parent"], "config", None) is not None
        ):
            kwargs["config"] = _isolated_provider_config(
                kwargs["parent"].config, "ORCIDOAuthenticator"
            )
        super().__init__(**kwargs)
        # ORCID /oauth/token expects client_id/client_secret in POST form body.
        self.basic_auth = False
        if not getattr(self, "validate_server_cert", True):
            raise ValueError(
                "ORCID OAuth requires TLS certificate verification (validate_server_cert=True)"
            )
        self.validate_server_cert = True
        if not getattr(self, "authorize_url", ""):
            self.authorize_url = DEFAULT_ORCID_AUTHORIZE_URL
        if not getattr(self, "token_url", ""):
            self.token_url = DEFAULT_ORCID_TOKEN_URL
        if not hasattr(self, "userdata_url") or self.userdata_url is None:
            self.userdata_url = DEFAULT_ORCID_USERDATA_URL
        if not getattr(self, "scope", None):
            self.scope = ["openid"]
        if not hasattr(self, "expected_issuer"):
            self.expected_issuer = ""
        if not hasattr(self, "approval_runtime"):
            self.approval_runtime = None

    def update_config(self, config):
        return super().update_config(
            _isolated_provider_config(config, "ORCIDOAuthenticator")
        )

    async def httpfetch(self, *args, **kwargs):
        if kwargs.get("validate_cert") is False:
            raise ValueError("ORCID OAuth refuses HTTP requests with validate_cert=False")
        kwargs["validate_cert"] = True
        return await super().httpfetch(*args, **kwargs)

    def _validate_runtime_config(self):
        if getattr(self, "approval_runtime", None) is None:
            raise RuntimeError(
                "ORCID OAuth requires userApproval to be enabled and installed"
            )
        if getattr(self, "validate_server_cert", True) is not True:
            raise ValueError(
                "ORCID OAuth requires TLS certificate verification (validate_server_cert=True)"
            )
        http_kwargs = getattr(self, "http_request_kwargs", None) or {}
        if isinstance(http_kwargs, dict) and http_kwargs.get("validate_cert") is False:
            raise ValueError(
                "ORCID OAuth refuses http_request_kwargs.validate_cert=False"
            )

        client_id = str(getattr(self, "client_id", "") or "").strip()
        client_secret = str(getattr(self, "client_secret", "") or "").strip()
        if not client_id or not client_secret:
            raise ValueError(
                "Dedicated ORCID OAuth client_id and client_secret must be configured"
            )

        scopes = _validate_orcid_scopes(getattr(self, "scope", None))
        token_origin = _normalize_https_origin(self.token_url, "token_url")
        authorize_origin = _normalize_https_origin(self.authorize_url, "authorize_url")
        raw_expected = str(getattr(self, "expected_issuer", "") or "").strip()
        expected_issuer = (
            _normalize_https_origin(raw_expected, "expected_issuer", require_root_path=True)
            if raw_expected
            else token_origin
        )
        if token_origin != expected_issuer or authorize_origin != expected_issuer:
            raise ValueError("ORCID authorize_url and token_url must match expected_issuer")
        userdata_url = str(getattr(self, "userdata_url", "") or "").strip()
        if "openid" in scopes and userdata_url:
            userdata_origin = _normalize_https_origin(userdata_url, "userdata_url")
            if userdata_origin != expected_issuer:
                raise ValueError("ORCID userdata_url must match expected_issuer")
        return client_id, expected_issuer, scopes

    async def token_to_user(self, token_info):
        client_id, expected_issuer, scopes = self._validate_runtime_config()
        orcid_id, _ = validate_orcid_token_response(
            token_info,
            expected_issuer=expected_issuer,
            expected_client_id=client_id,
            scopes=scopes,
        )

        userdata_url = str(getattr(self, "userdata_url", "") or "").strip()
        if "openid" in scopes and userdata_url:
            user_info = await super().token_to_user(token_info)
            if not isinstance(user_info, dict):
                raise ValueError("ORCID userinfo endpoint did not return a JSON object")
            userinfo_sub = validate_orcid_id(user_info.get("sub"))
            if userinfo_sub != orcid_id:
                raise ValueError("ORCID userinfo sub does not match verified token identity")
            raw_id_uri = user_info.get("id")
            if raw_id_uri is not None:
                cleaned_uri = str(raw_id_uri).strip()
                parsed_uri = urlsplit(cleaned_uri)
                uri_origin = f"{parsed_uri.scheme}://{parsed_uri.netloc}".lower()
                if uri_origin != expected_issuer or parsed_uri.path != f"/{orcid_id}":
                    raise ValueError("ORCID userinfo id URI does not match expected issuer and ORCID iD")
            enriched = dict(user_info)
            enriched["orcid"] = orcid_id
            enriched["sub"] = orcid_id
            return enriched

        return {
            "orcid": orcid_id,
            "sub": orcid_id,
            "name": str(token_info.get("name") or ""),
        }

    def user_info_to_username(self, user_info):
        if not isinstance(user_info, dict):
            raise ValueError("ORCID user info must be a JSON object")
        orcid_id = validate_orcid_id(user_info.get("orcid") or user_info.get("sub"))
        return format_orcid_username(orcid_id)

    def build_auth_state_dict(self, token_info, user_info):
        auth_state = super().build_auth_state_dict(token_info, user_info)
        orcid_id = validate_orcid_id(user_info.get("orcid") or user_info.get("sub"))
        auth_state["provider"] = "orcid"
        auth_state["orcid_id"] = orcid_id
        return auth_state

    async def authenticate(self, handler, data=None, **kwargs):
        self._validate_runtime_config()
        result = await super().authenticate(handler, data, **kwargs)
        if not result:
            return result
        auth_state = dict(result.get("auth_state") or {})
        oauth_user = auth_state.get(self.user_auth_state_key) or auth_state.get("oauth_user") or {}
        orcid_id = validate_orcid_id(
            auth_state.get("orcid_id") or oauth_user.get("orcid") or oauth_user.get("sub")
        )
        normalized = self.normalize_username(format_orcid_username(orcid_id))
        if is_aaf_username(normalized) or not is_orcid_username(normalized):
            raise ValueError("ORCID identity must use the reserved orcid_ namespace")
        result["name"] = normalized
        auth_state["provider"] = "orcid"
        auth_state["orcid_id"] = orcid_id
        result["auth_state"] = auth_state
        return result

    async def update_auth_model(self, auth_model):
        auth_model = await super().update_auth_model(auth_model)
        runtime = getattr(self, "approval_runtime", None)
        if runtime is None:
            raise RuntimeError(
                "ORCID OAuth requires userApproval to be enabled and installed"
            )
        auth_state = dict(auth_model.get("auth_state") or {})
        oauth_user = auth_state.get(self.user_auth_state_key) or auth_state.get("oauth_user") or {}
        orcid_id = validate_orcid_id(
            auth_state.get("orcid_id") or oauth_user.get("orcid") or oauth_user.get("sub")
        )
        auth_state["provider"] = "orcid"
        auth_state["orcid_id"] = orcid_id
        auth_model["auth_state"] = auth_state
        runtime.store.record_identity(
            orcid_id, auth_model.get("name"), provider="orcid"
        )
        return auth_model

    async def refresh_user(self, user, handler=None, **kwargs):
        """Refresh an ORCID session cleanly even when the stored id_token expired."""
        if not self.enable_auth_state:
            return True
        self._validate_runtime_config()
        auth_state = await user.get_auth_state()
        refresh_hook = getattr(self, "refresh_user_hook", None)
        if refresh_hook is not None:
            refreshed = await self._call_refresh_user_hook(user, auth_state)
            if refreshed is not None:
                return refreshed
        if not auth_state:
            return False

        token_info = auth_state.get("token_response")
        if not isinstance(token_info, dict):
            return False

        auth_model = None
        try:
            auth_model = await self._token_to_auth_model(token_info)
        except ORCIDIdTokenExpiredError:
            self.log.info(
                "Stored ORCID id_token expired for %s; attempting refresh_token or fresh login",
                user.name,
            )
        except Exception as exc:
            status_code = getattr(exc, "code", None)
            if isinstance(status_code, int) and 400 <= status_code < 500:
                self.log.info(
                    "Stored ORCID access_token rejected (%s) for %s; attempting refresh_token",
                    status_code,
                    user.name,
                )
            else:
                raise

        refresh_token = auth_state.get("refresh_token")
        if refresh_token and not auth_model:
            refresh_token_params = self.build_refresh_token_request_params(refresh_token)
            try:
                refreshed_token_info = await self.get_token_info(handler, refresh_token_params)
            except Exception as exc:
                self.log.info(
                    "Error using ORCID refresh_token for %s: %s; requiring fresh login",
                    user.name,
                    exc,
                )
                return False
            if not refreshed_token_info.get("refresh_token"):
                refreshed_token_info["refresh_token"] = refresh_token
            try:
                auth_model = await self._token_to_auth_model(refreshed_token_info)
            except Exception as exc:
                self.log.warning(
                    "Refreshed ORCID token failed validation for %s: %s; requiring fresh login",
                    user.name,
                    exc,
                )
                return False

        if auth_model and self.normalize_username(auth_model.get("name")) != self.normalize_username(user.name):
            self.log.warning(
                "ORCID refresh identity mismatch for %s; requiring fresh login",
                user.name,
            )
            return False

        return auth_model or False


def install(c, *, aaf_enabled=True, orcid_enabled=False):
    if not isinstance(aaf_enabled, bool):
        raise RuntimeError(
            f"aaf_enabled must be a boolean (got {type(aaf_enabled).__name__})"
        )
    if not isinstance(orcid_enabled, bool):
        raise RuntimeError(
            f"orcid_enabled must be a boolean (got {type(orcid_enabled).__name__})"
        )
    if not aaf_enabled and not orcid_enabled:
        return

    github_class = c.JupyterHub.authenticator_class
    if isinstance(github_class, str):
        from oauthenticator.github import GitHubOAuthenticator
        github_class = GitHubOAuthenticator

    if orcid_enabled and getattr(github_class, "approval_runtime", None) is None:
        raise RuntimeError(
            "ORCID OAuth requires userApproval to be enabled and installed before dual_auth"
        )

    class AAFAndGitHubAuthenticator(github_class):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.aaf = None
            if aaf_enabled:
                self.aaf = AAFOAuthenticator(
                    parent=self,
                    config=self.config,
                    admin_users=self.admin_users,
                    blocked_users=self.blocked_users,
                    enable_auth_state=self.enable_auth_state,
                )
                # Keep configured blocks and approval bans effective for AAF too.
                self.aaf.check_blocked_users = self.check_blocked_users

            self.orcid = None
            if orcid_enabled:
                approval_runtime = getattr(self, "approval_runtime", None)
                if approval_runtime is None:
                    raise RuntimeError(
                        "ORCID OAuth requires userApproval to be enabled and installed"
                    )
                orcid_kwargs = {
                    "parent": self,
                    "config": _isolated_provider_config(self.config, "ORCIDOAuthenticator"),
                    "admin_users": self.admin_users,
                    "blocked_users": self.blocked_users,
                    "enable_auth_state": self.enable_auth_state,
                }
                if hasattr(self, "allow_all"):
                    orcid_kwargs["allow_all"] = self.allow_all
                if hasattr(self, "allow_existing_users"):
                    orcid_kwargs["allow_existing_users"] = self.allow_existing_users
                self.orcid = ORCIDOAuthenticator(**orcid_kwargs)
                self.orcid.check_blocked_users = self.check_blocked_users
                self.orcid.approval_runtime = approval_runtime

            next_query = "{% if next %}?next={{ next | e }}{% endif %}"
            buttons = []
            if self.aaf is not None:
                buttons.append(
                    f'<a class="btn btn-jupyter btn-lg" href="oauth_login{next_query}">Sign in with AAF</a>'
                )
            buttons.append(
                f'<a class="btn btn-jupyter btn-lg" href="github/oauth_login{next_query}">Sign in with GitHub</a>'
            )
            if self.orcid is not None:
                buttons.append(
                    f'<a class="btn btn-jupyter btn-lg" href="orcid/oauth_login{next_query}">Sign in with ORCID</a>'
                )
            self.custom_html = (
                '<div class="service-login">'
                '<p id="insecure-login-warning" class="hidden">Please use HTTPS to sign in.</p>'
                + " ".join(buttons)
                + '</div>'
            )

        def login_url(self, base_url):
            return url_path_join(base_url, "github/oauth_login")

        async def authenticate(self, handler, data=None, **kwargs):
            result = await super().authenticate(handler, data, **kwargs)
            if result:
                normalized = self.normalize_username(result["name"])
                if is_aaf_username(normalized):
                    raise ValueError("GitHub identity cannot use the reserved AAF namespace")
                if is_orcid_username(normalized):
                    raise ValueError("GitHub identity cannot use the reserved ORCID namespace")
            return result

        async def refresh_user(self, user, handler=None, **kwargs):
            if self.aaf is not None and is_aaf_username(user.name):
                return await self.aaf.refresh_user(user, handler, **kwargs)
            if self.orcid is not None and is_orcid_username(user.name):
                return await self.orcid.refresh_user(user, handler, **kwargs)
            return await super().refresh_user(user, handler, **kwargs)

        def get_handlers(self, app):
            handlers = []
            for path, handler in super().get_handlers(app):
                if path in (r"/oauth_login", r"/oauth_callback"):
                    path = "/github" + path
                handlers.append((path, handler))

            if self.aaf is not None:
                aaf = self.aaf

                class AAFHandlerMixin:
                    @property
                    def authenticator(self):
                        return aaf

                class AAFLoginHandler(AAFHandlerMixin, aaf.login_handler):
                    def set_state_cookie(self, state):
                        self._set_cookie(
                            "aaf-oauth-state",
                            state,
                            expires_days=1,
                            httponly=True,
                            secure=True,
                            samesite="Lax",
                        )

                class AAFCallbackHandler(AAFHandlerMixin, aaf.callback_handler):
                    def get_state_cookie(self):
                        if self._state_cookie is None:
                            self._state_cookie = (
                                self.get_secure_cookie("aaf-oauth-state") or b""
                            ).decode("utf8", "replace")
                            self.clear_cookie("aaf-oauth-state")
                        return self._state_cookie

                # Keep AAF's established URLs so its registered callback is unchanged.
                handlers.extend([
                    (r"/oauth_login", AAFLoginHandler),
                    (r"/oauth_callback", AAFCallbackHandler),
                ])

            if self.orcid is not None:
                orcid = self.orcid

                class ORCIDHandlerMixin:
                    @property
                    def authenticator(self):
                        return orcid

                class ORCIDLoginHandler(ORCIDHandlerMixin, orcid.login_handler):
                    def set_state_cookie(self, state):
                        self._set_cookie(
                            "orcid-oauth-state",
                            state,
                            expires_days=1,
                            httponly=True,
                            secure=True,
                            samesite="Lax",
                        )

                class ORCIDCallbackHandler(ORCIDHandlerMixin, orcid.callback_handler):
                    def get_state_cookie(self):
                        if self._state_cookie is None:
                            self._state_cookie = (
                                self.get_secure_cookie("orcid-oauth-state") or b""
                            ).decode("utf8", "replace")
                            self.clear_cookie("orcid-oauth-state")
                        return self._state_cookie

                handlers.extend([
                    (r"/orcid/oauth_login", ORCIDLoginHandler),
                    (r"/orcid/oauth_callback", ORCIDCallbackHandler),
                ])

            return handlers

    c.JupyterHub.authenticator_class = AAFAndGitHubAuthenticator
    c.Authenticator.auto_login = False

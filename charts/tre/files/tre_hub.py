"""JupyterHub configuration of the trusted research environment.

Loaded from the hub's extraConfig. Values come from a ConfigMap and secrets
from a Secret, both mounted under /etc/tre. Contract: docs/tre-hub.md.
"""

import asyncio
import datetime
import json
import os
import pathlib
import re

from jupyterhub.proxy import ConfigurableHTTPProxy
from oauthenticator.generic import GenericOAuthenticator
from tornado.httpclient import HTTPClientError
from tre_db import SessionBroker
from tre_reaper import PROXY_SELECTOR, Reaper, directory_digest, replace_pods
from tre_spawner import SESSION_PORT, TRESpawner

GATE_SERVICE = "tre-gate"
PROTECTED = {"argocd.argoproj.io/sync-options": "Prune=false,Delete=false"}

# The built-in role is "self", which also grants token creation and sharing.
# The hub adds name and groups to every OAuth token and fails without them.
USER_SCOPES = [
    "read:users:name!user",
    "read:users:groups!user",
    "servers!user",
    "access:servers!user",
    f"access:services!service={GATE_SERVICE}",
]
GATE_CLIENT_SCOPES = ["access:servers!user"]

# Checked here too, because the chart cannot see Secrets the operator created.
STRONG = r"[!-~]{32,}"
SECRETS = {
    "cookie-secret": r"[0-9a-fA-F]{64}",
    "proxy-auth-token": STRONG,
    "gate-api-token": STRONG,
    "oauth-client-id": r"[!-~]+",
    # Chosen by the identity provider, and some choose shorter ones.
    "oauth-client-secret": r"[!-~]{16,}",
    "postgres-broker-password": STRONG,
}

# Holds the background loops; asyncio keeps only weak references.
_background_tasks = set()


class TREProxy(ConfigurableHTTPProxy):
    async def get_all_routes(self, client=None):
        try:
            return await super().get_all_routes(client)
        except HTTPClientError as error:
            if error.code == 403:
                seen = datetime.datetime.now(datetime.timezone.utc)
                # The proxy read its token before the Secret changed. A new pod
                # reads the new one; the hub then fails, restarts and finds it.
                self.log.warning("TRE proxy refuses the current token, replacing its pod")
                await replace_pods(os.environ["POD_NAMESPACE"], PROXY_SELECTOR, seen)
            raise


class TREAuthenticator(GenericOAuthenticator):
    def add_user(self, user):
        # The hub calls this at startup for every account in its database. With
        # delete_invalid_users set, raising deletes the account and its tokens
        # before the hub serves a request. The reaper stops the pod.
        if user.name not in self.allowed_users:
            raise ValueError(f"{user.name} is not in allowedUsers")
        return super().add_user(user)


def _service_host(name):
    host = os.environ[f"{name}_SERVICE_HOST"]
    return f"[{host}]" if ":" in host else host


def read_secrets(directory):
    """Read every key the hub needs and name all that are missing or unusable."""
    secrets, wrong = {}, []
    for name, pattern in SECRETS.items():
        path = directory / name
        secrets[name] = path.read_text(errors="replace") if path.is_file() else ""
        if not re.fullmatch(pattern, secrets[name]):
            wrong.append(name)
    if wrong:
        raise RuntimeError(
            "keys of the Secret tre-secrets that are missing, too short, or contain"
            f" a space or line break: {', '.join(wrong)}. See docs/tre-hub.md"
        )
    return secrets


def configure(c, max_age_seconds, root=pathlib.Path("/etc/tre")):
    secrets_dir = root / "secrets"
    watched = [root / "hub", secrets_dir]
    # Before the first read, so that the watcher sees any later change as one.
    digest = directory_digest(*watched)
    settings = json.loads((root / "hub" / "config.json").read_text())
    secrets = read_secrets(secrets_dir)
    if directory_digest(*watched) != digest:
        raise RuntimeError("the TRE configuration changed while the hub read it, starting again")

    origin = f"https://{settings['domain']}"
    allowed_users = {name.lower() for name in settings["allowedUsers"]}
    if not allowed_users:
        raise RuntimeError("allowedUsers is empty")

    # These replace the public placeholders in the upstream chart's own Secret.
    c.JupyterHub.cookie_secret = bytes.fromhex(secrets["cookie-secret"])
    c.ConfigurableHTTPProxy.auth_token = secrets["proxy-auth-token"]
    c.CryptKeeper.keys = []

    c.JupyterHub.proxy_class = TREProxy
    # Only login.html is overridden. It inherits the upstream authentication form.
    c.JupyterHub.template_paths = [str(root / "hub")]

    # The proxy pod has no DNS, so the route to the hub must be an address.
    c.JupyterHub.hub_connect_url = (
        f"http://{_service_host('HUB')}:{os.environ['HUB_SERVICE_PORT']}"
    )
    c.JupyterHub.cookie_max_age_days = 1
    # TLS terminates at the ingress. Preserve the Hub's own per-handler CSP
    # and the same-origin Referer used by the OAuth consent form.
    tornado = c.JupyterHub.setdefault("tornado_settings", {})
    tornado.setdefault("xsrf_cookie_kwargs", {}).update(secure=True, samesite="Lax")
    tornado.setdefault("headers", {}).update({
        "Cache-Control": "no-store",
        "Referrer-Policy": "same-origin",
        "X-Content-Type-Options": "nosniff",
    })

    c.JupyterHub.authenticator_class = TREAuthenticator
    c.Authenticator.allow_all = False
    c.Authenticator.allow_existing_users = False
    c.Authenticator.delete_invalid_users = True
    c.Authenticator.allowed_users = allowed_users
    c.Authenticator.admin_users = set()
    c.Authenticator.enable_auth_state = False
    provider = settings["identityProvider"]
    oauth = c.GenericOAuthenticator
    oauth.client_id = secrets["oauth-client-id"]
    oauth.client_secret = secrets["oauth-client-secret"]
    oauth.oauth_callback_url = f"{origin}/hub/oauth_callback"
    oauth.authorize_url = provider["authorizeUrl"]
    oauth.token_url = provider["tokenUrl"]
    oauth.userdata_url = provider["userdataUrl"]
    oauth.username_claim = provider["usernameClaim"]
    oauth.scope = provider["scope"]
    oauth.login_service = provider["loginService"]

    c.JupyterHub.load_roles.append({"name": "user", "scopes": USER_SCOPES})
    c.JupyterHub.services.append(
        {
            "name": GATE_SERVICE,
            "api_token": secrets["gate-api-token"],
            "oauth_client_id": f"service-{GATE_SERVICE}",
            "oauth_redirect_uri": f"{origin}/services/{GATE_SERVICE}/oauth_callback",
            "oauth_client_allowed_scopes": GATE_CLIENT_SCOPES,
            # Part of this hub, not a third party the user could decline.
            "oauth_no_confirm": True,
        }
    )

    postgres = settings["postgres"]
    broker = SessionBroker(
        host=postgres["host"],
        port=postgres["port"],
        database=postgres["database"],
        password_file=secrets_dir / "postgres-broker-password",
        limits=settings["session"]["database"],
        max_age_seconds=max_age_seconds,
    )
    TRESpawner.settings = settings
    TRESpawner.broker = broker
    TRESpawner.max_age_seconds = max_age_seconds
    c.JupyterHub.spawner_class = TRESpawner
    spawner = c.KubeSpawner
    spawner.image = settings["image"]
    spawner.port = SESSION_PORT
    spawner.http_timeout = 120
    # Upstream exits after five failed starts in a row. A database or registry
    # outage must not take the hub away from the sessions that still run.
    spawner.consecutive_failure_limit = 0
    spawner.node_selector = settings["session"]["nodeSelector"]
    spawner.storage_pvc_ensure = True
    spawner.storage_class = settings["storageClassName"]
    spawner.storage_capacity = settings["session"]["workspaceSize"]
    spawner.storage_access_modes = ["ReadWriteOnce"]
    spawner.storage_extra_annotations = PROTECTED
    spawner.delete_pvc = False

    reaper = Reaper(
        namespace=os.environ["POD_NAMESPACE"],
        allowed_users=allowed_users,
        broker=broker,
        watched_directories=watched,
        loaded_digest=digest,
    )
    # JupyterHub loads its configuration inside its own event loop.
    loop = asyncio.get_running_loop()
    for work in (reaper.reap_forever(), reaper.watch_forever()):
        _background_tasks.add(loop.create_task(work))

"""A real JupyterHub with the gate as an OAuth service, for run_local.sh."""
import os

from jupyterhub.spawner import Spawner

OWNER = os.environ["OWNER"]


class FixedSpawner(Spawner):
    """run_local.sh starts the containers. OWNER has the session pod, bob the header stub."""

    running = False

    async def start(self):
        self.running = True
        return ({OWNER: "tre-pod", "bob": "stub"}[self.user.name], 80)

    async def poll(self):
        return None if self.running else 0

    async def stop(self, now=False):
        self.running = False


c = get_config()  # noqa: F821
c.JupyterHub.spawner_class = FixedSpawner
c.JupyterHub.authenticator_class = "dummy"
c.DummyAuthenticator.password = "test"
c.Authenticator.allowed_users = {OWNER, "bob"}
c.JupyterHub.bind_url = "http://0.0.0.0:8000"
c.JupyterHub.hub_bind_url = "http://0.0.0.0:8081"
c.JupyterHub.db_url = "sqlite:////tmp/hub.sqlite"
c.JupyterHub.cookie_secret_file = "/tmp/cookie_secret"
c.JupyterHub.services = [{
    "name": "tre-gate",
    "api_token": "local-test-only",
    "oauth_client_id": "service-tre-gate",
    "oauth_redirect_uri": "/services/tre-gate/oauth_callback",
    "oauth_no_confirm": True,
    "oauth_client_allowed_scopes": ["access:servers!user"],
}]
c.JupyterHub.load_roles = [{"name": "user", "scopes": ["self", "access:services!service=tre-gate"]}]

"""What the airlock adds to the configuration of the hub: the login of its page.

With the airlock on, the chart mounts this file as tre_hub.py, which the hub's extraConfig loads, and
tre_hub.py as tre_hub_base.py. So a hub without the airlock keeps exactly the files that it had.
Contracts: docs/tre-hub.md, and docs/tre-airlock.md, "Identity".
"""

import json
import pathlib

import tre_hub_base

AIRLOCK_SERVICE = "tre-airlock"
API_TOKEN = "airlock-api-token"

tre_hub_base.USER_SCOPES.append(f"access:services!service={AIRLOCK_SERVICE}")
tre_hub_base.SECRETS[API_TOKEN] = tre_hub_base.STRONG


def configure(c, max_age_seconds, root=pathlib.Path("/etc/tre")):
    # This checks the token too, and watches both directories for a later change.
    tre_hub_base.configure(c, max_age_seconds, root)
    domain = json.loads((root / "hub" / "config.json").read_text())["airlock"]["domain"]
    c.JupyterHub.services.append(
        {
            "name": AIRLOCK_SERVICE,
            "api_token": (root / "secrets" / API_TOKEN).read_text(),
            "oauth_client_id": f"service-{AIRLOCK_SERVICE}",
            "oauth_redirect_uri": f"https://{domain}/oauth_callback",
            # Name, groups and the access to this service, which the hub adds by itself.
            "oauth_client_allowed_scopes": [],
            # Part of this TRE, not a third party the user could decline.
            "oauth_no_confirm": True,
        }
    )

"""Adapt the OMOP Hub broker to Trex's federated authorization code flow."""
import hashlib
import hmac
import json
import os
import secrets
from urllib.error import HTTPError
from urllib.request import Request
from urllib.parse import parse_qs, urlencode, urlsplit

import omop_hub_bridge as bridge


class ResearcherClient(bridge.HubClient):
    def fetch_user(self, access_token):
        user = super().fetch_user(access_token)
        name = user.get("name")
        if user.get("kind") != "user" or not isinstance(name, str) or not name.strip():
            raise bridge.BridgeError(403, "A JupyterHub user account is required.")
        # Trex uses the subject as an address. Only assert identities in our
        # private namespace, never a Hub username as an existing portal email.
        digest = hmac.new(os.environ["SUBJECT_KEY"].encode(), name.encode(), hashlib.sha256)
        return {"name": digest.hexdigest()[:40] + "@hub.invalid"}


class ResearcherBroker(bridge.OidcBroker):
    def start_authorize(self, params):
        # Better Auth uses PKCE S256 and state without an OIDC nonce.
        return super().start_authorize({"nonce": [secrets.token_urlsafe(32)], **params})


class ResearcherSigner(bridge.OpenSslRsaSigner):
    def sign_jwt(self, claims):
        # Trex maps email from sub (both must match for first login) and stores
        # OIDC `name` in trexdb."user".name on first sign-in. Use a short
        # deterministic pseudonym derived from the digest instead of the raw
        # 40-hex local part, never exposing the Hub username or changing
        # `sub`/`email`.
        email = claims.get("email")
        if not isinstance(email, str):
            raise ValueError("Unexpected researcher identity")
        local, sep, domain = email.partition("@")
        if (
            sep != "@"
            or domain != "hub.invalid"
            or len(local) != 40
            or any(c not in "0123456789abcdef" for c in local)
        ):
            raise ValueError("Unexpected researcher identity")
        return super().sign_jwt({
            **claims,
            "sub": email,
            "name": f"Researcher {local[:8]}",
        })


def login_redirect(raw):
    params = parse_qs(raw, keep_blank_values=True)
    if "error" in params or not params.get("sig", [""])[0]:
        return None
    # Keep the signed request verbatim except prompt, which forces a loop.
    query = "&".join(p for p in raw.split("&") if p.partition("=")[0] != "prompt")
    return "/trex/auth/v1/authorize?" + urlencode({
        "provider": "jupyterhub",
        "redirect_to": "/trex/oidc/oauth2/authorize?" + query,
    })


def portal_tokens(form, config):
    """Complete the portal's normal role sync before it uses a first-login token."""
    def post(path, data, headers):
        req = Request("http://127.0.0.1:33001/d2e/" + path, data=data, headers={
            "Host": urlsplit(config.public_origin).netloc, "X-Forwarded-Proto": "https", **headers,
        })
        with bridge._NO_REDIRECT_OPENER.open(req, timeout=25) as response:
            return json.load(response)

    def exchange(fields):
        return post("oauth/token", urlencode(fields).encode(),
                    {"Content-Type": "application/x-www-form-urlencoded"})

    if form.get("client_id") != "d2e-webapi":
        raise ValueError("Unexpected portal client")
    grant = form.get("grant_type")
    common = {"grant_type", "client_id", "redirect_uri", "resource"}
    if grant == "refresh_token" and form.keys() <= common | {"refresh_token"}:
        return exchange(form)
    if grant != "authorization_code" or not form.keys() <= common | {"code", "code_verifier"}:
        raise ValueError("Unexpected grant")
    if form.get("redirect_uri") != config.public_origin + "/d2e/portal/login-callback":
        raise ValueError("Unexpected portal callback")
    tokens = exchange(form)
    # Only read the subject from the server's own token response. Trex
    # validates the bearer and derives all grants from its configured policy.
    access = tokens["access_token"]
    claims = json.loads(bridge.b64url_decode(access.split(".")[1]))
    if claims.get("roles"):
        return tokens
    post("usermgmt/api/user-group/list",
         json.dumps({"userId": claims["sub"], "sync": True}).encode(),
         {"Content-Type": "application/json", "Authorization": "Bearer " + access})
    refreshed = exchange({"grant_type": "refresh_token", "client_id": form["client_id"],
                          "redirect_uri": form["redirect_uri"], "refresh_token": tokens["refresh_token"]})
    # Only the code grant's ID token carries the original nonce.
    return {**tokens, **refreshed, "id_token": tokens["id_token"]}


def main():
    config = bridge.BridgeConfig.from_env()
    signer = ResearcherSigner(config.oidc_signing_key_path)
    broker = ResearcherBroker(config, signer, ResearcherClient(config))

    class Handler(bridge.make_handler(broker)):
        sign_in_application = "Data2Evidence"

        def do_POST(self):
            if self.path != "/d2e/oauth/token":
                return super().do_POST()
            self.close_connection = True
            try:
                sizes = self.headers.get_all("Content-Length") or []
                if (self.headers.get("Transfer-Encoding") or len(sizes) != 1
                        or self.headers.get_content_type() != "application/x-www-form-urlencoded"
                        or not 0 < int(sizes[0]) <= 65536):
                    raise ValueError("Invalid request")
                body = self.rfile.read(int(sizes[0]))
                params = parse_qs(body.decode(), keep_blank_values=True, strict_parsing=True)
                if len(body) != int(sizes[0]) or any(len(v) != 1 for v in params.values()):
                    raise ValueError("Invalid form")
                tokens = portal_tokens({k: v[0] for k, v in params.items()}, config)
            except ValueError:
                return self._send_json(400, {"error": "invalid_request"})
            except HTTPError as error:
                return self._send_json(error.code, {"error": "invalid_grant"})
            except (OSError, KeyError, IndexError, TypeError):
                return self._send_json(502, {"error": "server_error"})
            self._send_json(200, tokens)

        def _handle_get(self):
            parsed = urlsplit(self.path)
            if parsed.path != "/d2e-login/":
                return super()._handle_get()
            target = login_redirect(parsed.query)
            if not target:
                return self._send_error_html(403, "JupyterHub sign-in failed. Reopen Data2Evidence from JupyterLab.")
            self.send_response(302)
            self._send_security_headers()
            self.send_header("Cache-Control", "no-store")
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

    bridge.BoundedThreadingHTTPServer((config.listen_host, config.listen_port), Handler).serve_forever()


if __name__ == "__main__":
    main()

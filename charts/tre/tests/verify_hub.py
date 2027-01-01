#!/usr/bin/env python3
"""Integration check: the rendered TRE hub, proxy and database in Docker.

Runs the pinned images with the configuration the chart renders, next to a fake
Kubernetes API and a second JupyterHub that stands in for the existing hub, and
drives them as a browser and through the gate. The hub restarts first for new code
only, and then for new values, which turn the airlock on. Needs Docker and `helm dep build charts/tre`.
Contracts: docs/tre-hub.md, and docs/tre-airlock.md, "Identity".
"""
import base64
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

from docker_postgres import CHART, docker, make_readable, postgres
from tre_render import AIRLOCK, VALID_VALUES, render
from verify_postgres import print_log

BROKER_PASSWORD = "PLAINTEXT-broker-0123456789-0123456789"
SECRETS = {
    "cookie-secret": "ab" * 32,
    "proxy-auth-token": "PLAINTEXT-proxy-0123456789-0123456789",
    "gate-api-token": "PLAINTEXT-gate-0123456789-0123456789",
    "oauth-client-id": "service-tre",
    "oauth-client-secret": "PLAINTEXT-oauth-0123456789-0123456789",
    "postgres-broker-password": BROKER_PASSWORD,
}
# With the airlock on, the Secret has one more.
AIRLOCK_TOKEN = {"airlock-api-token": "PLAINTEXT-airlock-0123456789-0123456789"}

# Kubernetes API (6443), session pod (80), state (9000).
FAKES = r'''
import asyncio, datetime, json, socket, ssl, subprocess
from tornado import web

MY_IP = socket.gethostbyname(socket.gethostname())
pods, claims, deleted, watchers, history, version = {}, {}, [], [], [], [1]

def proxy_pod(name, created):
    return {"apiVersion": "v1", "kind": "Pod", "status": {"phase": "Running"}, "metadata": {
        "name": name, "namespace": "tre", "creationTimestamp": created,
        "labels": {"app": "jupyterhub", "component": "proxy"}}}

pods["proxy-old"] = proxy_pod("proxy-old", "2020-01-01T00:00:00Z")

def publish(kind, pod):
    version[0] += 1
    pod["metadata"]["resourceVersion"] = str(version[0])
    event = json.dumps({"type": kind, "object": pod}) + "\n"
    history.append((version[0], event))
    for queue in watchers:
        queue.put_nowait(event)

class Pods(web.RequestHandler):
    async def get(self, name=None):
        if name:
            if name not in pods:
                self.set_status(404)
                return self.finish({"kind": "Status", "code": 404})
            return self.finish(pods[name])
        if self.get_argument("watch", "").lower() != "true":
            wanted = dict(p.split("=") for p in self.get_argument("labelSelector", "").split(",") if "=" in p)
            return self.finish({"kind": "PodList", "apiVersion": "v1", "metadata": {"resourceVersion": str(version[0])},
                "items": [p for p in pods.values() if wanted.items() <= p["metadata"]["labels"].items()]})
        queue = asyncio.Queue()
        # Like the real API: what happened since the list the client has.
        since = int(self.get_argument("resourceVersion", version[0]))
        for number, event in history:
            if number > since:
                queue.put_nowait(event)
        watchers.append(queue)
        self.set_header("Content-Type", "application/json")
        await self.flush()
        while True:
            self.write(await queue.get())
            await self.flush()

    def post(self, name=None):
        pod = json.loads(self.request.body)
        name = pod["metadata"]["name"]
        pod["metadata"].update(namespace="tre", uid=name, creationTimestamp="2030-01-01T00:00:00Z")
        pod["status"] = {"phase": "Running", "podIP": MY_IP,
            "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [{"name": "desktop", "ready": True, "image": "", "imageID": "",
                "restartCount": 0, "state": {"running": {"startedAt": "2030-01-01T00:00:00Z"}}}]}
        pods[name] = pod
        publish("ADDED", pod)
        self.set_status(201)
        self.finish(pod)

    def delete(self, name):
        pod = pods.pop(name, None)
        if pod is None:
            self.set_status(404)
            return self.finish({"kind": "Status", "code": 404})
        deleted.append(name)
        publish("DELETED", pod)
        self.finish(pod)

class Claims(web.RequestHandler):
    def post(self):
        claim = json.loads(self.request.body)
        claims[claim["metadata"]["name"]] = claim
        self.set_status(201)
        self.finish(claim)

class Events(web.RequestHandler):
    async def get(self):
        if self.get_argument("watch", ""):
            await asyncio.sleep(3600)
        self.finish({"kind": "EventList", "apiVersion": "v1", "metadata": {"resourceVersion": "1"}, "items": []})

class Session(web.RequestHandler):
    def get(self):
        self.finish({"path": self.request.uri, "headers": sorted(self.request.headers)})

class State(web.RequestHandler):
    def get(self):
        self.finish({"pods": pods, "claims": claims, "deleted": deleted})

    def post(self):
        """The Deployment controller replaces the proxy pod."""
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        pods["proxy-new"] = proxy_pod("proxy-new", now)

async def main():
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.load_cert_chain("/work/account/ca.crt", "/work/key.pem")
    api = "/api/v1/namespaces/tre"
    web.Application([(api + "/pods/?", Pods), (api + "/pods/(.+)", Pods),
        (api + "/persistentvolumeclaims", Claims), (api + "/events", Events),
    ]).listen(6443, ssl_options=tls)
    web.Application([(".*", Session)]).listen(80)
    web.Application([("/", State)]).listen(9000)
    await asyncio.Event().wait()

asyncio.run(main())
'''

# The existing hub: any name logs in, and charts/jupyter registers the client.
IDP_CONFIG = r'''
import sys
from jupyterhub.proxy import Proxy

sys.path.insert(0, "/work")
from omop_oauth import install

class NoProxy(Proxy):
    should_start = False
    async def add_route(self, *args): pass
    async def delete_route(self, *args): pass
    async def get_all_routes(self): return {}

c.JupyterHub.proxy_class = NoProxy
c.JupyterHub.hub_bind_url = "http://:8081"
c.JupyterHub.db_url = "sqlite://"
c.JupyterHub.cookie_secret = b"0" * 32
c.JupyterHub.authenticator_class = "dummy"
c.Authenticator.allow_all = True
c.Authenticator.admin_users = {"alice"}
c.JupyterHub.services = []
c.JupyterHub.load_roles = []
install(c, {"custom.treOAuth": {
    "enabled": True, "serviceName": "tre", "clientId": "service-tre",
    "redirectUri": "https://tre.example.org/hub/oauth_callback", "oauthNoConfirm": False,
}}.get, "tre")
'''

DRIVER = r'''
import json, re, sys, time, urllib.parse
import requests

PROXY, ORIGIN = "http://proxy-api:8000", "https://tre.example.org"
PAGE = "https://tre-airlock.example.org"
IDP, IDP_ORIGIN = "http://hub.jupyter.svc.cluster.local:8081", "https://hub.example.org"

def check(what, condition, detail=""):
    if not condition:
        raise SystemExit(f"FAIL {what} {detail}")
    print(f"ok   {what}")

def state():
    return requests.get("http://localhost:9000/").json()

def wait_for(what, condition, seconds=20):
    for _ in range(seconds * 4):
        if condition():
            return print(f"ok   {what}")
        time.sleep(0.25)
    raise SystemExit(f"FAIL timed out: {what}")

class Browser(requests.Session):
    def __init__(self, base=PROXY):
        super().__init__()
        self.base = base

    def request(self, method, url, **kwargs):
        url = url.replace(ORIGIN, "")
        kwargs["allow_redirects"] = False
        headers = {"X-XSRFToken": next((c.value for c in self.cookies if c.name == "_xsrf"), "")}
        reply = super().request(method, self.base + url, headers=headers | kwargs.pop("headers", {}), **kwargs)
        # Only the test driver's hop behind TLS termination uses plain HTTP.
        # Keep the actual response headers available for wire-level assertions.
        for cookie in self.cookies:
            cookie.secure = False
        return reply

    def log_in(self, name):
        start = self.get("/hub/oauth_login")
        self.authorize = start.headers["Location"]
        idp = requests.Session()
        def xsrf():
            return next(c.value for c in idp.cookies if c.name == "_xsrf")
        idp.get(IDP + "/hub/login")
        idp.post(IDP + "/hub/login", data={"username": name, "password": "x", "_xsrf": xsrf()}, allow_redirects=False)
        url = self.authorize.replace(IDP_ORIGIN, IDP)
        reply = consent = idp.get(url, allow_redirects=False)
        self.consent = consent.text
        # The hub asks once, and again when the earlier token has expired.
        if consent.status_code == 200:
            reply = idp.post(url, allow_redirects=False, headers={"Referer": url}, data={
                "_xsrf": re.search('name="_xsrf" value="([^"]*)"', consent.text)[1],
                "scopes": re.findall('name="scopes" value="([^"]*)"', consent.text)})
        return self.get(reply.headers["Location"])

def start_session(browser, name, options=None):
    reply = browser.post(f"/hub/api/users/{name}/server", json=options)
    check(f"{name} starts a session", reply.status_code in (201, 202), reply.status_code)
    wait_for(f"{name}'s session is routed through the proxy",
             lambda: f'"path": "/user/{name}/x"' in browser.get(f"/user/{name}/x").text)

def first():
    alice = Browser()
    reply = alice.log_in("alice")
    check("an allowed user logs in", reply.status_code == 302 and alice.get("/hub/home").status_code == 200, reply.status_code)
    check("login goes to the existing hub", alice.authorize.startswith(IDP_ORIGIN + "/hub/api/oauth2/authorize?"))
    check("the existing hub asks for consent", "Authorize access" in alice.consent)
    check("an unlisted user is refused", Browser().log_in("eve").status_code == 403)
    me = alice.get("/hub/api/user").json()
    check("an admin of the existing hub is no admin here", me["admin"] is False, me)
    for what, method, path, body in (
        ("mint a token", "POST", "/hub/api/users/alice/tokens", {}),
        ("list tokens", "GET", "/hub/api/users/alice/tokens", None),
        ("list users", "GET", "/hub/api/users", None),
        ("read another user", "GET", "/hub/api/users/mallory", None),
        ("start another user's server", "POST", "/hub/api/users/mallory/server", None),
        ("share a server", "POST", "/hub/api/shares/alice/", {"user": "mallory"}),
        ("make a share code", "POST", "/hub/api/share-codes/alice/", {}),
        ("open the admin page", "GET", "/hub/admin", None),
        ("read the proxy table", "GET", "/hub/api/proxy", None),
    ):
        reply = alice.request(method, path, json=body)
        check(f"a user cannot {what}", reply.status_code in (403, 404), reply.status_code)
    check("a user cannot start a named server",
          alice.post("/hub/api/users/alice/servers/second").status_code in (400, 403))
    start_session(alice, "alice", {"image": "evil", "profile": "evil", "note": "evil"})

    mallory = Browser()
    mallory.log_in("mallory")
    start_session(mallory, "mallory")

    gate = {"client_id": "service-tre-gate", "client_secret": "PLAINTEXT-gate-0123456789-0123456789",
            "redirect_uri": ORIGIN + "/services/tre-gate/oauth_callback"}
    def gate_token(browser):
        reply = browser.get("/hub/api/oauth2/authorize", params={"response_type": "code", "state": "s",
            **{k: gate[k] for k in ("client_id", "redirect_uri")}})
        check("the gate's login needs no second consent", reply.status_code == 302, reply.status_code)
        code = urllib.parse.parse_qs(urllib.parse.urlparse(reply.headers["Location"]).query)["code"][0]
        return requests.post(PROXY + "/hub/api/oauth2/token",
                             data={**gate, "grant_type": "authorization_code", "code": code}).json()["access_token"]
    token = gate_token(alice)
    def as_gate(path):
        return requests.get(PROXY + path, headers={"Authorization": f"token {token}"})
    who = as_gate("/hub/api/user").json()
    print("     gate sees", who["name"], who["scopes"])
    check("the gate learns the user and the one server they hold", who["name"] == "alice"
          and any(s.startswith("access:servers") and "alice" in s for s in who["scopes"])
          and not any("mallory" in s for s in who["scopes"]))
    check("the gate's user token can do nothing else", as_gate("/hub/api/users/alice/tokens").status_code in (403, 404)
          and as_gate("/hub/api/users/mallory").status_code in (403, 404))
    service = requests.get(PROXY + "/hub/api/users", headers={"Authorization": "token PLAINTEXT-gate-0123456789-0123456789"})
    check("the gate's own token cannot list users", service.status_code == 403, service.text)

    print("STATE", json.dumps(state()))
    json.dump({"alice": dict(alice.cookies), "mallory": dict(mallory.cookies)}, open("/dev/shm/cookies", "w"))

def through_the_gate():
    """What a browser sees behind the Ingress, which terminates TLS."""
    class Outside(Browser):
        def request(self, method, url, **kwargs):
            headers = {"Host": "tre.example.org", "X-Forwarded-Proto": "https"} | kwargs.pop("headers", {})
            return super().request(method, url.replace(ORIGIN, ""), headers=headers, **kwargs)

    def open_session(browser, name):
        reply = browser.get(f"/user/{name}/x")
        while reply.status_code == 302:
            reply = browser.get(reply.headers["Location"])
        return reply

    alice, mallory = Outside("http://gate:8080"), Outside("http://gate:8080")
    login = alice.get("/hub/login")
    check("the gate serves the TRE login stylesheet", "#login-main .btn-jupyter" in login.text)
    check("the login page keeps its frame policy and does not leak or cache URLs",
          login.status_code == 200 and login.headers.get("Cache-Control") == "no-store"
          and login.headers.get("Referrer-Policy") == "same-origin"
          and login.headers.get("X-Content-Type-Options") == "nosniff"
          and "frame-ancestors 'none'" in login.headers.get("Content-Security-Policy", ""))
    xsrf = next((c for c in login.cookies if c.name == "_xsrf"), None)
    check("the Hub issues a Secure, Lax XSRF cookie through the gate",
          xsrf is not None and xsrf.secure and xsrf.get_nonstandard_attr("SameSite") == "Lax")
    alice.log_in("alice")
    reply = open_session(alice, "alice")
    check("the gate opens a user's own session", reply.status_code == 200, reply.status_code)
    received = json.loads(reply.text)["headers"]
    check("the session receives no credential", not {"Cookie", "Authorization"} & set(received), sorted(received))
    check("no session answer is cached", reply.headers["Cache-Control"] == "no-store")
    mallory.log_in("mallory")
    check("the gate refuses another user's session", open_session(mallory, "alice").status_code == 403)
    anonymous = Outside("http://gate:8080").get("/user/alice/x")
    check("the gate sends a stranger to the login", anonymous.status_code == 302
          and "/hub/api/oauth2/authorize" in anonymous.headers["Location"])

def upgraded():
    """After a restart for new code, with the same users and secrets."""
    cookies = json.load(open("/dev/shm/cookies"))
    for name in ("alice", "mallory"):
        browser = Browser()
        browser.cookies.update(cookies[name])
        check(f"the session of {name} survives an upgrade of the hub's code", browser.get(f"/user/{name}/x").status_code == 200)
    check("the upgrade deleted no session", not [n for n in state()["deleted"] if n.startswith("jupyter-")], state()["deleted"])

def second():
    """After a restart without mallory in allowedUsers."""
    cookies = json.load(open("/dev/shm/cookies"))
    mallory, alice = Browser(), Browser()
    mallory.cookies.update(cookies["mallory"])
    alice.cookies.update(cookies["alice"])
    check("a removed user's cookie is dead", mallory.get("/hub/api/user").status_code == 403)
    check("a removed user cannot log in", Browser().log_in("mallory").status_code == 403)
    wait_for("a removed user's session is stopped", lambda: any("mallory" in name for name in state()["deleted"]))
    wait_for("a removed user's route is gone", lambda: Browser().get("/user/mallory/x").status_code != 200)
    check("the other session survives the restart", alice.get("/user/alice/x").status_code == 200)
    reply = alice.delete("/hub/api/users/alice/server")
    check("a user stops their own session", reply.status_code in (202, 204), reply.status_code)
    wait_for("the pod is deleted", lambda: any("alice" in name for name in state()["deleted"]))

def airlock():
    """The restart turned the airlock on. Its page is a client of the hub, with a host of its own."""
    alice = Browser()
    # From before the restart: a login that was made without the airlock.
    alice.cookies.update(json.load(open("/dev/shm/cookies"))["alice"])
    def authorize(browser, **other):
        return browser.get("/hub/api/oauth2/authorize", params={
            "response_type": "code", "state": "s", "client_id": "service-tre-airlock", "redirect_uri": PAGE + "/oauth_callback"} | other)
    reply = authorize(alice)
    check("the page's login needs no second consent", reply.status_code == 302, reply.status_code)
    back = urllib.parse.urlparse(reply.headers["Location"])
    check("it leads to the page's own host", back._replace(query="").geturl() == PAGE + "/oauth_callback", back.netloc + back.path)
    for what, address in (("the hub's host", ORIGIN + "/oauth_callback"), ("another path", PAGE + "/other")):
        check(f"and never to {what}", authorize(alice, redirect_uri=address).status_code == 400)
    form = {"client_id": "service-tre-airlock", "redirect_uri": PAGE + "/oauth_callback",
            "grant_type": "authorization_code", "code": urllib.parse.parse_qs(back.query)["code"][0]}
    def redeem(token):
        return requests.post(PROXY + "/hub/api/oauth2/token", data=form | {"client_secret": token})
    check("only the page's own token redeems the code", redeem("PLAINTEXT-gate-0123456789-0123456789").status_code in (400, 401, 403))
    token = redeem("PLAINTEXT-airlock-0123456789-0123456789").json()["access_token"]
    def as_page(method, path, token=token):
        return requests.request(method, PROXY + path, headers={"Authorization": f"token {token}"})
    who = as_page("GET", "/hub/api/user").json()
    check("the page learns the user's name and groups, and that they may open it", (who["kind"], who["name"], who.get("groups"), sorted(who["scopes"])) == ("user", "alice", ["a-team"], [
        "access:services!service=tre-airlock", "read:users:groups!user=alice", "read:users:name!user=alice"]), (who.get("groups"), who["scopes"]))
    for what, method, path in (
        ("list their tokens", "GET", "/hub/api/users/alice/tokens"),
        ("mint a token", "POST", "/hub/api/users/alice/tokens"),
        ("start a session", "POST", "/hub/api/users/alice/server"),
        ("stop a session", "DELETE", "/hub/api/users/alice/server"),
        ("read another user", "GET", "/hub/api/users/mallory"),
    ):
        check(f"with the user's token the page cannot {what}", as_page(method, path).status_code in (403, 404))
    for path in ("/hub/api/users", "/hub/api/users/alice", "/hub/api/services", "/hub/api/proxy"):
        check(f"the page's own token cannot read {path}", as_page("GET", path, "PLAINTEXT-airlock-0123456789-0123456789").status_code in (403, 404))
    stranger = authorize(Browser())
    check("a stranger has to log in first", stranger.status_code == 302 and stranger.headers["Location"].startswith("/hub/login"), stranger.headers.get("Location"))

def rotated():
    """The hub has a new proxy token, and the proxy still has the old one."""
    wait_for("the hub notices it and deletes the proxy pod", lambda: "proxy-old" in state()["deleted"], 60)

def recovered():
    """The controller has started a new proxy pod. Only a hub with the right token can add a route to it."""
    def health():
        try:
            return requests.get(PROXY + "/hub/health", timeout=5).status_code
        except requests.ConnectionError:
            return None
    wait_for("the hub comes back by itself", lambda: health() == 200, 60)
    alice = Browser()
    check("a user logs in again", alice.log_in("alice").status_code == 302)
    start_session(alice, "alice")
    check("the hub deleted no other proxy pod", state()["deleted"].count("proxy-old") == 1
          and "proxy-new" in state()["pods"], state()["deleted"])

{"first": first, "gate": through_the_gate, "upgraded": upgraded, "second": second, "airlock": airlock, "rotated": rotated, "recovered": recovered}[sys.argv[1]]()
'''


def by_name(manifests, kind, name):
    return next(m for m in manifests if m["kind"] == kind and m["metadata"]["name"] == name)


def write_config(manifests, work, secrets=SECRETS):
    """Lay the ConfigMaps and Secrets out as the kubelet would mount them, and update what changed in one step."""
    files = {
        "upstream-config": by_name(manifests, "ConfigMap", "hub")["data"],
        "tre-hub": by_name(manifests, "ConfigMap", "tre-hub")["data"],
        "tre-secrets": secrets,
        "upstream-secret": {
            key: base64.b64decode(value).decode()
            for key, value in by_name(manifests, "Secret", "hub")["data"].items()
        },
    }
    for directory, contents in files.items():
        (work / directory).mkdir(exist_ok=True)
        for name, text in contents.items():
            path, new = work / directory / name, work / "new"
            if not path.exists() or path.read_text() != text:
                new.write_text(text)
                new.chmod(0o644)
                new.replace(path)


def wait_for_restart(container, count):
    """The container ended by itself more than `count` times, and its restart policy started it again.

    Docker counts the restart when the container ends. Until it runs again, State.Running
    is true as well, but `docker exec` fails. Only State.Status tells the two apart.
    """
    for _ in range(240):
        restarts, status = docker("inspect", "-f", "{{.RestartCount}} {{.State.Status}}", container).split()
        if int(restarts) > count and status == "running":
            return
        time.sleep(0.25)
    raise SystemExit(f"FAIL {container} did not restart by itself")


def hub_args(manifests, work, network):
    pod = by_name(manifests, "Deployment", "hub")["spec"]["template"]["spec"]
    container = pod["containers"][0]
    security = container["securityContext"]
    assert security["readOnlyRootFilesystem"] and security["capabilities"] == {"drop": ["ALL"]}
    config = "/usr/local/etc/jupyterhub"
    return [
        "--user", f"{security['runAsUser']}:{security['runAsGroup']}", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp",
        "--network", network, "--network-alias", "hub",
        "--network-alias", "hub.tre.svc.cluster.local",
        "-e", "POD_NAMESPACE=tre", "-e", "HELM_RELEASE_NAME=tre", "-e", "PYTHONUNBUFFERED=1",
        "-e", "HUB_SERVICE_HOST=hub", "-e", "HUB_SERVICE_PORT=8081",
        "-e", "PROXY_API_SERVICE_PORT=8001",
        "-e", "KUBERNETES_SERVICE_HOST=fakes", "-e", "KUBERNETES_SERVICE_PORT=6443",
        "-v", f"{work}/account:/var/run/secrets/kubernetes.io/serviceaccount:ro",
        "-v", f"{work}/upstream-config:{config}/config:ro",
        "-v", f"{work}/upstream-secret:{config}/secret:ro",
        "-v", f"{work}/upstream-config/jupyterhub_config.py:{config}/jupyterhub_config.py:ro",
        "-v", f"{work}/upstream-config/z2jh.py:{config}/z2jh.py:ro",
        "-v", f"{work}/tre-hub:/etc/tre/hub:ro",
        "-v", f"{work}/tre-secrets:/etc/tre/secrets:ro",
        container["image"], *container["args"],
    ]  # fmt: skip


def proxy_args(manifests, network, token=SECRETS["proxy-auth-token"]):
    container = by_name(manifests, "Deployment", "proxy")["spec"]["template"]["spec"]["containers"][0]
    env = {
        item["name"]: item.get("value", "public-placeholder") for item in container["env"]
    } | {"TRE_PROXY_AUTH_TOKEN": token}
    command = [
        part.replace("$(HUB_SERVICE_HOST)", "hub").replace("$(HUB_SERVICE_PORT)", "8081")
        for part in container["command"]
    ]
    return [
        "--user", "65534:65534", "--read-only", "--cap-drop", "ALL",
        "--network", network, "--network-alias", "proxy-api",
        "--network-alias", "proxy-public.tre.svc.cluster.local",
        *(arg for key, value in env.items() for arg in ("-e", f"{key}={value}")),
        "--entrypoint", command[0], container["image"], *command[1:],
    ]  # fmt: skip


def gate_args(manifests, network):
    [container] = by_name(manifests, "Deployment", "tre-gate")["spec"]["template"]["spec"]["containers"]
    env = {item["name"]: item.get("value", SECRETS["gate-api-token"]) for item in container["env"]}
    # The Service maps port 80 to the proxy's 8000.
    env["TRE_GATE_UPSTREAM"] = env["TRE_GATE_UPSTREAM"].replace(":80", ":8000")
    return [
        "--user", "1000:1000", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp",
        "--network", network, "--network-alias", "gate",
        *(arg for key, value in env.items() for arg in ("-e", f"{key}={value}")),
    ]  # fmt: skip


def check_session(state):
    """The manifest the Kubernetes API received, not the one the code meant to send."""
    pod = next(pod for name, pod in state["pods"].items() if "alice" in name)
    spec, text = pod["spec"], json.dumps(pod)
    [gateway], [desktop] = spec["initContainers"], spec["containers"]
    labels = pod["metadata"]["labels"]
    environment = {item["name"]: item["value"] for item in desktop["env"]}
    [claim] = [c for name, c in state["claims"].items() if "alice" in name]
    volumes = {volume["name"]: volume for volume in spec["volumes"]}
    return {
        "sidecar is native": gateway["name"] == "gateway" and gateway["restartPolicy"] == "Always",
        "sidecar has a startup probe": "startupProbe" in gateway,
        "session labels match the network policy": labels["app"] == "jupyterhub"
        and labels["component"] == "singleuser-server",
        "no hub environment": "JUPYTERHUB" not in text,
        "spawn options are ignored": "evil" not in text,
        "no service account token": spec["automountServiceAccountToken"] is False,
        "no service links": spec["enableServiceLinks"] is False,
        "base url": gateway["env"] == [{"name": "TRE_BASE_URL", "value": "/user/alice/"}],
        "desktop environment": sorted(environment)
        == ["PGCHANNELBINDING", "PGDATABASE", "PGHOST", "PGPASSWORD", "PGPORT", "PGSSLMODE", "PGUSER"],
        "the database client must use TLS with channel binding":
        (environment["PGSSLMODE"], environment["PGCHANNELBINDING"]) == ("require", "require"),
        "the kubelet ends the session at its maximum age": spec["activeDeadlineSeconds"] == 43200,
        "no upstream network-access label": not any("network-access" in label for label in labels),
        "real password reaches the pod": len(environment["PGPASSWORD"]) > 30,
        "database address is an IP": environment["PGHOST"].replace(".", "").isdigit(),
        "workspace is encrypted and protected": claim["spec"]["storageClassName"] == "encrypted"
        and claim["metadata"]["annotations"]["argocd.argoproj.io/sync-options"]
        == "Prune=false,Delete=false",
        "workspace is the user's claim": volumes["workspace"]["persistentVolumeClaim"]["claimName"]
        == claim["metadata"]["name"],
        "only the known volumes": sorted(volumes)
        == ["desktop-shm", "gateway-run", "gateway-tmp", "workspace", "x11"],
    }, environment["PGPASSWORD"]


def without_logins(text, session_password):
    """What a command or a log says, without a password, a token, a code or a cookie in it."""
    for secret in filter(None, (*SECRETS.values(), *AIRLOCK_TOKEN.values(), session_password)):
        # A short one, as the public name `service-tre`, would only hide words.
        text = text.replace(secret, "[secret]") if len(secret) > 16 else text
    text = re.sub(r"PLAINTEXT-[\w-]+|\b[ab]{32}\b", "[secret]", text)
    return re.sub(r"(?i)(code|token|state|secret|password|_xsrf|cookie|authorization)(\W{1,4})(?:(?:token|bearer) )?[^\s&\"',;]+", r"\1\2[hidden]", text)


def main():
    images = render(VALID_VALUES)
    postgres_image = by_name(images, "StatefulSet", "tre-postgres")["spec"]["template"]["spec"]["containers"][0]["image"]
    values = VALID_VALUES | {"allowedUsers": ["alice", "mallory"]}
    before, after = render(values), render(values | {"allowedUsers": ["alice"], "airlock": AIRLOCK | {"reviewers": ["alice"]}})
    failures, session_password = [], ""
    passwords = {
        "TRE_SUPERUSER_PASSWORD": "a" * 32, "TRE_OWNER_PASSWORD": "b" * 32,
        "TRE_BROKER_PASSWORD": BROKER_PASSWORD,
    }  # fmt: skip
    with postgres(postgres_image, passwords, on_failure=print_log) as server, tempfile.TemporaryDirectory() as scratch:
        work = pathlib.Path(scratch)
        name, network = server.name, server.network
        names = [f"{name}-{part}" for part in ("fakes", "proxy", "hub", "idp", "gate")]
        fakes, proxy, hub, idp, gate = names
        database = f"{name}-hub-db"
        hub_image = by_name(before, "Deployment", "hub")["spec"]["template"]["spec"]["containers"][0]["image"]
        try:
            (work / "account").mkdir()
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                 "-subj", "/CN=fakes", "-addext", "subjectAltName=DNS:fakes",
                 "-keyout", work / "key.pem", "-out", work / "account" / "ca.crt"],
                check=True, capture_output=True,
            )  # fmt: skip
            (work / "account" / "token").write_text("t")
            (work / "account" / "namespace").write_text("tre")
            (work / "fakes.py").write_text(FAKES)
            (work / "driver.py").write_text(DRIVER)
            (work / "idp.py").write_text(IDP_CONFIG)
            shutil.copy(CHART.parent / "jupyter/files/omop_oauth.py", work)
            write_config(before, work)
            make_readable(work)
            docker("volume", "create", database)
            docker("run", "--rm", "--user", "0", "-v", f"{database}:/d", "--entrypoint", "chown",
                   hub_image, "1000:1000", "/d")  # fmt: skip
            docker("run", "-d", "--name", fakes, "--network", network, "--network-alias", "fakes", "-v", f"{work}:/work:ro",
                   "--entrypoint", "python3", hub_image, "-B", "/work/fakes.py")  # fmt: skip
            docker("run", "-d", "--name", idp, "--network", network,
                   "--network-alias", "hub.jupyter.svc.cluster.local", "-w", "/tmp",
                   "-e", f"TRE_OAUTH_CLIENT_SECRET={SECRETS['oauth-client-secret']}",
                   "-v", f"{work}:/work:ro", hub_image, "jupyterhub", "-f", "/work/idp.py")  # fmt: skip
            docker("run", "-d", "--name", proxy, *proxy_args(before, network))
            # As under the kubelet. Nothing below restarts the hub; it has to do that itself.
            docker("run", "-d", "--name", hub, "--restart", "always", "-v", f"{database}:/srv/jupyterhub",
                   *hub_args(before, work, network))  # fmt: skip
            wait = ("python3", "-c",
                    "import time,urllib.request as u\n"
                    "for i in range(120):\n"
                    "  try: u.urlopen('http://localhost:8081/hub/health'); break\n"
                    "  except OSError: time.sleep(0.5)\n"
                    "else: raise SystemExit('the hub did not start')")  # fmt: skip
            docker("exec", idp, *wait)
            docker("exec", hub, *wait)
            output = docker("exec", fakes, "python3", "-B", "/work/driver.py", "first")
            print("\n".join(l for l in output.splitlines() if not l.startswith("STATE")))
            state = json.loads(next(l for l in output.splitlines() if l.startswith("STATE"))[6:])
            checks, session_password = check_session(state)

            shutil.copy(CHART / "files/tre_gate.py", work)
            make_readable(work)
            docker("run", "-d", "--name", gate, *gate_args(before, network), "-v", f"{work}:/srv/tre-gate:ro",
                   hub_image, "python3", "/srv/tre-gate/tre_gate.py")  # fmt: skip
            docker("exec", gate, "python3", "-c",
                   "import time,urllib.request as u\n"
                   "for i in range(60):\n"
                   "  try: u.urlopen('http://localhost:8080/tre-gate/healthz'); break\n"
                   "  except OSError: time.sleep(0.25)\n"
                   "else: raise SystemExit('the gate did not start')")  # fmt: skip
            print(docker("exec", fakes, "python3", "-B", "/work/driver.py", "gate"), end="")

            # An upgrade that changes nothing but the hub's own code. The hub here must run the new code.
            hub_files = by_name(before, "ConfigMap", "tre-hub")
            code = hub_files["data"]
            upgraded = f"{code['tre_spawner.py']}\nimport sys\nprint('the new code runs', file=sys.stderr)\n"
            write_config([m if m is not hub_files else {**m, "data": code | {"tre_spawner.py": upgraded}} for m in before], work)
            wait_for_restart(hub, 0)
            docker("exec", hub, *wait)
            checks["the hub restarts and runs its new code when only that changes"] = "the new code runs" in docker("logs", hub)
            print(docker("exec", fakes, "python3", "-B", "/work/driver.py", "upgraded"), end="")

            # The hub here makes no groups, and what the page learns of them must not be nothing.
            docker("exec", hub, "python3", "-c",
                   "import sqlite3\n"
                   "with sqlite3.connect('/srv/jupyterhub/jupyterhub.sqlite', timeout=30) as db:\n"
                   "  db.execute(\"INSERT INTO groups (name, properties) VALUES ('a-team', '{}')\")\n"
                   "  db.execute(\"INSERT INTO user_group_map SELECT u.id, g.id FROM users u, groups g WHERE u.name = 'alice'\")")  # fmt: skip
            write_config(after, work, SECRETS | AIRLOCK_TOKEN)
            wait_for_restart(hub, 1)
            print("ok   the hub restarts itself when the ConfigMap changes")
            docker("exec", hub, *wait)
            print(docker("exec", fakes, "python3", "-B", "/work/driver.py", "airlock"), end="")
            print(docker("exec", fakes, "python3", "-B", "/work/driver.py", "second"), end="")
            logins = docker("exec", name, "psql", "-U", "postgres", "-d", "tre", "-Atc",
                            "SELECT count(*) FROM pg_roles WHERE rolcanlogin AND rolname LIKE 'tre_s_%'")  # fmt: skip
            checks["no session role can log in once sessions stop"] = logins.strip() == "0"

            # A new proxy token: the running proxy refuses it until its pod is replaced.
            token = "PLAINTEXT-rotated-0123456789-0123456789"
            write_config(after, work, SECRETS | AIRLOCK_TOKEN | {"proxy-auth-token": token})
            print(docker("exec", fakes, "python3", "-B", "/work/driver.py", "rotated"), end="")
            proxy_log = docker("logs", proxy)
            # The Deployment controller's part: a new pod, which reads the Secret as it is now.
            docker("rm", "-f", proxy)
            docker("run", "-d", "--name", proxy, *proxy_args(before, network, token))
            docker("exec", fakes, "curl", "-sf", "-X", "POST", "http://localhost:9000/")
            print(docker("exec", fakes, "python3", "-B", "/work/driver.py", "recovered"), end="")
            hub_log = docker("logs", hub)
            checks["the hub logs the role of each user"] = "TRE session opened: user=alice role=tre_s_" in hub_log
            checks["no secret in the hub and proxy logs"] = not any(
                secret in hub_log + proxy_log + docker("logs", proxy)
                for secret in [*SECRETS.values(), *AIRLOCK_TOKEN.values(), session_password, token] if secret != "service-tre"
            )  # fmt: skip
            # Upstream logs one for each account that delete_invalid_users removes,
            # and one when the proxy refuses the hub's token.
            endings = re.findall(r"(?m)^Traceback .*\n(?:[ \t].*\n|\n)*(\S.*)", hub_log)
            expected = (
                "ValueError: mallory is not in allowedUsers",
                "tornado.httpclient.HTTPClientError: HTTP 403: Forbidden",
            )
            unexpected = [line for line in endings if not line.startswith(expected)]
            # Only the types: the text of an exception may have a login in it.
            kinds = sorted({re.match(r"[\w.]*", line)[0] or "?" for line in unexpected})
            checks[f"no unexpected traceback in the hub log {kinds or ''}"] = not unexpected
            for what, passed in checks.items():
                print("ok  " if passed else "FAIL", what)
                if not passed:
                    failures.append(what)
        except subprocess.CalledProcessError as error:
            failures.append(f"a command ended with {error.returncode}")
            print(without_logins(error.stdout or "", session_password), file=sys.stderr)
        finally:
            if failures or sys.exc_info()[0]:
                for container in (idp, hub, gate):
                    log = subprocess.run(["docker", "logs", "--tail", "120", container], text=True,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)  # fmt: skip
                    print(f"--- {container}", without_logins(log.stdout, session_password), sep="\n", file=sys.stderr)
            subprocess.run(["docker", "rm", "-f", *names], capture_output=True, check=False)
            subprocess.run(["docker", "volume", "rm", database], capture_output=True, check=False)
    if failures:
        print("FAIL", *failures, sep="\n  ", file=sys.stderr)
        return 1
    print("OK: login, scopes, sessions, removal and logs behave as specified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

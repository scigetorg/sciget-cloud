"""Route in-container requests for the session's public MLflow URL to loopback.

JupyterLab notebooks and Airflow tasks see MLFLOW_TRACKING_URI set to the
user's public Hub URL so mlflow.get_tracking_uri() and printed run links are
clickable in the browser. Inside the pod, requests to that exact MLflow prefix
connect directly to the session's private loopback MLflow server without going
through external ingress or JupyterHub authentication.
"""

from importlib.abc import Loader, MetaPathFinder
import os
import posixpath
import sys
from urllib.parse import unquote, urlsplit, urlunsplit


_DEFAULT_PORTS = {"http": 80, "https": 443}
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_INSTALLED = False


def _effective_port(parts):
    try:
        port = parts.port
    except ValueError:
        return None
    if port is not None:
        return port
    return _DEFAULT_PORTS.get(parts.scheme.lower())


def rewrite_mlflow_url(url, public_uri=None, local_uri=None):
    """Rewrite a URL under the session's public MLflow prefix to loopback."""
    if not isinstance(url, str):
        return url
    public_uri = (
        os.environ.get("MLFLOW_EXTERNAL_URL", "") if public_uri is None else public_uri
    ).rstrip("/")
    local_uri = (
        os.environ.get("AI_READY_MLFLOW_LOCAL_URI", "") if local_uri is None else local_uri
    ).rstrip("/")
    if not public_uri or not local_uri:
        return url

    req = urlsplit(url)
    pub = urlsplit(public_uri)
    if (
        req.scheme.lower() != pub.scheme.lower()
        or (req.hostname or "").lower() != (pub.hostname or "").lower()
        or _effective_port(req) != _effective_port(pub)
    ):
        return url

    pub_path = posixpath.normpath(unquote(pub.path)).rstrip("/")
    if not pub_path:
        return url
    req_decoded = unquote(req.path)
    if ".." in req_decoded.split("/") or "\\" in req_decoded:
        return url
    req_path = posixpath.normpath(req_decoded)
    if req_path != pub_path and not req_path.startswith(pub_path + "/"):
        return url

    local = urlsplit(local_uri)
    if (local.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return url
    return urlunsplit((local.scheme, local.netloc, req.path, req.query, req.fragment))


def _patch_requests_sessions(module):
    session_cls = module.Session
    if getattr(session_cls.send, "_ai_ready_mlflow_loopback", False):
        return
    original_send = session_cls.send

    def send(self, request, **kwargs):
        rewritten = rewrite_mlflow_url(request.url)
        if rewritten != request.url:
            request = request.copy()
            request.url = rewritten
            # Never send container-local loopback traffic through an outbound proxy.
            kwargs = {**kwargs, "proxies": {}}
        return original_send(self, request, **kwargs)

    send._ai_ready_mlflow_loopback = True
    session_cls.send = send


class _WrappedLoader(Loader):
    def __init__(self, wrapped, hook):
        self._wrapped = wrapped
        self._hook = hook

    def __getattr__(self, name):
        return getattr(self._wrapped, name)

    def create_module(self, spec):
        if hasattr(self._wrapped, "create_module"):
            return self._wrapped.create_module(spec)
        return None

    def exec_module(self, module):
        self._wrapped.exec_module(module)
        _patch_requests_sessions(module)
        if self._hook in sys.meta_path:
            sys.meta_path.remove(self._hook)


class _RequestsImportHook(MetaPathFinder):
    def __init__(self):
        self._in_progress = False

    def find_spec(self, fullname, path, target=None):
        if fullname != "requests.sessions" or self._in_progress:
            return None
        self._in_progress = True
        try:
            for finder in sys.meta_path:
                if finder is self or not hasattr(finder, "find_spec"):
                    continue
                spec = finder.find_spec(fullname, path, target)
                if spec is not None and spec.loader is not None:
                    spec.loader = _WrappedLoader(spec.loader, self)
                    return spec
        finally:
            self._in_progress = False
        return None


def install():
    """Install the lazy requests hook when local MLflow loopback routing is configured."""
    global _INSTALLED
    if _INSTALLED or not os.environ.get("AI_READY_MLFLOW_LOCAL_URI"):
        return
    _INSTALLED = True
    if "requests.sessions" in sys.modules:
        _patch_requests_sessions(sys.modules["requests.sessions"])
    else:
        sys.meta_path.insert(0, _RequestsImportHook())

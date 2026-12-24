"""What may pass between Selkies and the network. The build installs this into Selkies.

Selkies has one WebSocket class for its stream and one middleware chain for
HTTP. Socket and only_the_browser stand in both, so that anything Selkies has
or gains is refused unless it is listed here. In each direction the list is
what the page needs to show the video, send input and stay connected.

What the listed messages to the browser can tell it:

  message                      content                         set by
  0x04 video frame             the picture                     desktop
    its header: size           one of the last SIZES_KEPT      browser
                               sizes the browser asked for
    its header: numbering      a counter, what it builds on,   pixelflux
      and kind                 key frame or not
  stream_resolution            as the size of a frame          browser
  server_settings              fixed when Selkies starts       neither
  the lines in FIXED           fixed text                      neither

seal.py checks the form of a frame, not what is in it: that the numbering and
the H.264 data hold only the picture rests on pixelflux. When a message is sent
and how long a frame is are not fixed either: a frame follows a change of the
screen, and PIPELINE_RESETTING a restart of the capture.

Video is also held to BITS_PER_SECOND over all connections. The encoder aims
for that rate but overshoots it on noise. A page's sender that has to wait
here is to Selkies one with a slow link, so it leaves out frames.
"""
import asyncio
import errno
import json
import logging
import os
import re
import socket
import time
from collections import OrderedDict
from ipaddress import ip_address
from urllib.parse import unquote_to_bytes

from aiohttp import WSMsgType, web
from aiohttp.web_urldispatcher import MatchInfoError

log = logging.getLogger("seal")

MAX_WIDTH, MAX_HEIGHT = 1920, 1080
SIZES_KEPT = 4  # The newest the browser asked for: a capture in the last one may still be running.
BITS_PER_SECOND = 8_000_000  # As SELKIES_VIDEO_BITRATE, which check_build.py compares.
BURST_SECONDS = 0.5  # A key frame may be this far ahead of the rate.
VIDEO = 0x04
KINDS = {0x10, 0x11, 0x18}  # H.264: a frame, a key frame, a frame that later ones build on for long.
VIDEO_HEADER = 12
NAL_START = b"\0\0\0\1"

FIXED = {
    "MODE websockets",  # The page starts on it.
    "PIPELINE_RESETTING primary",  # The page drops its decoder; the next frame is a key frame.
    "VIDEO_STARTED",  # Answers START_VIDEO.
    "VIDEO_STOPPED",  # Answers STOP_VIDEO.
    "DISPLAY_OWNER primary",  # The tab beside this one closed; this one sends the size now.
    # Another tab took over. Without it both tabs reconnect in turns, for ever.
    "KILL a new primary client connected connection killed",
}

# Keyboard, pointer, stream control. "co,end" is text typed with an input method.
INT = r"-?[0-9]{1,10}"
FROM_BROWSER = re.compile(
    rf"START_VIDEO|STOP_VIDEO|REQUEST_KEYFRAME|kr|k[du],{INT}|kh(,{INT})*|m2?(,{INT}){{4,5}}"
    r"|CLIENT_FRAME_ACK [0-9]{1,5}( [0-9.]{1,20})?|LOST_FRAME [0-9]{1,5}|DECODE_PACE [0-9.]{1,20}"
    r"|co,end,.{1,1000}", re.S)
RESIZE = re.compile(r"r,([0-9]{1,5})x([0-9]{1,5})(,primary)?")

_sizes = OrderedDict()
_server_settings = None
_paid_until = 0.0


def fix_server_settings(settings):
    """The one server_settings message the page ever gets."""
    global _server_settings
    _server_settings = json.dumps({"type": "server_settings", "settings": settings})


def fit(width, height):
    """The size Selkies is asked for: no larger than the X screen, and even, as H.264 needs."""
    width, height = (max(2, min(int(v), most)) & ~1 for v, most in ((width, MAX_WIDTH), (height, MAX_HEIGHT)))
    _sizes[width, height] = True
    _sizes.move_to_end((width, height))
    while len(_sizes) > SIZES_KEPT:
        _sizes.popitem(last=False)
    return width, height


def text_out(message):
    """The text to send in place of `message`, or None to send nothing."""
    if message in FIXED:
        return message
    if message.startswith("{"):
        try:
            content = json.loads(message)
        except (ValueError, RecursionError):
            return None
        if content.get("type") == "server_settings":
            return _server_settings
        if content.get("type") == "stream_resolution":
            size = content.get("width"), content.get("height")
            if all(type(v) is int for v in size) and size in _sizes:
                return json.dumps({"type": "stream_resolution", "width": size[0], "height": size[1],
                                   "displayId": "primary"})
    return None


def video_out(message):
    """Whether these bytes are a whole H.264 picture in a size the browser asked for."""
    head = bytes(message[:VIDEO_HEADER])
    start = bytes(message[VIDEO_HEADER:VIDEO_HEADER + len(NAL_START)])
    return (start == NAL_START and len(message) > VIDEO_HEADER + len(NAL_START) + 1
            and head[0] == VIDEO and head[1] in KINDS and head[4:6] == b"\0\0"
            and (int.from_bytes(head[6:8], "big"), int.from_bytes(head[8:10], "big")) in _sizes)


async def pay(size):
    """Waits until the rate has room for this many more bytes."""
    global _paid_until
    now = time.monotonic()
    _paid_until = max(_paid_until, now - BURST_SECONDS) + size * 8 / BITS_PER_SECOND
    if _paid_until > now:
        await asyncio.sleep(_paid_until - now)


def settings_in(message):
    """A SETTINGS message as (what Selkies gets or None, the names of what it does not get).

    selkies.env fixes every setting, so the page has only its tab and its size to tell.
    """
    try:
        given = json.loads(message[len("SETTINGS,"):])
        width, height = fit(given["initialClientWidth"], given["initialClientHeight"])
    except (KeyError, ValueError, TypeError, OverflowError, RecursionError):
        return None, []
    kept = {"displayId": "primary", "tabId": str(given.get("tabId") or "")[:64],
            "initialClientWidth": width, "initialClientHeight": height}
    return "SETTINGS," + json.dumps(kept), [
        name for name in given if name not in kept or name == "displayId" and given[name] != "primary"]


def text_in(message):
    """The text Selkies gets in place of `message`, or None for nothing."""
    if FROM_BROWSER.fullmatch(message):
        return message
    if resize := RESIZE.fullmatch(message):
        return "r,{}x{},primary".format(*fit(resize[1], resize[2]))
    return None


def kind(message):
    """A short name for the log."""
    if isinstance(message, str):
        named = re.search(r'"type": ?"([a-z_]{1,40})"', message[:200]) if message.startswith("{") else None
        return named[1] if named else repr(re.split("[ ,]", message[:40])[0])
    return f"binary {bytes(message[:1]).hex()}"


class Socket(web.WebSocketResponse):
    """The WebSocket of the stream, with both lists applied."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._refused = set()
        self._pings = 0

    def _refuse(self, direction, *names):
        """Logs what was refused, each name once for a connection."""
        new = [n for n in dict.fromkeys(names) if (direction, n) not in self._refused][:300 - len(self._refused)]
        self._refused.update((direction, n) for n in new)
        if new:
            log.warning("refused %s: %s", direction, " ".join(new))

    async def send_str(self, data, compress=None):
        allowed = text_out(data)
        if allowed is None:
            return self._refuse("to the browser", kind(data))
        await super().send_str(allowed, compress)

    async def send_bytes(self, data, compress=None):
        if not video_out(data):
            return self._refuse("to the browser", kind(data))
        await pay(len(data))
        await super().send_bytes(data, compress)

    async def send_json(self, data, *args, **kwargs):
        await self.send_str(json.dumps(data))

    async def send_json_bytes(self, data, *args, **kwargs):
        self._refuse("to the browser", "json")

    async def send_frame(self, message, opcode, compress=None):
        self._refuse("to the browser", kind(message))

    async def ping(self, message=b""):
        # Selkies counts its pings and times the answers, which the gate gives.
        count = self._pings.to_bytes(8, "big")
        self._pings += 1
        await super().ping(count if message == count else b"")

    async def pong(self, message=b""):
        await super().pong(b"")

    async def write(self, data):
        self._refuse("to the browser", "raw data")

    async def close(self, *, code=1000, message=b"", drain=True):
        return await super().close(code=code, drain=drain)

    async def receive(self, timeout=None):
        while True:
            message = await super().receive(timeout)
            if message.type not in (WSMsgType.TEXT, WSMsgType.BINARY):
                return message
            allowed = None
            if message.type == WSMsgType.TEXT:
                if message.data.startswith("SETTINGS,"):
                    allowed, names = settings_in(message.data)
                    self._refuse("settings from the browser", *(re.sub(r"\W", "?", n)[:40] for n in names))
                else:
                    allowed = text_in(message.data)
            if allowed is not None:
                return message._replace(data=allowed)
            self._refuse("from the browser", kind(message.data))


def in_this_pod(address):
    """Whether a peer address belongs to this pod: the only one who can bind it is its owner."""
    try:
        address = ip_address(address)
        address = getattr(address, "ipv4_mapped", None) or address
        if address.is_loopback or address.is_unspecified:
            return True
        with socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((str(address), 0))
        return True
    except OSError as e:
        return e.errno != errno.EADDRNOTAVAIL
    except ValueError:
        return True


def under_base(raw_path):
    """What follows TRE_BASE_URL in a path as it was sent, with its slash. None when the path is elsewhere.

    A user name can be escaped in more than one way, so names are compared
    decoded, folder by folder. Nothing that Selkies serves needs an escape.
    """
    base = os.environ["TRE_BASE_URL"].split("/")[:-1]
    folders = raw_path.split("/", len(base))
    rest = folders.pop()
    if [unquote_to_bytes(f) for f in folders] != [unquote_to_bytes(f) for f in base] or "%" in rest:
        return None
    return f"/{rest}"


@web.middleware
async def only_the_browser(request, handler):
    """Serves the page, its status and its stream, and nothing to the pod itself.

    The desktop container shares the network of this one. Without this it could
    pose as the browser, take over the stream, and speak to the real browser
    through what Selkies tells all of its clients.
    """
    peer = request.transport and request.transport.get_extra_info("peername")
    if not peer or in_this_pod(peer[0]):
        log.warning("refused a connection from inside the pod")
        return web.Response(status=403, text="403")
    path = under_base(request.rel_url.raw_path)
    if (request.method not in ("GET", "HEAD") or request.can_read_body or path is None
            or path.startswith("/api") and path not in ("/api/status", "/api/websockets")):
        return web.Response(status=404, text="404")
    return await handler(request)


def application(*middlewares):
    """The web application for Selkies: it finds its routes under TRE_BASE_URL and does not know that name."""
    app = web.Application(middlewares=[only_the_browser, *middlewares])
    resolve = app.router.resolve

    async def resolve_under_base(request):
        path = under_base(request.rel_url.raw_path)
        if path is None:
            return MatchInfoError(web.HTTPNotFound())
        return await resolve(request.clone(rel_url=path))

    app.router.resolve = resolve_under_base
    return app

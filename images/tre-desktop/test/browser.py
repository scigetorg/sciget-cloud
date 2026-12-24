"""The researcher's browser. Usage: browser.py COMMAND [ARG...]; exits 1 when a check fails."""
import base64
import json
import os
import random
import re
import socket
import ssl
import struct
import sys
import time
from collections import Counter
from urllib.parse import quote

from playwright.sync_api import sync_playwright

SITE = "https://tre.test"
# The owner of the session. Called alice here, also when the name is another.
OWNER = os.environ["OWNER"]
DESKTOP = f"{SITE}/user/{quote(OWNER, safe='@')}/"
STATE = "/tmp/{}.json"
STOP = "/tmp/stop"
SETTINGS = "/tmp/server_settings.json"  # As the first page got them, before the desktop had a say.
FIXED = {"MODE websockets", "PIPELINE_RESETTING primary", "VIDEO_STARTED", "VIDEO_STOPPED", "DISPLAY_OWNER primary",
         "KILL a new primary client connected connection killed"}
failed = False


def check(name, ok, detail=""):
    global failed
    failed |= not ok
    print(f"{'PASS' if ok else 'FAIL'} {name}{': ' + str(detail) if detail != '' else ''}", flush=True)


class Frames:
    """Every WebSocket message of a page, both ways, as Chromium saw them."""

    def __init__(self, page):
        self.sent, self.received, self.at, self.console, self.sockets, self.closed = [], [], [], [], 0, 0
        page.on("websocket", self.watch)
        self.failed = []
        page.on("response", lambda r: r.status >= 400 and self.failed.append(f"{r.status} {r.url}"))
        page.on("console", lambda m: self.console.append(f"{m.type}: {m.text}"))

    def watch(self, ws):
        self.sockets += 1
        ws.on("framesent", self.sent.append)
        ws.on("framereceived", self.note)
        ws.on("close", self.note_close)

    def note(self, message):
        self.received.append(message)
        self.at.append(time.monotonic())

    def note_close(self, _):
        self.closed += 1

    def video(self):
        return sum(isinstance(m, bytes) and m[:1] == b"\x04" for m in self.received)

    @staticmethod
    def word(message):
        if isinstance(message, bytes):
            return f"binary 0x{message[:1].hex()}"
        if message.startswith("{"):
            return json.loads(message)["type"]
        return re.split("[ ,]", message)[0]

    def words(self):
        return dict(Counter(map(self.word, self.received)))

    def unlisted(self, sizes):
        """The messages that carry anything but the picture, by this list and not by the seal's."""
        with open(SETTINGS) as f:
            settings = f.read()

        def listed(m):
            if isinstance(m, bytes):
                return m[0] == 4 and m[1] in (0x10, 0x11, 0x18) and m[4:6] == b"\0\0" and len(m) > 17 and struct.unpack(">HH", m[6:10]) in sizes
            if m.startswith("{"):
                body = json.loads(m)
                return m == settings or body in [
                    {"type": "stream_resolution", "width": w, "height": h, "displayId": "primary"} for w, h in sizes]
            return m in FIXED
        return dict(Counter(self.word(m) for m in self.received if not listed(m)))

    def carries(self, text):
        needles = [text.encode(), base64.b64encode(text.encode()).rstrip(b"=")[:-1]]
        return any(n in (m if isinstance(m, bytes) else m.encode()) for m in self.received for n in needles)


def open_desktop(browser, width=1280, height=720):
    context = browser.new_context(storage_state=STATE.format("alice"), ignore_https_errors=True,
                                  viewport={"width": width, "height": height})
    page = context.new_page()
    frames = Frames(page)
    page.goto(DESKTOP)
    for _ in range(75):
        if frames.video():
            if not os.path.exists(SETTINGS):
                with open(SETTINGS, "w") as f:
                    f.write(next(m for m in frames.received if frames.word(m) == "server_settings"))
            return page, frames
        page.wait_for_timeout(200)
    check("the desktop stream starts", False, [m[:300] for m in frames.console])
    sys.exit(1)


def send(page, *messages):
    """Sends over the page's own socket, as a researcher with developer tools can."""
    for message in messages:
        page.evaluate("m => window.selkiesTransport.send(m)", message)


def colour_at(page, x, y):
    """What the researcher sees there, as red, green and blue."""
    png = base64.b64encode(page.screenshot(clip={"x": x, "y": y, "width": 8, "height": 8})).decode()
    reader = page.context.browser.new_page()
    colour = reader.evaluate("""async png => {
        const picture = await createImageBitmap(await (await fetch("data:image/png;base64," + png)).blob());
        const canvas = new OffscreenCanvas(8, 8).getContext("2d");
        canvas.drawImage(picture, 0, 0);
        return [...canvas.getImageData(4, 4, 1, 1).data].slice(0, 3); }""", png)
    reader.close()
    return colour


def check_typing(page):
    """The terminal runs what is typed: a command that fills it with a colour shows that colour."""
    colour = [random.choice((40, 200)), 110, random.choice((40, 200))]

    def shown():
        return all(abs(a - b) < 30 for a, b in zip(colour_at(page, 640, 450), colour))
    page.mouse.click(400, 250)
    before = shown()
    page.keyboard.type(r"printf '\e[48;2;%d;%d;%dm\e[2J\e[H' " + "{} {} {}\n".format(*colour), delay=20)
    until = time.monotonic() + 5
    while not (after := shown()) and time.monotonic() < until:
        page.wait_for_timeout(200)
    check("a typed command runs and its result is in the picture", after and not before,
          f"wanted {colour}, got {colour_at(page, 640, 450)}")
    page.keyboard.type(r"printf '\e[0m\e[2J\e[H'" + "\n", delay=20)
    page.wait_for_timeout(500)


def login(browser):
    for user, name in (("alice", OWNER), ("bob", "bob")):
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        page.goto(f"{SITE}/hub/login")
        page.fill("input[name=username]", name)
        page.fill("input[name=password]", "test")
        page.click("input[type=submit]")
        page.wait_for_load_state()
        name = quote(name, safe="@")
        page.goto(f"{SITE}/hub/spawn/{name}")
        page.wait_for_url(f"{SITE}/user/{name}/", timeout=30_000)
        context.storage_state(path=STATE.format(user))
        print("logged in through the gate:", page.url)
        if user == "bob":
            own = [c for c in context.cookies(page.url) if c["name"] == "service-tre-gate"]
            check("the gate's cookie ends with the browser and travels over HTTPS only", own and all(
                c["expires"] == -1 and c["secure"] and c["httpOnly"] and c["sameSite"] == "Lax" for c in own))
            seen = json.loads(page.inner_text("body"))
            cookies = [c["name"] for c in context.cookies(page.url)]
            check("the browser sent cookies and the session pod got none",
                  {"service-tre-gate", "jupyterhub-session-id"} <= set(cookies) and not (
                      {"cookie", "authorization", "referer"} & {h.lower() for h in seen["headers"]}),
                  f"browser holds {cookies}; the pod received {sorted(seen['headers'])}")
            reply = page.request.get(f"{SITE}/user/bob/?token=SECRET", headers={"Authorization": "token SECRET"})
            check("the pod gets neither an Authorization header nor a query token",
                  "SECRET" not in reply.text(), reply.json()["path"])


def view(browser, screenshot):
    page, frames = open_desktop(browser)
    page.wait_for_timeout(1500)
    check_typing(page)
    before = frames.video()
    page.keyboard.type("echo hello from $(whoami); psql --version\n", delay=20)
    page.wait_for_timeout(1500)
    page.screenshot(path=screenshot)
    check("the owner gets the Selkies page through the gate", page.url == DESKTOP and page.title() != "", page.title())
    check("video streams through the gate", frames.video() > before > 0,
          f"{before} video messages, then {frames.video() - before} more after typing")
    check("only listed messages arrive", not frames.unlisted({(1280, 720)}), frames.words())
    types = page.evaluate("""async names => Object.fromEntries(await Promise.all(names.map(async n => {
        const r = await fetch(n); return [n || "page", r.status + " " + r.headers.get("content-type")]; })))""", [
        "", "selkies-core.js", "favicon.ico", "icon.png", "selkies.svg", "manifest.json", "api/status"])
    check("each kind of file of the page passes the gate, and no request of the page failed", all(
        t.startswith("200 ") for t in types.values()) and not frames.failed, f"{types} {frames.failed}")
    blocked = [m for m in frames.console if "Content Security Policy" in m or "Content-Security-Policy" in m]
    check("the page runs under the policy", not blocked, blocked or "no violation in the console")
    refused = page.evaluate("fetch('/hub/api/').then(() => 'allowed', () => 'blocked')")
    check("the policy blocks requests from the page to the hub", refused == "blocked", refused)
    for line in frames.console:
        if line.startswith("error"):
            print("  console", line[:300])


def tabs(browser):
    """What the researcher does besides typing: another window size, a reload, a second tab."""
    first, frames = open_desktop(browser)
    first.set_viewport_size({"width": 1024, "height": 640})
    first.wait_for_timeout(2500)
    sizes = [struct.unpack(">HH", m[6:10]) for m in frames.received if isinstance(m, bytes)]
    check("the picture follows the window", sizes[0] == (1280, 720) and sizes[-1] == (1024, 640), sorted(set(sizes)))
    first.reload()
    first.wait_for_timeout(2500)
    second, other = open_desktop(browser)
    first.wait_for_timeout(1500)
    sockets, video = frames.sockets, other.video()
    check_typing(second)
    second.wait_for_timeout(3000)
    check("a second tab takes over for good", (sockets, frames.sockets, other.sockets) == (2, 2, 1) and frames.closed == 2
          and other.video() > video and not other.closed, f"first tab: {frames.words()}, second tab: {other.words()}")
    allowed = {(1280, 720), (1024, 640)}
    check("only listed messages arrive in either tab", not other.unlisted(allowed)
          and not frames.unlisted(allowed) and "KILL" in frames.words(), [frames.unlisted(allowed), other.unlisted(allowed)])


def upgrade_status(headers, path=DESKTOP.removeprefix(SITE) + "api/websockets"):
    """HTTP status of a raw WebSocket upgrade, with headers no page can forge."""
    lines = [f"GET {path} HTTP/1.1", f"Host: {SITE[8:]}", "Upgrade: websocket", "Connection: Upgrade",
             "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: " + base64.b64encode(b"0" * 16).decode(), *headers]
    tls = ssl._create_unverified_context()
    with tls.wrap_socket(socket.create_connection(("tre.test", 443), timeout=10)) as s:
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        return int(s.recv(4096).split()[1])


def cookies(user):
    with open(STATE.format(user)) as f:
        return "Cookie: " + "; ".join(
            f"{c['name']}={c['value']}" for c in json.load(f)["cookies"] if c["path"] == "/")


def refusals(browser):
    page = browser.new_context(ignore_https_errors=True).new_page()
    page.goto(DESKTOP)
    check("a visitor ends at the hub login", "/hub/login" in page.url, page.url[:60])
    reply = page.request.get(f"{DESKTOP}selkies-core.js", headers={"Sec-Fetch-Mode": "cors"})
    check("a visitor gets no file", reply.status == 403, reply.status)
    context = browser.new_context(storage_state=STATE.format("bob"), ignore_https_errors=True)
    response = context.new_page().goto(DESKTOP)
    check("another logged-in user is refused", response.status == 403, response.status)
    forged = "Cookie: service-tre-gate=2|1:0|10:1766534400|16:service-tre-gate|8:YWxpY2U=|" + "0" * 64
    origin = f"Origin: {SITE}"
    codes = {name: upgrade_status(headers) for name, headers in {
        "visitor": [origin], "forged cookie": [origin, forged], "bob": [origin, cookies("bob")],
        "alice, other origin": ["Origin: http://evil.example", cookies("alice")],
        "alice, plain HTTP origin": ["Origin: http://tre.test", "X-Forwarded-Proto: http", "X-Scheme: http",
                                     cookies("alice")],
        "alice, no origin": [cookies("alice")], "alice": [origin, cookies("alice")]}.items()}
    check("the stream opens for alice's own page only",
          codes.pop("alice") == 101 and set(codes.values()) == {403}, codes)
    reply = page.request.get(DESKTOP, headers={"Cookie": forged[8:]}, max_redirects=0)
    check("a forged cookie leads to the login", reply.status == 302, f"{reply.status} {reply.headers['location'][:40]}")
    try:
        socket.create_connection(("hub", 8000), timeout=3)
        check("the hub proxy is not reachable around the gate", False)
    except OSError as e:
        check("the hub proxy is not reachable around the gate", True, e)


def logout(browser):
    """After a logout at the hub, the old cookies open nothing and the open stream ends."""
    page, frames = open_desktop(browser)
    headers = [f"Origin: {SITE}", cookies("alice")]
    before = upgrade_status(headers)
    page.context.new_page().goto(f"{SITE}/hub/logout")
    start, after = time.monotonic(), upgrade_status(headers)
    check("after a logout no new stream opens", (before, after) == (101, 403), f"{before}, then {after}")
    while not frames.closed and time.monotonic() < start + 15:
        page.wait_for_timeout(100)
    check("the open stream ends", frames.closed, f"after {time.monotonic() - start:.1f} s")
    page.wait_for_timeout(max(0.0, start + 11 - time.monotonic()) * 1000)
    reply = page.request.get(DESKTOP, headers={"Cookie": headers[1][8:]}, max_redirects=0)
    check("the old cookies lead to the login", reply.status == 302, reply.status)


def forged_settings():
    """Every setting of selkies.env with another valid value, and what else a page can put in SETTINGS."""
    forged = {"displayId": "display2", "displayPosition": "left", "displayScale": 2.5, "keyboardLayout": "de",
              "audioRedundancy": True, "encoderFallback": True, "ccStartKbps": 99999, "picked": ["encoder"]}
    for line in open("/test/selkies.env"):
        if line.startswith("SELKIES_"):
            name, value = line.strip()[8:].split("=", 1)
            if value.split("|")[0] in ("true", "false"):
                other = not value.startswith("true")
            elif number := re.fullmatch(r"(?:[0-9.]+-)?(-?[0-9]+)(\.[0-9]+)?", value):
                other = int(number[1]) * 2 + 1
            else:
                other = {"h264enc": "jpeg", "cbr": "crf"}.get(value, "other")
            forged[name.lower()] = other
    return forged


# What a page can ask for that would carry more than the picture, or run code.
HOSTILE = ("_gz,1", "_pad,1", "_stats,1", "_stats_video,1", "_pointer_echo,1", "SET_NATIVE_CURSOR_RENDERING,1", "p,1",
           "vp,12.34,56.78,1.5,2.5", "s,192", "vb,99999", "_arg_fps,240", "_rc,crf", "_crf,1", "START_AUDIO",
           "STOP_AUDIO", "PAGE_HIDDEN", "PAGE_SHOWN", "cr", "REQUEST_CLIPBOARD", "_ebc,true", "cmd,touch /tmp/pwned",
           "js,c,0,eA==,4,17")


def forge(page, width, height):
    send(page, *HOSTILE, "SETTINGS," + json.dumps(
        {**forged_settings(), "initialClientWidth": width, "initialClientHeight": height}), *HOSTILE)


def clipboard(browser, inside, outside):
    page, frames = open_desktop(browser)
    page.mouse.click(400, 250)
    encoded = base64.b64encode(outside.encode()).decode()
    size = len(outside)
    for _ in range(2):
        send(page, "cr", "REQUEST_CLIPBOARD", "_ebc,true", f"cw,{encoded}", f"cb,text/plain,{encoded}",
             f"cws,t1,{size}", f"cwd,t1,{encoded}", "cwe,t1",
             f"cbs,t2,text/plain,{size}", f"cbd,t2,{encoded}", "cbe,t2")
        page.wait_for_timeout(1000)
    check("desktop clipboard text is in no message to the browser",
          frames.video() and not frames.carries(inside) and not frames.unlisted({(1280, 720)}), frames.words())


def files(browser):
    page, frames = open_desktop(browser)
    results = page.evaluate("""async () => { const out = {};
      for (const [method, path] of [["POST","api/upload"],["GET","api/files/"],["GET","api/file-manager/browse"],
          ["GET","api/file-manager/zip"],["GET","api/print/x.pdf"],["GET","api/screenshot"],
          ["GET","api/recording"],["POST","api/recording"],["POST","api/switch"],["POST","api/tokens"]])
        out[method + " " + path] = (await fetch(path, {method, body: method == "POST" ? "data" : undefined})).status;
      return out; }""")
    check("file, print, screenshot and recording routes are refused through the gate",
          all(code in (403, 404, 405) for code in results.values()), results)
    with open("/tmp/forged.txt", "w") as f:
        print(*sorted(forged_settings()), sep="\n", file=f)
    before = frames.video()
    forge(page, 1280, 720)
    check_typing(page)
    page.wait_for_timeout(1500)
    check("after forged settings and requests, nothing but the picture arrives, and it still does",
          frames.video() > before and frames.sockets == 1 and not frames.closed
          and not frames.unlisted({(1280, 720)}), frames.words())


def limits(browser, least_frames):
    """The largest picture, the frame rate and the bit rate, while the desktop shows noise."""
    page, frames = open_desktop(browser, 2560, 1440)
    forge(page, 7680, 4320)
    send(page, "r,3840x2160")
    page.wait_for_timeout(3000)
    start = len(frames.received)
    page.wait_for_timeout(6000)
    recent = [m for m in frames.received[start:] if isinstance(m, bytes)]
    seconds = frames.at[-1] - frames.at[start]
    sizes = {struct.unpack(">HH", m[6:10]) for m in frames.received if isinstance(m, bytes)}
    check("the picture stays within 1920x1080", sizes and all(w <= 1920 and h <= 1080 for w, h in sizes), sizes)
    rate = (len(recent) - 1) / seconds
    check("at most 30 frames a second", int(least_frames) <= rate <= 30.5, f"{rate:.1f} frames/s")
    bits = sum(map(len, recent[1:])) * 8
    # The seal lets a key frame be half a second ahead of the rate.
    check("at most 8 Mbit/s", 1e6 * seconds < bits <= 8e6 * (seconds + 0.5),
          f"{bits / 1e6:.1f} Mbit in {seconds:.1f} s, {bits / seconds / 1e6:.2f} Mbit/s")
    check("nothing but the picture arrives", not frames.unlisted(sizes), frames.words())


def watch(browser, text, sealed="sealed"):
    """Watches one socket without a break until STOP exists, while the desktop tries to say something."""
    page, frames = open_desktop(browser)
    send(page, *HOSTILE)
    page.mouse.move(200, 200)
    print("watching", flush=True)
    video = [frames.video()]
    while not os.path.exists(STOP):
        page.wait_for_timeout(500)
        video.append(frames.video())
    steps = sum(b > a for a, b in zip(video, video[1:]))
    unbroken = frames.sockets == 1 and not frames.closed
    check("one socket stayed open throughout, with video from start to end", unbroken and steps >= 6
          and video[-1] > video[len(video) // 2] > video[1], f"{len(video) / 2:.0f} s, new video in {steps} intervals")
    unlisted = frames.unlisted({(1280, 720)})
    if sealed == "sealed":
        check("nothing but the picture arrived", not unlisted and not frames.carries(text), frames.words())
    else:
        # The same desktop and page without the seal: this test must be able to see each leak.
        leaks = {"system", "cursor", "stream_info", "DISPLAY_CONFIG_UPDATE", "AUDIO_DISABLED"}
        check("control: without the seal, this test sees the leaks", leaks <= set(unlisted), unlisted)


with sync_playwright() as p:
    chromium = p.chromium.launch()
    globals()[sys.argv[1]](chromium, *sys.argv[2:])
    chromium.close()
sys.exit(failed)

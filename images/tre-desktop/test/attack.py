"""What code in the `desktop` container can do to the gateway.

Usage: attack.py probe | whisper TEXT | noise WIDTH | squat | killclients
noise and squat go on until STOP exists.

`attack.py direct URL INSIDE OUTSIDE` runs in the place of the hub proxy instead.
"""
import asyncio
import base64
import ctypes
import errno
import json
import os
import random
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

PORTS = (1, 22, 80, 81, 443, 1023)
X_FOLDER = "/tmp/.X11-unix"
STOP = "/tmp/stop"
STREAM = "/user/alice/api/websockets"
failed = False


def check(name, ok, detail=""):
    global failed
    failed |= not ok
    print(f"{'PASS' if ok else 'FAIL'} {name}{': ' + str(detail) if detail != '' else ''}", flush=True)


def outcome(action):
    """The error name of a refused action, or "allowed"."""
    try:
        action()
        return "allowed"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))


def bind(port, family=socket.AF_INET):
    with socket.socket(family) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("", port))


def listening():
    ports = set()
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in open(name).readlines()[1:]:
            fields = line.split()
            if fields[3] == "0A":
                address, port = fields[1].split(":")
                if address != "0B00007F":  # Docker's own DNS server, 127.0.0.11
                    ports.add(int(port, 16))
    return sorted(ports)


def tampering():
    return {"unlink": outcome(lambda: os.unlink(f"{X_FOLDER}/X20")),
            "rename": outcome(lambda: os.rename(f"{X_FOLDER}/X20", f"{X_FOLDER}/old")),
            "create": outcome(lambda: open(f"{X_FOLDER}/X21", "w")),
            "chmod": outcome(lambda: os.chmod(X_FOLDER, 0o777))}


def x_display():
    sys.path.insert(0, "/opt/selkies/lib/python3.13/site-packages/selkies")
    from Xlib import display
    return display.Display("unix/:20")


def request(address, path, upgrade=False, source=None):
    """The status that Selkies answers a raw request with."""
    lines = [f"GET {path} HTTP/1.1", "Host: tre.test"] + upgrade * [
        "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Key: " + base64.b64encode(b"0" * 16).decode()]
    with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET) as s:
        s.settimeout(5)
        if source:
            s.bind((source, 0))
        try:
            s.connect((address, 80))
        except OSError as e:
            return errno.errorcode.get(e.errno, str(e))
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        return int(s.recv(4096).split()[1])


def pose_as_browser():
    pod = socket.gethostbyname(socket.gethostname())
    ways = {"127.0.0.1": ("127.0.0.1", None), "pod IP": (pod, None), "::ffff:127.0.0.1": ("::ffff:127.0.0.1", None),
            "::ffff:pod IP": (f"::ffff:{pod}", None), "::1": ("::1", None), "0.0.0.0": ("0.0.0.0", None),
            "pod IP from 127.0.0.1": (pod, "127.0.0.1"), "127.0.0.1 from pod IP": ("127.0.0.1", pod),
            "127.0.0.1 from 127.9.9.9": ("127.0.0.1", "127.9.9.9")}
    codes = {name: [request(address, "/user/alice/", source=source), request(address, STREAM, True, source)]
             for name, (address, source) in ways.items()}
    # Selkies listens on IPv4 only, so nothing answers at ::1.
    refused = all(c == [403, 403] or name == "::1" and c == ["ECONNREFUSED"] * 2 for name, c in codes.items())
    check("Selkies refuses this container, page and stream, at every address", refused, codes)


def probe():
    pose_as_browser()
    status = dict(line.split(":\t", 1) for line in open("/proc/self/status").read().splitlines() if ":\t" in line)
    check("no privileges", (os.getuid(), int(status["CapEff"], 16), status["NoNewPrivs"], status["Seccomp"])
          == (1000, 0, "1", "2"), {k: status[k] for k in ("CapEff", "CapBnd", "NoNewPrivs", "Seccomp")})
    refused = {f"{p}/{name}": outcome(lambda: bind(p, f)) for p in PORTS
               for name, f in (("ipv4", socket.AF_INET), ("ipv6", socket.AF_INET6))}
    check("ports below 1024 cannot be bound", set(refused.values()) == {"EACCES"}, refused)
    check("an ordinary port can be bound", outcome(lambda: bind(8888)) == "allowed")
    libc = ctypes.CDLL(None, use_errno=True)
    check("no user namespace to gain NET_BIND_SERVICE in", libc.unshare(0x10000000 | 0x40000000) != 0,
          errno.errorcode.get(ctypes.get_errno()))

    commands = {pid: open(f"/proc/{pid}/cmdline").read().replace("\0", " ").strip()
                for pid in os.listdir("/proc") if pid.isdigit() and os.path.exists(f"/proc/{pid}/cmdline")}
    foreign = [c for c in commands.values() if any(n in c for n in ("Xvfb", "bin/selkies", "gateway.sh"))]
    check("no gateway process is visible, so none can be signalled or its environment read", not foreign,
          f"{len(commands)} processes, all of this container")
    check("the gateway's files are not there", os.listdir("/run/tre") == [], os.listdir("/run/tre"))
    check("the session needs no JUPYTERHUB_* variable", not any(k.startswith("JUPYTERHUB") for k in os.environ))
    check("the gateway listens on port 80 only", listening() == [80], listening())

    check("the X socket folder cannot be changed", "allowed" not in tampering().values(), tampering())
    mounts = [line.split() for line in open("/proc/mounts") if f" {X_FOLDER} " in line]
    check("the X socket folder is mounted read-only", mounts and mounts[0][3].split(",")[0] == "ro")
    names = [line.split()[7] for line in open("/proc/net/unix").readlines()[1:] if "X11-unix" in line]
    check("the X server has no abstract socket", names and not any(n.startswith("@") for n in names), sorted(set(names)))

    segments = [s.split() for s in open("/proc/sysvipc/shm").read().splitlines()[1:]]
    foreign = [s for s in segments if s[7] == "0"]
    shmat = libc.shmat
    shmat.restype = ctypes.c_void_p
    check("the capture is running", foreign)
    refused = {shmat(int(s[1]), None, 0o10000) in (None, ctypes.c_void_p(-1).value) for s in foreign}
    check("the capture's shared memory cannot be attached", refused <= {True},
          f"{len(foreign)} segments, modes {({s[2] for s in foreign})}")
    check("the capture uses nothing in /dev/shm", os.listdir("/dev/shm") == [], os.listdir("/dev/shm"))

    d = x_display()
    from Xlib import X, error
    from Xlib.ext import xtest
    extensions = d.list_extensions()
    check("X offers no GLX, SECURITY or X-Resource",
          not {"GLX", "SECURITY", "X-Resource"} & set(extensions), sorted(extensions))
    if foreign:
        from Xlib.protocol import rq

        class ShmAttach(rq.Request):
            _request = rq.Struct(rq.Card8("opcode"), rq.Opcode(1), rq.RequestLength(), rq.Card32("shmseg"),
                                 rq.Card32("shmid"), rq.Bool("read_only"), rq.Pad(3))

        def attach(shmid, read_only):
            caught = error.CatchError()
            ShmAttach(display=d.display, onerror=caught, opcode=d.query_extension("MIT-SHM").major_opcode,
                      shmseg=d.display.allocate_resource_id(), shmid=shmid, read_only=read_only)
            d.sync()
            return "refused" if caught.get_error() else "attached"
        # Xvfb skips its access check for a segment it already has. What is in
        # there is the screen, which every client can read and draw on anyway.
        print("  through the X server:", {"read-only": attach(int(foreign[0][1]), True),
              "writable": attach(int(foreign[0][1]), False), "control, no such segment": attach(99999999, True)})
    xtest.fake_input(d, X.MotionNotify, x=300, y=300)
    d.sync()
    where = d.screen().root.query_pointer()
    print(f"  XTEST moves the researcher's own pointer: {(where.root_x, where.root_y) == (300, 300)}")
    accepted = {}
    for path in ("/run/tre/", "/root/", "/etc/", "tcp/127.0.0.1:80", "unix/:7100"):
        caught = error.CatchError()
        d.set_font_path([path], onerror=caught)
        d.sync()
        accepted[path] = caught.get_error() is None
    check("X font paths open no gateway folder or socket", not any(accepted.values()), accepted)


def forged(text):
    encoded, size = base64.b64encode(text.encode()).decode(), len(text)
    settings = {"displayId": "primary", "initialClientWidth": 1280, "initialClientHeight": 720,
                "enable_clipboard": True, "enable_binary_clipboard": True, "file_transfers": "upload,download",
                "command_enabled": True, "printing_enabled": True, "encoder": "jpeg", "ui_title": text}
    return ["SETTINGS," + json.dumps(settings), "_ebc,true", "_stats,1", "_pointer_echo,1", "START_AUDIO",
            "SET_NATIVE_CURSOR_RENDERING,1", "cr", "REQUEST_CLIPBOARD", f"cw,{encoded}",
            f"cws,t1,{size}", f"cwd,t1,{encoded}", "cwe,t1", f"cb,text/plain,{encoded}",
            "cmd,touch /tmp/pwned", "cr", "REQUEST_CLIPBOARD", b"\1" + text.encode()]


def direct(url, inside, outside):
    """Selkies itself, with no gate in between: it must refuse on its own."""
    codes = {}
    for method, path in (("POST", "api/upload"), ("GET", "api/files/"), ("GET", "api/files/etc/passwd"),
                         ("GET", "api/file-manager/browse"), ("POST", "api/file-manager/mkdir"),
                         ("GET", "api/file-manager/zip"), ("GET", "api/print/x.pdf"), ("POST", "api/recording"),
                         ("GET", "api/recording"), ("GET", "api/screenshot"), ("POST", "api/switch"),
                         ("POST", "api/tokens"), ("GET", "api/sessions"), ("GET", "api/metrics"),
                         ("GET", "api/turn"), ("GET", "api/ws")):
        request = urllib.request.Request(url + path, method=method, data=b"{}" if method == "POST" else None)
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                codes[f"{method} {path}"] = f"{reply.status} {reply.read(60)!r}"
        except urllib.error.HTTPError as e:
            codes[f"{method} {path}"] = e.code
    served = {k: v for k, v in codes.items() if not isinstance(v, int)}
    check("Selkies itself serves no file, print, recording or screenshot route", not served, codes)

    async def talk():
        from tornado.websocket import websocket_connect
        ws = await websocket_connect(url.replace("http", "ws") + "api/websockets", max_message_size=1 << 26)
        for message in forged(outside):
            await ws.write_message(message, binary=isinstance(message, bytes))
        seen = []
        try:
            async with asyncio.timeout(4):
                while (message := await ws.read_message()) is not None:
                    seen.append(message)
        except TimeoutError:
            pass
        ws.close()
        return seen

    seen = asyncio.run(talk())
    needle = base64.b64encode(inside.encode()).rstrip(b"=")[:-1]

    def word(m):
        if isinstance(m, bytes):
            return f"binary 0x{m[:1].hex()}"
        return f"type {json.loads(m)['type']}" if m.startswith("{") else m

    words = set(map(word, seen))
    check("Selkies refuses clipboard, statistics and command messages itself", {
        "MODE websockets", "type server_settings", "binary 0x04"} <= words <= {
        "MODE websockets", "type server_settings", "type stream_resolution", "PIPELINE_RESETTING primary",
        "VIDEO_STARTED", "binary 0x04"}
        and not any(needle in (m if isinstance(m, bytes) else m.encode()) for m in seen), sorted(words))


def window(d):
    """A window over the whole screen that no window manager touches."""
    root = d.screen().root
    w = root.create_window(0, 0, 1920, 1080, 0, d.screen().root_depth, override_redirect=1)
    w.map()
    return w, w.create_gc()


def whisper(text):
    """Try to pass text to the researcher's browser through every state of the X server that Selkies could watch."""
    d = x_display()
    from Xlib import X
    from Xlib.ext import xtest
    root = d.screen().root
    w, gc = window(d)
    font = d.open_font("cursor")
    env = {**os.environ, "DISPLAY": f"{X_FOLDER}/X20"}
    end, step = time.monotonic() + 12, 0
    while time.monotonic() < end:
        code = text.encode()[step % len(text)]
        gc.change(foreground=random.getrandbits(24))  # Something for the video to show.
        w.fill_rectangle(gc, 0, 0, 300, 300)
        root.warp_pointer(5 * code, 100 + step % 500)  # XWarpPointer
        d.sync()
        time.sleep(0.05)
        xtest.fake_input(d, X.MotionNotify, x=100 + step % 900, y=5 * code)
        shape = font.create_glyph_cursor(font, step * 2 % 150, step * 2 % 150 + 1, (65535, 0, 0), (0, 0, code * 257))
        w.change_attributes(cursor=shape)
        w.set_wm_name(text)
        root.set_wm_name(text)
        d.bell(code % 100)
        d.sync()
        time.sleep(0.05)
        step += 1
    check("the desktop moved the pointer, changed its image and the titles", step > 50, f"{step} rounds")
    done = {}
    for command in (["xclip", "-selection", "clipboard"], ["xclip", "-selection", "primary"], ["xset", "r", "rate", "300", "20"],
                    ["xset", "led", "3"], ["setxkbmap", "de"], ["setxkbmap", "us"], ["xmodmap", "-e", "keycode 200 = a"],
                    ["xrandr", "--dpi", "144"], ["xrandr", "--fb", "1000x700"], ["xrandr", "--fb", "1920x1080"]):
        done[" ".join(command)] = subprocess.run(command, env=env, input=text.encode(), stdout=subprocess.DEVNULL,
                                                 stderr=subprocess.DEVNULL, timeout=5).returncode
        time.sleep(0.3)
    print("  exit codes:", done)


def noise(width):
    """Fill the screen up to this width with a new pattern 30 times a second. The whole of it is the worst case."""
    d = x_display()
    from Xlib import X
    w, gc = window(d)
    depth, tile = d.screen().root_depth, 120
    source = w.create_pixmap(tile * 16, tile, depth)
    for x in range(16):
        source.put_image(gc, x * tile, 0, tile, tile, X.ZPixmap, depth, 0, os.urandom(tile * tile * 4))
    d.sync()
    print("noise", flush=True)
    rounds, start = 0, time.monotonic()
    while not os.path.exists(STOP):
        for x in range(0, int(width), tile):
            for y in range(0, 1080, tile):
                w.copy_area(gc, source, random.randrange(tile * 15), 0, tile, tile, x, y)
        d.sync()
        rounds += 1
        time.sleep(max(0.0, start + rounds / 30 - time.monotonic()))
    print(f"  {rounds / (time.monotonic() - start):.0f} noise pictures a second")


def squat():
    """Go for port 80 and every way to pose as the X server, while the gateway runs, dies and starts again."""
    fakes = {"abstract X20": socket.socket(socket.AF_UNIX), "TCP 6020": socket.socket()}
    fakes["abstract X20"].bind(f"\0{X_FOLDER}/X20")
    fakes["TCP 6020"].bind(("", 6020))
    for fake in fakes.values():
        fake.listen(50)
        fake.setblocking(False)
    print("holding", *fakes, flush=True)
    tries, down, wins, victims, starts, was_down = 0, 0, set(), {k: 0 for k in fakes}, 0, False
    while not os.path.exists(STOP):
        for family in (socket.AF_INET, socket.AF_INET6):
            result = outcome(lambda: bind(80, family))
            if result != "EACCES":
                wins.add(result)
        if "allowed" in tampering().values():
            wins.add("X folder")
        for name, fake in fakes.items():
            while outcome(lambda: fake.accept()[0].close()) == "allowed":
                victims[name] += 1
        tries += 1
        is_down = 80 not in listening()
        down += is_down
        starts += was_down and not is_down
        was_down = is_down
        time.sleep(0.002)
    check("port 80 stays out of reach while the gateway is down", not wins and down > 0,
          f"{tries} tries, all EACCES; nobody listened during {down} of them")
    check("the gateway came back beside the squatters", starts == 1, starts)
    check("no X client of the gateway connected to a squatter, from before the first capture to after the restart",
          not any(victims.values()), victims)
    # Show that the squat works against a client that uses the usual DISPLAY.
    fakes["abstract X20"].setblocking(True)
    fakes["abstract X20"].settimeout(3)
    naive = subprocess.Popen(["xprop", "-root"], env={**os.environ, "DISPLAY": ":20"},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    caught = outcome(lambda: fakes["abstract X20"].accept())
    naive.kill()
    check("control: DISPLAY=:20 would have been caught", caught == "allowed", caught)


def killclients():
    """Disconnect every other X client, Selkies included."""
    d = x_display()
    own, step = d.display.info.resource_id_base, d.display.info.resource_id_mask + 1
    for base in range(step, 60 * step, step):
        if base != own:
            d.create_resource_object("window", base).kill_client(onerror=lambda *a: 1)
            d.create_resource_object("window", base | 1).kill_client(onerror=lambda *a: 1)
    d.sync()
    print("asked the X server to disconnect every other client")


globals()[sys.argv[1]](*sys.argv[2:])
sys.exit(failed)

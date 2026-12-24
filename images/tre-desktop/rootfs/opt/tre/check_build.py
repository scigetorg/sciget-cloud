"""Build step: the patched Selkies takes its settings and keeps to its X server.

- selkies.env covers every setting, each took effect, and Selkies locks each
  one it can lock.
- No X client of the gateway takes a socket that the desktop could hold.
"""
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).parent
# Page preferences that change nothing on the server, so the browser may set them.
CLIENT_CHOICE = {"keyboard_shortcuts", "raw_pointer_motion", "mac_cmd_as_ctrl"}


def check_settings():
    with open(HERE / "selkies.env") as f:
        lines = [line.rstrip("\n") for line in f if line.strip() and not line.startswith("#")]
    wanted = dict(line.split("=", 1) for line in lines)
    for name in [n for n in os.environ if n.startswith("SELKIES_")]:
        del os.environ[name]
    os.environ.update(wanted)

    from selkies.settings import SETTING_DEFINITIONS, sanitize_client_setting, settings

    log = logging.getLogger("locks")
    log.disabled = True

    problems = []
    known = {f"SELKIES_{d['name'].upper()}": d for d in SETTING_DEFINITIONS}
    if len(lines) != len(wanted):
        problems.append("a setting is listed twice")
    problems += [f"{name} is not listed" for name in known.keys() - wanted.keys()]
    problems += [f"{name} does not exist" for name in wanted.keys() - known.keys()]
    for name in known.keys() & wanted.keys():
        definition, text = known[name], wanted[name]
        value, kind = getattr(settings, definition["name"]), definition["type"]
        if kind == "bool":
            on, locked = text.split("|")[0] == "true", text.endswith("|locked")
            ok = value == (on, locked) and (locked or definition["name"] in CLIENT_CHOICE)
        elif kind == "range":
            ok = "-".join(str(int(v)) for v in value) == text and value[0] == value[1]
        elif kind == "list":
            ok = value == [] and text == "none"
        elif kind == "enum":
            # Selkies keeps the whole menu of a numeric enum; the only one is the bitrate of audio, which is off.
            ok = value == text.split(",")[0] and (
                definition["meta"]["allowed"] == text.split(",") or definition["name"] == "audio_bitrate")
        elif kind in ("int", "float"):
            ok = value == float(text)
        else:
            ok = value == text
        if not ok:
            problems.append(f"{name}={text} became {value!r}")
        # Selkies has no lock for numbers and texts. seal.py passes on no setting at all.
        other = {"bool": lambda: not value[0], "range": lambda: value[1] * 2 + 1, "enum": lambda: "other"}.get(kind)
        if other and definition["name"] not in CLIENT_CHOICE:
            fixed = value[0] if kind in ("bool", "range") else value
            if sanitize_client_setting(definition["name"], other(), settings, log) != fixed:
                problems.append(f"{name} can be changed by the browser")
    from selkies import seal
    if seal.BITS_PER_SECOND != settings.video_bitrate[1] * 1000:
        problems.append(f"SELKIES_VIDEO_BITRATE is not the {seal.BITS_PER_SECOND} bit/s of seal.py")
    if problems:
        sys.exit("selkies.env:\n  " + "\n  ".join(sorted(problems)))
    print(f"selkies.env fixes all {len(wanted)} settings")


CAPTURE = """
import pixelflux, time
settings, frames = pixelflux.CaptureSettings(), []
settings.capture_width, settings.capture_height, settings.target_fps = 640, 480, 10
capture = pixelflux.ScreenCapture()
capture.start_capture(lambda frame: frames.append(1), settings)
time.sleep(1.5)
capture.stop_capture()
print("connected" if frames else "no frames")
"""
XLIB = "from selkies.Xlib import display; display.Display(); print('connected')"
XCB = "import subprocess, sys; sys.exit(subprocess.run(['xprop', '-root']).returncode)"


def check_x_clients():
    """Runs each X library of the gateway while others hold every name it could try but the socket file."""
    path, hits = "/tmp/.X11-unix/X20", []

    def hold(family, address):
        s = socket.socket(family)
        s.bind(address)
        s.listen()

        def take():
            while True:
                s.accept()[0].close()
                hits.append(address)
        threading.Thread(target=take, daemon=True).start()

    def run(code, display):
        hits.clear()
        done = subprocess.run([sys.executable, "-c", code], env={**os.environ, "DISPLAY": display},
                              capture_output=True, text=True, timeout=20)
        time.sleep(0.1)
        return "connected" in done.stdout, list(hits)

    for address in (f"\0{path}", f"\0{path}\0"):
        hold(socket.AF_UNIX, address)
    hold(socket.AF_INET, ("", 6020))
    server = subprocess.Popen(["Xvfb", ":20", "-screen", "0", "640x480x24", "-nolisten", "tcp", "-nolisten", "local"],
                              stderr=subprocess.DEVNULL)
    try:
        while subprocess.run(["xprop", "-root"], env={**os.environ, "DISPLAY": path}, capture_output=True).returncode:
            time.sleep(0.1)
        clients = {"pixelflux": CAPTURE, "Selkies' Xlib": XLIB}
        for name, code in clients.items():
            if (got := run(code, "unix/:20")) != (True, []):
                sys.exit(f"{name}: connected, squatters reached = {got}")
        if not run(XCB, "unix/:20")[1]:
            sys.exit("the squatters caught nothing, not even libxcb: this check checks nothing")
        os.rename(path, path + ".gone")
        for name, code in clients.items():
            if (got := run(code, "unix/:20")) != (False, []):
                sys.exit(f"{name} without a socket file: connected, squatters reached = {got}")
    finally:
        server.kill()
        server.wait()
        for name in (path, path + ".gone", "/tmp/.X20-lock"):
            Path(name).unlink(missing_ok=True)
    print("pixelflux and Selkies' Xlib use the socket file only; libxcb, as a control, was caught")


sys.argv = ["selkies"]
check_settings()
check_x_clients()

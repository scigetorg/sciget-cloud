"""Build step: install seal.py into Selkies. Usage: patch_selkies.py [--write]

- Selkies, aiohttp and pixelflux are, file for file, the ones that were
  reviewed against seal.py: reviewed.sha256 has their hashes. After a review of
  other versions, --write notes the new hashes and patches nothing.
- The stream's WebSocket becomes seal.Socket, and seal.only_the_browser stands
  in front of every HTTP route. Selkies serves at its root; the seal takes the
  session's prefix off, since aiohttp does not find routes under every name.
- No CPU, memory and encoder sampling while the statistics panel is off.
- Selkies' own Xlib tries the abstract socket name when the X server's socket
  file is missing, as during a restart. Any process in the pod can claim it.
"""
import hashlib
import shutil
import sys
from importlib.util import find_spec
from pathlib import Path

HERE = Path(__file__).parent
REVIEWED = HERE / "reviewed.sha256"

REPLACEMENTS = (
    ("websockets_mode.py", "from .settings import settings, CODEC_LABELS,",
     "from . import seal\nfrom .settings import settings, CODEC_LABELS,"),
    ("websockets_mode.py", "        ws = web.WebSocketResponse(compress=False,",
     "        ws = seal.Socket(compress=False,"),
    ("websockets_mode.py", "            if self._resource_monitor is None:\n",
     "            if self._resource_monitor is None and settings.ui_sidebar_show_stats[0]:\n"),
    ("stream_server.py", "        self.app = web.Application(middlewares=[self._auth_middleware])",
     """        from . import seal
        from .settings import WS_MAX_MESSAGE_BYTES, build_client_settings_payload
        seal.fix_server_settings(
            build_client_settings_payload() | {'ws_max_message_bytes': {"value": WS_MAX_MESSAGE_BYTES}})
        self.app = seal.application(self._auth_middleware)"""),
    ("Xlib/support/unix_connect.py", """            if not os.path.exists(address):
                # Use abstract address.
                address = '\\0' + address
""", ""),
)


def hashes(site):
    """One line for each file, or folder, at the top of a package, over names and contents."""
    lines = []
    for package in ("selkies", "aiohttp", "pixelflux.libs", "."):
        for entry in sorted((site / package).glob("pixelflux.*.so" if package == "." else "*")):
            files = [entry] if entry.is_file() else sorted(f for f in entry.rglob("*") if f.is_file())
            files = [f for f in files if "__pycache__" not in f.parts]
            if files:
                digests = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(site)}\n" for f in files)
                lines.append(f"{hashlib.sha256(digests.encode()).hexdigest()}  {entry.relative_to(site)}")
    return lines


package = Path(find_spec("selkies").origin).parent
found = hashes(package.parent)
if sys.argv[1:] == ["--write"]:
    REVIEWED.write_text("\n".join(found) + "\n")
    sys.exit()
if changed := set(found) ^ set(REVIEWED.read_text().splitlines()):
    sys.exit("not the reviewed files:\n  " + "\n  ".join(sorted({line.split("  ")[1] for line in changed})))
print(f"Selkies, aiohttp and pixelflux are the reviewed ones, all {len(found)} files and folders")
shutil.copy(HERE / "seal.py", package)
for name, old, new in REPLACEMENTS:
    path = package / name
    text = path.read_text()
    if text.count(old) != 1:
        sys.exit(f"{path} changed upstream; review patch_selkies.py")
    path.write_text(text.replace(old, new))

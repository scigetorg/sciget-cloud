#!/usr/bin/env python3
"""Exercise Bubblewrap and Glycin as UID 1000 under enforced notebook AppArmor.

Run with the notebook image's /usr/bin/python3, which provides PyGObject.
"""

import argparse
import os
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-denied", action="store_true")
    parser.add_argument("--profile", choices=["notebook", "singleuser"], default="notebook")
    parser.add_argument("--allow-complain", action="store_true",
                        help="Explicitly permit a branch that deliberately uses complain mode")
    args = parser.parse_args()
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(1000)
        os.setuid(1000)
    if os.geteuid() != 1000:
        raise SystemExit("Run as notebook UID 1000 or root.")
    with open("/proc/self/attr/current") as current:
        profile = current.read().strip()
    print(f"AppArmor: {profile}; UID: {os.geteuid()}", flush=True)
    accepted = [f"{args.profile} (enforce)"]
    if args.allow_complain:
        accepted.append(f"{args.profile} (complain)")
    if profile not in accepted:
        raise SystemExit(f"Expected one of {accepted}.")

    result = subprocess.run(
        ["bwrap", "--unshare-all", "--ro-bind", "/", "/", "/bin/true"],
        capture_output=True, text=True, timeout=15,
    )
    if args.expect_denied:
        if result.returncode == 0 or "pivot_root: Permission denied" not in result.stderr:
            raise SystemExit(f"Expected pivot_root denial: {result.stderr}")
        print("PASS: reproduced Bubblewrap pivot_root denial", flush=True)
    elif result.returncode:
        raise SystemExit(f"FAIL: Bubblewrap: {result.stderr}")
    else:
        print("PASS: Bubblewrap sandbox", flush=True)

    import gi
    gi.require_version("GdkPixbuf", "2.0")
    from gi.repository import GdkPixbuf, GLib

    # A temporary HOME isolates this check from saved desktop settings/caches.
    with tempfile.TemporaryDirectory(prefix="neurocloud-glycin-") as home:
        os.environ["HOME"] = home
        os.environ["XDG_CACHE_HOME"] = os.path.join(home, ".cache")
        icon = "/usr/share/icons/Adwaita/scalable/status/image-missing.svg"
        try:
            pixbuf = GdkPixbuf.Pixbuf.new_from_file(icon)
        except GLib.Error as exc:
            if not args.expect_denied or "bwrap" not in str(exc):
                raise
            print("PASS: reproduced Glycin sandbox failure with temporary HOME")
        else:
            if args.expect_denied:
                raise SystemExit("Expected Glycin sandbox failure.")
            if pixbuf.get_width() <= 0 or pixbuf.get_height() <= 0:
                raise SystemExit("Invalid icon dimensions.")
            print(f"PASS: Glycin SVG icon {pixbuf.get_width()}x{pixbuf.get_height()}")


if __name__ == "__main__":
    main()

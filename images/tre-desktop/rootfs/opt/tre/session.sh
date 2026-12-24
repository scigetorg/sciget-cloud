#!/bin/bash
# The untrusted half of a TRE session pod, and its main container: D-Bus, IceWM
# and a terminal, as X clients of the gateway's display. Runs as UID 1000 with
# no capabilities. All researcher code runs under this script.
set -uo pipefail

# The path form of DISPLAY. With ":20", libxcb tries the abstract socket name
# first, which any process in the pod can claim.
export DISPLAY=/tmp/.X11-unix/X20
export XDG_RUNTIME_DIR="/tmp/runtime-$(id -u)"
mkdir -p -m 700 "${XDG_RUNTIME_DIR}"
cd "${HOME}" || exit 1
# A new workspace volume hides the home folder of the image.
[ -e .bashrc ] || cp /etc/skel/.bashrc .bashrc

if [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
    exec dbus-run-session -- "$0"
fi

terminal_when_managed() {
    until xprop -root _NET_SUPPORTING_WM_CHECK 2>/dev/null | grep -q 'window id'; do sleep 0.2; done
    exec xfce4-terminal --disable-server
}

# IceWM exits when it crashes and when the gateway restarts with a new X
# server. A new server has no windows, so it also gets a new terminal.
served=
while true; do
    until xrdb -query >/dev/null 2>&1; do sleep 0.5; done
    server="$(stat -c %i:%Z "${DISPLAY}")"
    if [ "${server}" != "${served}" ]; then
        served="${server}"
        terminal_when_managed &
    fi
    icewm-session --nobg
    echo "[desktop] window manager exited; restarting it" >&2
    sleep 1
done

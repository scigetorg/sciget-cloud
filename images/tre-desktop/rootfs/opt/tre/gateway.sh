#!/bin/bash
# The trusted half of a TRE session pod: the X server and Selkies. It holds no
# secret. Runs as UID 0 with only NET_BIND_SERVICE and a read-only root
# filesystem, and writes to /run/tre, /tmp and /tmp/.X11-unix.
#
# Exits with status 1 as soon as either process dies, for the kubelet to
# restart it. Ready when TCP port 80 accepts.
set -euo pipefail
umask 077

if [[ ! "${TRE_BASE_URL:-}" =~ ^/([A-Za-z0-9._~@%+-]+/)*$ ]]; then
    echo "[gateway] TRE_BASE_URL must be a path that starts and ends with '/', such as /user/alice/" >&2
    exit 1
fi

run=/run/tre
x_folder=/tmp/.X11-unix
x_socket="${x_folder}/X20"
clean=(env -i LANG=C.UTF-8 HOME="${run}/home" XDG_RUNTIME_DIR="${run}/xdg")

mkdir -p "${run}/home" "${run}/xdg"
chmod 700 "${run}"
# Only the gateway may create or replace a socket here. An emptyDir starts out
# writable for everyone.
chmod 755 "${x_folder}"
rm -f "${x_socket}" /tmp/.X20-lock

trap 'trap "" TERM; kill 0; exit 143' TERM INT

# "-nolisten local" leaves out the abstract socket, which any process in the
# pod could claim instead, so the socket file is the only way in. The screen
# size caps the resolution. The extensions switched off are server code that
# neither Selkies nor the desktop needs; README.md lists what stays on. RECORD
# stays because Xvfb drops XTEST, which carries all input, along with it.
off=()
for extension in GLX SECURITY X-Resource COMPOSITE DOUBLE-BUFFER \
    MIT-SCREEN-SAVER DPMS XVideo XVideo-MotionCompensation SELinux; do
    off+=(-extension "${extension}")
done
"${clean[@]}" PATH=/usr/bin:/bin /usr/bin/Xvfb :20 -screen 0 1920x1080x24 \
    -nolisten tcp -nolisten local -iglx -noreset -s 0 "${off[@]}" &
xvfb=$!
until "${clean[@]}" DISPLAY="${x_socket}" /usr/bin/xrdb -query >/dev/null 2>&1; do
    kill -0 "${xvfb}" 2>/dev/null || { echo "[gateway] Xvfb did not start" >&2; exit 1; }
    sleep 0.05
done
# Xvfb opens the folder to everyone when it starts.
chmod 755 "${x_folder}"

# "unix/:20" is the display form that keeps Selkies on the socket file: ":20"
# falls back to TCP port 6020, which the desktop could be listening on. With
# only its own programs on PATH, Selkies cannot start xclip, xrdb or a shell
# tool whose libxcb would look for the abstract socket.
mapfile -t settings < <(grep -v -e '^#' -e '^$' /opt/tre/selkies.env)
"${clean[@]}" "${settings[@]}" PATH=/opt/selkies/bin DISPLAY=unix/:20 \
    TRE_BASE_URL="${TRE_BASE_URL}" /opt/selkies/bin/selkies &

wait -n || true
echo "[gateway] Xvfb or Selkies exited; stopping" >&2
trap "" TERM
kill 0
exit 1

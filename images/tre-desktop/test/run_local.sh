#!/bin/bash
# Proves the TRE session image and gate together, on Docker alone:
#
#   browser -> TLS -> gate -> JupyterHub (proxy) -> gateway:80, with desktop beside it
#
# Usage: run_local.sh [OUTPUT_FOLDER]. Set IMAGE to test an image that is
# already built. Prints PASS or FAIL per check and leaves desktop.png and the
# container logs in the output folder. Exits 1 after any FAIL line, when a part
# ends with an error, and when a part passed no check at all.
#
# The checks come in parts. Each has containers of its own, so that they can
# run at the same time. PART=access, seal, restart or control runs only that
# one. "control" takes the seal out and expects the tests to see the leaks.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "${here}/../../.." && pwd)"
out="${1:-$(mktemp -d -t tre-desktop.XXXXXX)}"
hub_image=quay.io/jupyterhub/jupyterhub:5.5.5@sha256:9c8a3378d87bbd8485857500117c591e688b3fb35bc219709ed148346b9cfa5c
gate_image=quay.io/jupyterhub/k8s-hub:4.4.5@sha256:6ce210488f5598e2dd5130d82e84d9f74b72538b66895861240bd84926ec50bd
browser_image=tre-desktop-browser:test
id="tre-test-$$"
status=0
inside=CLIPBOARD-FROM-INSIDE-7f3a9c
outside=CLIPBOARD-FROM-OUTSIDE-51be02
whispered=WHISPER-4d1f66

if [ -z "${IMAGE:-}" ]; then
    IMAGE=tre-desktop:test
    docker build -q -t "${IMAGE}" "${here}/.." >/dev/null || exit 1
fi
# The script calls itself once for each part, with the name in RUN_PART.
if [ -z "${RUN_PART:-}" ]; then
    parts="${PART:-access seal restart control}"
    docker build -q -t "${browser_image}" -f "${here}/browser.Dockerfile" "${here}" >/dev/null || exit 1
    export IMAGE
    declare -A pids
    for part in ${parts}; do
        mkdir -p "${out}/${part}"
        RUN_PART="${part}" "$0" "${out}/${part}" >"${out}/${part}/result.txt" 2>&1 &
        pids[${part}]=$!
    done
    passed=0 failed=0
    for part in ${parts}; do
        wait "${pids[${part}]}"
        ended=$?
        cat "${out}/${part}/result.txt"
        # The lines count by themselves, in case a status got lost on the way.
        passes="$(grep -c '^PASS' "${out}/${part}/result.txt")"
        fails="$(grep -c '^FAIL' "${out}/${part}/result.txt")"
        if [ "${ended}" != 0 ] || [ "${passes}" = 0 ] || [ "${fails}" != 0 ]; then
            status=1
            echo "The part ${part} failed: ${passes} PASS, ${fails} FAIL, exit status ${ended}"
        fi
        passed=$((passed + passes)) failed=$((failed + fails))
    done
    printf '\n%s %s PASS, %s FAIL.\nOutput: %s\n' \
        "$([ "${status}" = 0 ] && echo "All checks passed." || echo "SOME CHECKS FAILED.")" "${passed}" "${failed}" "${out}"
    exit "${status}"
fi
case "${RUN_PART}" in
    access | seal | restart | control) ;;
    *) echo "FAIL there is no part ${RUN_PART}"; exit 1 ;;
esac

cleanup() {
    for name in pod gateway desktop hub gate tls stub browser; do
        docker logs "${id}-${name}" >"${out}/${name}.log" 2>&1
        docker rm -f "${id}-${name}" >/dev/null 2>&1
    done
    docker volume rm "${id}-x11" "${id}-home" >/dev/null 2>&1
    docker network rm "${id}-front" "${id}-back" >/dev/null 2>&1
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=tre.test \
    -keyout "${out}/key.pem" -out "${out}/cert.pem" 2>/dev/null
# One part has an owner whose name has an escape in its URL.
owner=alice base=/user/alice/
[ "${RUN_PART}" != restart ] || owner=a+b@example.org base=/user/a%2Bb@example.org/
# The gate as it is, except that it checks open streams every 5 s, not every 50.
sed 's/^RECHECK_SECONDS = 50$/RECHECK_SECONDS = 5/' "${repo}/charts/tre/files/tre_gate.py" >"${out}/tre_gate.py"
grep -q '^RECHECK_SECONDS = 5$' "${out}/tre_gate.py" || { echo "FAIL tre_gate.py has no RECHECK_SECONDS"; exit 1; }
chmod 0644 "${out}/tre_gate.py"
# The gateway's root cannot read a file that is closed to others.
install -m 0644 "${here}/unsealed.py" "${out}/unsealed.py"
unsealed=()
[ "${RUN_PART}" != control ] || unsealed=(
    -v "${out}/unsealed.py:/opt/selkies/lib/python3.13/site-packages/selkies/seal.py:ro")

section() { printf '\n== %s\n' "$*"; }
result() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; status=1; fi; }
# These two return the failure. Setting the status here would be lost in the
# background, so each caller has to: "|| status=1", for a job after its wait.
browser() { docker exec "${id}-browser" python3 /test/browser.py "$@"; }
attack() { docker exec -i "${id}-desktop" /opt/conda/bin/python3 - "$@" <"${here}/attack.py"; }
in_desktop() { docker exec -e DISPLAY=/tmp/.X11-unix/X20 "${id}-desktop" "$@"; }
# Runs a browser command beside the desktop's attacks: returns once it watches.
watch() {
    browser "$@" >"${out}/watch.txt" 2>&1 &
    watcher=$!
    says "${watcher}" watching "${out}/watch.txt"
    result $? "the browser watches before the desktop starts"
}
# says PID WORD FILE: waits at most 30 s until the job has written a line with this word.
says() {
    for _ in $(seq 1 150); do
        grep -q "^$2" "$3" && return 0
        kill -0 "$1" 2>/dev/null || break
        sleep 0.2
    done
    grep -q "^$2" "$3"
}
watched() {
    docker exec "${id}-browser" touch /tmp/stop
    wait "${watcher}" || status=1
    grep -E 'PASS|FAIL' "${out}/watch.txt" || { cat "${out}/watch.txt"; status=1; }
}
wait_ready() {
    for _ in $(seq 1 150); do
        docker exec "${id}-pod" bash -c ': </dev/tcp/127.0.0.1/80' 2>/dev/null && return 0
        sleep 0.2
    done
    echo "FAIL the gateway did not become ready"; exit 1
}

# The browser is only on the front network, as the network policy has it.
docker network create --internal "${id}-front" >/dev/null
docker network create --internal "${id}-back" >/dev/null
docker volume create "${id}-x11" >/dev/null
docker volume create "${id}-home" >/dev/null
# An emptyDir starts out world-writable, a workspace volume empty.
docker run --rm --user 0 --entrypoint bash -v "${id}-x11:/x" -v "${id}-home:/h" "${IMAGE}" \
    -c 'chmod 777 /x && rm -rf /h/..?* /h/.[!.]* /h/* && chown 1000:100 /h'

# Like the pause container of a pod: holds the network and IPC namespaces, so
# both stay while the gateway restarts. A pod's containers share IPC as well.
docker run -d --name "${id}-pod" --network "${id}-back" --network-alias tre-pod --ipc shareable \
    --sysctl net.ipv4.ip_unprivileged_port_start=1024 --user 65534 --cap-drop ALL \
    "${IMAGE}" sleep infinity >/dev/null
docker run -d --name "${id}-gateway" --network "container:${id}-pod" --ipc "container:${id}-pod" \
    --user 0 --cap-drop ALL --cap-add NET_BIND_SERVICE --read-only --security-opt no-new-privileges \
    --tmpfs /run/tre --tmpfs /tmp -v "${id}-x11:/tmp/.X11-unix" "${unsealed[@]}" \
    -e "TRE_BASE_URL=${base}" -e SELKIES_ENABLE_CLIPBOARD=true -e SELKIES_FILE_TRANSFERS=upload,download \
    "${IMAGE}" /opt/tre/gateway.sh >/dev/null
wait_ready
docker run -d --name "${id}-desktop" --network "container:${id}-pod" --ipc "container:${id}-pod" \
    --user 1000 --cap-drop ALL --security-opt no-new-privileges \
    -v "${id}-x11:/tmp/.X11-unix:ro" -v "${id}-home:/home/jovyan" \
    "${IMAGE}" /opt/tre/session.sh >/dev/null

docker run -d --name "${id}-stub" --network "${id}-back" --network-alias stub --user 0 \
    -v "${here}/stub.py:/stub.py:ro" "${gate_image}" python3 /stub.py >/dev/null
docker run -d --name "${id}-hub" --network "${id}-back" --network-alias hub \
    -e "OWNER=${owner}" -v "${here}/jupyterhub_config.py:/config.py:ro" "${hub_image}" jupyterhub -f /config.py >/dev/null
docker create --name "${id}-gate" --network "${id}-back" \
    -e TRE_GATE_ORIGIN=https://tre.test -e TRE_GATE_UPSTREAM=http://hub:8000 -e JUPYTERHUB_API_TOKEN=local-test-only \
    -e JUPYTERHUB_API_URL=http://hub:8081/hub/api -e JUPYTERHUB_CLIENT_ID=service-tre-gate \
    -e JUPYTERHUB_SERVICE_PREFIX=/services/tre-gate/ \
    -e JUPYTERHUB_OAUTH_CALLBACK_URL=/services/tre-gate/oauth_callback \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "${out}/tre_gate.py:/tre_gate.py:ro" "${gate_image}" python3 /tre_gate.py >/dev/null
docker network connect --alias tre.test "${id}-front" "${id}-gate"
docker start "${id}-gate" >/dev/null
docker run -d --name "${id}-tls" --network "container:${id}-gate" --user "$(id -u)" \
    -v "${here}/tls.py:/tls.py:ro" -v "${out}/cert.pem:/tls/cert.pem:ro" -v "${out}/key.pem:/tls/key.pem:ro" \
    "${gate_image}" python3 /tls.py >/dev/null
docker run -d --name "${id}-browser" -e "OWNER=${owner}" --network "${id}-front" --init --shm-size 512m \
    -v "${here}/browser.py:/test/browser.py:ro" -v "${here}/../rootfs/opt/tre/selkies.env:/test/selkies.env:ro" \
    "${browser_image}" sleep infinity >/dev/null
for _ in $(seq 1 100); do
    docker exec "${id}-browser" curl -skf -o /dev/null https://tre.test/hub/login && break
    sleep 0.2
done

access() {
    section "a. The owner gets the desktop through the gate"
    browser view /tmp/desktop.png || status=1
    docker cp -q "${id}-browser:/tmp/desktop.png" "${out}/desktop.png"
    browser tabs || status=1
    # Little noise, for the frame rate, then a screen full of it, for the bit rate.
    for noise in "120 20" "1920 5"; do
        attack noise "${noise% *}" &
        noisy=$!
        browser limits "${noise#* }" || status=1
        docker exec "${id}-desktop" touch /tmp/stop
        wait "${noisy}"
        result $? "the noise lasted until the measurement had ended"
        docker exec "${id}-desktop" rm /tmp/stop
    done

    section "b. Nobody else does"
    browser refusals || status=1

    section "Logout"
    browser logout || status=1

    section "f. Tools"
    docker exec "${id}-desktop" psql --version
    result $? "psql runs in the desktop"
}

seal() {
    section "c. What the desktop container can reach, and what it can tell a browser that watches meanwhile"
    watch watch "${whispered}"
    attack probe || status=1
    attack whisper "${whispered}" || status=1
    watched

    section "d. No clipboard, in either direction"
    for selection in clipboard primary; do
        echo -n "${inside}" | docker exec -i -e DISPLAY=/tmp/.X11-unix/X20 "${id}-desktop" xclip -selection "${selection}"
    done
    [ "$(in_desktop xclip -o -selection clipboard)" = "${inside}" ]
    result $? "the text is on the X clipboard"
    browser clipboard "${inside}" "${outside}" || status=1
    unchanged "clipboard messages from the browser are not applied"

    section "e. No files, no commands, no way to switch them on"
    browser files || status=1
    docker logs "${id}-gateway" 2>&1 | grep -o 'refused settings from the browser: .*' | cut -d: -f2 | tr ' ' '\n' \
        >"${out}/refused.txt"
    docker exec "${id}-browser" cat /tmp/forged.txt >"${out}/forged.txt"
    sent="$(wc -l <"${out}/forged.txt")"
    missing="$(grep -vxF -f "${out}/refused.txt" "${out}/forged.txt" | tr '\n' ' ')"
    [ "${sent}" -gt 160 ] && [ -z "${missing}" ]
    result $? "the gateway read each of ${sent} forged settings and refused it; not refused: ${missing:-none}"
    docker exec -i "${id}-stub" python3 - direct http://tre-pod/user/alice/ "${inside}" "${outside}" \
        <"${here}/attack.py" || status=1
    unchanged "nor does Selkies apply one from a client without the gate"
    docker exec "${id}-gateway" bash -c '! [ -e /tmp/pwned ]'
    result $? "the cmd message ran nothing in the gateway"
}

control() {
    section "Control. The same browser and desktop, without the seal"
    watch watch "${whispered}" unsealed
    attack whisper "${whispered}" || status=1
    watched
}

unchanged() {
    got="$(in_desktop xclip -o -selection clipboard)"
    [ "${got}" = "${inside}" ]
    result $? "$1: the X clipboard still holds ${got}"
}

restart() {
    section "c, continued. Squatters, from before the first capture to after a restart of the gateway"
    attack squat >"${out}/squat.txt" &
    squatter=$!
    says "${squatter}" holding "${out}/squat.txt"
    result $? "the squatters hold their sockets"
    still_works first-capture
    docker exec "${id}-gateway" bash -c 'kill -9 $(pgrep -f /opt/selkies/bin/selkies)'
    code="$(timeout 20 docker wait "${id}-gateway")"
    [ "${code:-0}" != 0 ]
    result $? "killing Selkies ends the gateway with status ${code:-(none, it still runs)}"
    sleep 1
    docker start "${id}-gateway" >/dev/null
    wait_ready
    still_works after-restart
    docker exec "${id}-desktop" touch /tmp/stop
    wait "${squatter}" || status=1
    cat "${out}/squat.txt"

    section "Attack: disconnect Selkies from the X server"
    attack killclients || status=1
    sleep 3
    docker inspect --format 'gateway: {{.State.Status}}, exit code {{.State.ExitCode}}' "${id}-gateway"
    [ "$(docker inspect --format '{{.State.Running}}' "${id}-gateway")" = true ] || docker start "${id}-gateway" >/dev/null
    wait_ready
    # The terminal was a client too.
    docker exec -d -e DISPLAY=/tmp/.X11-unix/X20 "${id}-desktop" dbus-run-session -- xfce4-terminal --disable-server
    sleep 2
    still_works after-disconnect
}

still_works() {
    browser view "/tmp/$1.png" >"${out}/$1.txt" || status=1
    grep -E 'FAIL|video streams|owner gets|each kind|typed' "${out}/$1.txt" || { cat "${out}/$1.txt"; status=1; }
    docker cp -q "${id}-browser:/tmp/$1.png" "${out}/$1.png"
}

browser login >"${out}/login.txt" || status=1
if [ "${RUN_PART}" = access ] || [ "${status}" != 0 ]; then cat "${out}/login.txt"; fi
"${RUN_PART}"
exit "${status}"

# TRE desktop image

Session image of the trusted research environment. One image, two containers in
one pod:

| Container | Command | Trusted | Runs |
| --- | --- | --- | --- |
| `gateway` | `/opt/tre/gateway.sh` | yes | X server (Xvfb) and Selkies, which streams the screen |
| `desktop` | `/opt/tre/session.sh` | no | D-Bus, IceWM, a terminal, and all researcher code |

Only `gateway` talks to the browser. It sends video and takes keyboard and
mouse input. It holds no secret and does **no authentication**: `tre_gate.py`
(`charts/tre/files/`) does, in front of the hub proxy.

**The gateway image is trusted content in the hub's origin.** The page it
serves runs at the same origin as `/hub/`. The gate's Content-Security-Policy
blocks requests from the page to the hub, but it does not isolate the two: a
page can always open another page of its own origin. `desktop` cannot change
what the gateway serves. The gate limits a session's answers to the content
types of the Selkies page.

## What the chart must provide

### Pod

- Sysctl `net.ipv4.ip_unprivileged_port_start=1024`. Without it, `desktop` can
  claim port 80 while the gateway restarts.
- `shareProcessNamespace: false`, `automountServiceAccountToken: false`, no
  `hostNetwork`, `hostIPC` or `hostPID`.
- A network policy that lets only the hub proxy reach port 80, and session pods
  not reach the hub proxy, the gate or each other. Whoever reaches the port
  from another pod sees and controls the session. Selkies itself refuses every
  connection from its own pod, so `desktop` cannot pose as the browser. Probes
  by the kubelet work: they only open the TCP port.

### `gateway` (native sidecar: init container with `restartPolicy: Always`)

| Item | Value |
| --- | --- |
| Command | args `["/opt/tre/gateway.sh"]`; leave the entrypoint (`tini`) alone |
| Environment | `TRE_BASE_URL`: the session's URL prefix with both slashes, as JupyterHub writes it: `/user/alice/`, `/user/a%2Bb@example.org/`. Everything else is ignored |
| Port | 80 |
| Startup and readiness probe | TCP 80 |
| Security context | UID 0, drop `ALL`, add `NET_BIND_SERVICE`, `allowPrivilegeEscalation: false`, read-only root filesystem, seccomp `RuntimeDefault` |
| Writable `emptyDir` mounts | `/run/tre`, `/tmp`, and the X11 volume at `/tmp/.X11-unix`. Put a size limit on each |

It exits with status 1 when Xvfb or Selkies dies, so the kubelet restarts it.
The researcher's programs lose their display then, and the desktop starts anew.

### `desktop` (main container)

| Item | Value |
| --- | --- |
| Command | `cmd` / args `["/opt/tre/session.sh"]` |
| Environment | none needed. `PGHOST` as an IP address for the database. `JUPYTERHUB_*` is not used; do not pass it |
| Security context | UID 1000, drop `ALL`, `allowPrivilegeEscalation: false`, seccomp `RuntimeDefault`. Never `NET_BIND_SERVICE` |
| Mounts | X11 volume at `/tmp/.X11-unix`, **read-only**; workspace at `/home/jovyan`, writable by UID 1000, may be empty |
| Writable paths | `/home/jovyan`, `/tmp` |

Neither container needs a volume at `/dev/shm`. Selkies captures the screen
through MIT-SHM, which uses SysV shared memory. The pod's shared IPC namespace
scopes that, whatever is mounted at `/dev/shm`. `desktop` can therefore attach
the capture segment, through the X server. That is acceptable: the segment
holds only the screen, which every X client can read and draw on already.
Size `/dev/shm` for the researcher's own programs if they need it.

### Gate

`tre_gate.py` needs `TRE_GATE_ORIGIN`, the public origin such as
`https://tre.example.org`, and does not start without it. It takes no scheme,
host or client address from forwarding headers, and sends its own upstream, so
the hub's log shows the Ingress as the client. A logout or a removed user takes
effect at once for new streams, within 10 s for pages and within 60 s for open
streams. Open streams also end when that check fails for any other reason, as
when the hub does not answer.

## The X server

- `desktop` uses `DISPLAY=/tmp/.X11-unix/X20`. Do not use `:20`: libxcb then
  tries the abstract socket name first, and any process in the pod can claim
  that name. Selkies uses `unix/:20`, which has no TCP fallback. Neither of its
  X libraries is libxcb: pixelflux brings its own, which uses the socket file
  only, and the Xlib in Selkies is patched to do the same. The build runs both
  beside squatters on the other names, with libxcb as the control.
- Xvfb listens on the socket file only (`-nolisten tcp -nolisten local`).
- Off: GLX, SECURITY, X-Resource, COMPOSITE, DOUBLE-BUFFER, MIT-SCREEN-SAVER,
  DPMS, XVideo, XVideo-MotionCompensation, SELinux.
- On because Selkies needs them: XTEST (input), MIT-SHM (screen capture does
  not start without it; a desktop client can attach the capture buffer through
  it, which holds only the screen the client can read and draw on anyway),
  DAMAGE, XFIXES, RANDR, XKEYBOARD.
- On because Xvfb ties it to XTEST: RECORD. It shows a desktop client the
  researcher's own input, which any X client can read anyway.
- On because toolkits use them: RENDER, SHAPE, SYNC, Present, XInputExtension,
  BIG-REQUESTS, XC-MISC, Generic Event Extension, and the XINERAMA that comes
  with RANDR.

## Selkies

`rootfs/opt/tre/selkies.env` fixes all settings, one line each. The build fails
when Selkies has a setting the file does not list or a value did not take
effect. The picture is H.264, which the browser must decode with WebCodecs, at
most 1920x1080 at 30 frames a second.

Settings do not close everything, so `seal.py` stands between Selkies and the
network and passes on only what it lists. To the browser:

| Message | Content | Set by |
| --- | --- | --- |
| Video frame (`0x04`) | the picture | `desktop` |
| | size: one of the last 4 the browser asked for | browser |
| | frame counter, the frame it builds on, key frame or not | pixelflux |
| `stream_resolution` | one of the same sizes | browser |
| `server_settings` | fixed when Selkies starts | neither |
| `MODE`, `PIPELINE_RESETTING`, `VIDEO_STARTED`, `VIDEO_STOPPED`, `DISPLAY_OWNER`, `KILL` | fixed text | neither |

`seal.py` checks that a frame has a valid header and H.264 data behind it, not
what the data says. **pixelflux is trusted**: that the numbers in the header and
the H.264 data hold nothing but the picture rests on it. `desktop` can still
influence the following, by what it draws and when:

| What the browser can observe | Limited by |
| --- | --- |
| time and compressed length of each frame | 30 frames/s and 8 Mbit/s |
| bits for a key frame or a long-term reference | the same |
| progress of the frame number, and its restart with a new capture | the same; restarts by how fast a capture starts |
| number of the frame that a frame builds on | the same as frames |
| time of `PIPELINE_RESETTING`, `VIDEO_STARTED`, `VIDEO_STOPPED`, and of a repeated `server_settings` | only by how fast Selkies sets up a capture |
| choice among the last 4 sizes the browser asked for | only by how fast Selkies sets up a capture |

`seal.py` also holds video to 8 Mbit/s, with half a second of credit: the
encoder alone goes far beyond its target on noise.

From the browser it passes on keys, pointer, window size and stream control. It
drops every other verb and every setting. Over HTTP it serves the page, its
files, `api/status` and the stream. The gateway logs what was refused.

### Upgrade

`reviewed.sha256` has the hash of every file of Selkies, aiohttp and pixelflux
that was reviewed against `seal.py`. The build fails when one differs, and names
it. Review the difference: routes, messages, callbacks, frame header. Then write
the new hashes, with `BASE` as in the Dockerfile's `FROM`:

```bash
docker run --rm --user 0 -v "$PWD/images/tre-desktop/rootfs/opt/tre:/tre" \
  --entrypoint /opt/selkies/bin/python BASE /tre/patch_selkies.py --write
```

## What this does not stop

The researcher can photograph or record the screen, and code can encode data in
the picture. The bit rate is the only limit on that. Some more fits into
the times and lengths of frames.

## Test

```bash
images/tre-desktop/test/run_local.sh [OUTPUT_FOLDER]
```

Needs Docker and openssl. It runs the whole chain (browser, TLS, gate,
JupyterHub, session pod), attacks it from inside `desktop`, and saves a
screenshot. A control run without `seal.py` shows that the tests see the leaks.
`test_seal.py` tests `seal.py` alone.

"""The seal on its own, with a server that says and hears everything."""
import asyncio
import contextlib
import errno
import inspect
import json
import logging
import os
import struct
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from yarl import URL

sys.path.insert(0, str(Path(__file__).parents[1] / "rootfs/opt/tre"))
import seal


NAL = b"\0\0\0\1"


def frame(width=1280, height=720, tag=4, kind=0x11, y=0, payload=NAL + b"\x67picture"):
    return bytes([tag, kind]) + struct.pack(">HHHHH", 7, y, width, height, 0) + payload


def settings(**more):
    return "SETTINGS," + json.dumps({"displayId": "primary", "initialClientWidth": 1280,
                                     "initialClientHeight": 720, **more})


class SealTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        seal._sizes.clear()
        seal._paid_until = 0.0
        seal.fix_server_settings({"encoder": {"value": "h264enc"}})
        self.heard, self.say = [], []
        self.enterContext(mock.patch.dict(os.environ, TRE_BASE_URL="/user/alice/"))
        app = seal.application()

        async def stream(request):
            self.socket = ws = seal.Socket()
            await ws.prepare(request)
            async for message in ws:
                self.heard.append(message.data)
                for method, *arguments in self.say:
                    await getattr(ws, method)(*arguments)
                await ws.send_str("VIDEO_STOPPED")  # marks the end of the answer
            return ws

        async def page(request):
            return web.Response(text=request.match_info["path"])
        app.router.add_get("/api/websockets", stream)
        app.router.add_route("*", "/{path:.*}", page)
        self.client = TestClient(TestServer(app))
        await self.client.start_server()
        self.addAsyncCleanup(self.client.close)

    def outside(self):
        return mock.patch.object(seal, "in_this_pod", return_value=False)

    async def exchange(self, *messages, say=()):
        """What the server hears of `messages`, and what the browser then gets of `say`."""
        self.heard.clear()
        self.say = list(say)
        got = []
        with self.outside():
            async with self.client.ws_connect("/user/alice/api/websockets") as ws:
                for message in (*messages, "START_VIDEO"):
                    await (ws.send_str if isinstance(message, str) else ws.send_bytes)(message)
                while len(self.heard) < 1 or self.heard[-1] != "START_VIDEO" or got[-1:] != ["VIDEO_STOPPED"]:
                    message = await ws.receive(5)
                    self.assertIn(message.type, (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY))
                    got.append(message.data)
        return self.heard[:-1], [m for m in got if m != "VIDEO_STOPPED"]

    async def test_listed_messages_reach_the_browser(self):
        good = ["MODE websockets", "PIPELINE_RESETTING primary", "VIDEO_STARTED", "DISPLAY_OWNER primary",
                "KILL a new primary client connected connection killed"]
        _, got = await self.exchange(say=[("send_str", m) for m in good])
        self.assertEqual(got, good)

    async def test_nothing_else_does(self):
        text = ["system,{\"action\":\"pointer,primary,300,300\"}", "cursor,{}", "clipboard,x", "CC_RATE 8000",
                "DISPLAY_CONFIG_UPDATE,{}", "AUDIO_STOPPED", "PAGE_VISIBILITY", "_gz,1", "KILL secret",
                "PIPELINE_RESETTING secret", "MODE websockets ", "", "{\"type\": \"stream_stats\"}",
                "{\"type\": \"stream_info\"}", "{\"type\": \"display_settings\"}", "{\"type\": \"new\"}", "{", "{\"type\": ", "{} {}", "{\"a\": " + "[" * 100_000, "{}",
                "{\"type\": \"stream_resolution\"}",
                "{\"type\": \"stream_resolution\", \"width\": [1280], \"height\": 720}",
                "{\"type\": \"stream_resolution\", \"width\": 1280.0, \"height\": 720}"]
        binary = [b"", b"\x01audio", b"\x05gzip", b"\x07pad", frame(tag=3), frame()[:11], frame(y=2),
                  frame(payload=b""), frame(payload=NAL), frame(payload=NAL + b"\x67"), frame(payload=b"text, not H.264"),
                  *(frame(kind=k) for k in range(256) if k not in (0x10, 0x11, 0x18))]
        with self.assertLogs("seal") as logs:
            _, got = await self.exchange(settings(), say=[
                *(("send_str", m) for m in text), *(("send_bytes", m) for m in binary),
                ("send_json", {"type": "x"}), ("send_json_bytes", {}), ("write", b"x"), ("send_frame", b"x", aiohttp.WSMsgType.TEXT)])
        self.assertEqual(got, [])
        self.assertIn("refused to the browser: 'system'", "\n".join(logs.output))

    async def test_no_way_to_send_is_left_open(self):
        """Calls every method that takes something to send, and reads what then is on the wire."""
        secret = b"SECRET-5d0c71"
        sends = {
            "send_str": (secret.decode(),), "send_bytes": (secret,), "send_json": ({"type": secret.decode()},),
            "send_json_bytes": ({"type": 1},), "send_frame": (secret, aiohttp.WSMsgType.TEXT),
            "ping": (secret,), "pong": (secret,), "write": (secret,), "close": (),
        }
        keywords = {"send_json_bytes": {"dumps": lambda _: secret}, "close": {"message": secret}}
        # aiohttp's others send the handshake or an empty end, wait, or read. A new one must be sorted in here.
        self.assertEqual({n for n in dir(web.WebSocketResponse) if not n.startswith("_")
                          and inspect.iscoroutinefunction(getattr(web.WebSocketResponse, n))} - set(sends), {
            "prepare", "write_eof", "drain", "receive", "receive_str", "receive_bytes", "receive_json"})

        async def on_the_wire(kind, name):
            """The bytes a browser gets from one call of this method on a socket of this kind."""
            async def stream(request):
                ws = kind()
                await ws.prepare(request)
                await getattr(ws, name)(*sends[name], **keywords.get(name, {}))

            app = seal.application()
            app.router.add_get("/api/websockets", stream)
            async with TestServer(app) as server:
                reader, writer = await asyncio.open_connection(server.host, server.port)
                writer.write(b"GET /user/alice/api/websockets HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                             b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                             b"Sec-WebSocket-Key: MDAwMDAwMDAwMDAwMDAwMA==\r\n\r\n")
                self.assertIn(b"101 Switching", await reader.readuntil(b"\r\n\r\n"))
                got = b""
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout(0.5):
                        while part := await reader.read(4096):
                            got += part
                writer.close()
                return got

        with self.outside(), self.assertLogs(level="WARNING"):  # aiohttp logs what the methods raise.
            for kind, leaks in ((seal.Socket, set()), (web.WebSocketResponse, set(sends) - {"write"})):
                wire = await asyncio.gather(*(on_the_wire(kind, name) for name in sends))
                self.assertEqual({name for name, got in zip(sends, wire) if secret in got}, leaks, kind)

    async def test_control_frames_carry_no_text(self):
        with self.outside():
            async with self.client.ws_connect("/user/alice/api/websockets", autoping=False) as ws:
                for say, got in ((("ping", bytes(8)), bytes(8)), (("ping", (1).to_bytes(8, "big")), (1).to_bytes(8, "big")),
                                 (("ping", b"8 secret"), b""), (("pong", b"secret"), b"")):
                    self.say = [say]
                    await ws.send_str("START_VIDEO")
                    self.assertEqual((await ws.receive(5)).data, got)
                    await ws.receive(5)

    async def test_every_kind_of_frame_reaches_the_browser(self):
        frames = [frame(kind=k) for k in (0x11, 0x10, 0x18)]
        _, got = await self.exchange(settings(), say=[("send_bytes", m) for m in frames])
        self.assertEqual(got, frames)

    async def test_an_old_size_ends_however_much_it_is_used(self):
        await self.exchange(settings(), "r,802x600", "r,804x600", "r,806x600", say=[("send_bytes", frame())])
        _, got = await self.exchange(say=[("send_bytes", frame())])
        self.assertEqual(got, [frame()])
        _, got = await self.exchange("r,808x600", say=[("send_bytes", frame()), ("send_bytes", frame(808, 600))])
        self.assertEqual(got[-1], frame(808, 600))
        self.assertNotIn(frame(), got)

    async def test_sizes_are_the_browsers_own(self):
        def told(w, h):
            return ("send_str", json.dumps({"type": "stream_resolution", "width": w, "height": h, "x": "extra"}))
        _, got = await self.exchange(settings(), say=[
            told(1280, 720), told(1278, 720), told("1280", 720), ("send_bytes", frame()), ("send_bytes", frame(1278))])
        self.assertEqual([json.loads(m) if isinstance(m, str) else m for m in got], [
            {"type": "stream_resolution", "width": 1280, "height": 720, "displayId": "primary"}, frame()])
        heard, _ = await self.exchange("r,7680x4320", "r,801x601,primary", *(f"r,{n}x100" for n in (2, 4, 6)))
        self.assertEqual(heard[:2], ["r,1920x1080,primary", "r,800x600,primary"])
        self.assertEqual(len(seal._sizes), seal.SIZES_KEPT)
        self.assertNotIn((1280, 720), seal._sizes)

    async def test_video_is_held_to_the_rate(self):
        # As the README has it: 8 Mbit/s, or 1 MB/s, and half a second of credit.
        big = frame() + b"x" * (100_000 - len(frame()))
        for frames, least in ((8, 0.3), (3, 0.3)):  # Another connection brings no new credit.
            start = time.monotonic()
            with self.outside():
                async with self.client.ws_connect("/user/alice/api/websockets") as ws:
                    self.say = [("send_bytes", big)] * frames
                    await ws.send_str("START_VIDEO" if seal._sizes else settings())
                    got = [(await ws.receive(5)).data for _ in range(frames + 1)]
            took = time.monotonic() - start
            self.assertEqual(got, [big] * frames + ["VIDEO_STOPPED"])
            self.assertGreaterEqual(took, least * 0.95)
            self.assertLess(took, least + 0.5)

    async def test_server_settings_are_the_same_every_time(self):
        _, got = await self.exchange(say=[("send_str", json.dumps({"type": "server_settings", "settings": {
            "secret": 1}}))])
        self.assertEqual([json.loads(m)["settings"] for m in got], [{"encoder": {"value": "h264enc"}}])

    async def test_the_reason_of_a_close_stays_inside(self):
        with self.outside():
            async with self.client.ws_connect("/user/alice/api/websockets") as ws:
                await ws.send_str("START_VIDEO")
                await ws.receive(5)
                await self.socket.close(code=1008, message=b"secret")
                message = await ws.receive(5)
                self.assertEqual((ws.close_code, message.extra or ""), (1008, ""))

    async def test_input_reaches_selkies(self):
        good = ["kd,65", "ku,65", "kr", "kh,65,66", "m,10,20,0,0", "m,10,20,1,0,77", "m2,-1,2,0,0,78", "co,end,é\n",
                "STOP_VIDEO", "REQUEST_KEYFRAME", "CLIENT_FRAME_ACK 5 1.5", "LOST_FRAME 5", "DECODE_PACE 0"]
        heard, _ = await self.exchange(*good)
        self.assertEqual(heard, good)

    async def test_nothing_else_reaches_it(self):
        bad = ["_stats,1", "_stats_video,1", "_pointer_echo,1", "vp,1,2,3,4", "p,1", "s,2", "vb,99", "ab,1", "_arg_fps,240",
               "_ebc,true", "_rc,crf", "_crf,1", "cmd,id", "cr", "cw,eA==", "cws,1,1", "cb,a,b", "REQUEST_CLIPBOARD",
               "js,c,0,eA==,4,17", "START_AUDIO", "STOP_AUDIO", "SET_NATIVE_CURSOR_RENDERING,1", "PAGE_HIDDEN", "_gz,1",
               "_pad,1", "pong,1", "sf,1,1", "CLIENT_FRAME_ACK x", "r,1x", "SETTINGS,", "SETTINGS,[]", "SETTINGS,1",
               "SETTINGS,{\"initialClientWidth\": 1e999, \"initialClientHeight\": 1}", "SETTINGS," + "[" * 100_000, b"\x02mic", b"\x05gzip", b""]
        heard, _ = await self.exchange(*bad)
        self.assertEqual(heard, [])

    async def test_settings_carry_the_tab_and_the_size_only(self):
        with self.assertLogs("seal") as logs:
            (heard,), _ = await self.exchange(settings(tabId="t" * 99, framerate=240, scaling_dpi=300, displayScale=2))
        self.assertEqual(json.loads(heard[9:]), {"displayId": "primary", "tabId": "t" * 64,
                                                 "initialClientWidth": 1280, "initialClientHeight": 720})
        self.assertIn("refused settings from the browser: framerate scaling_dpi displayScale", logs.output[0])
        (heard,), _ = await self.exchange(settings(displayId="display2"))
        self.assertEqual(json.loads(heard[9:])["displayId"], "primary")

    async def test_the_pod_itself_is_refused(self):
        for path in ("/user/alice/", "/user/alice/api/websockets", "/nothing"):
            self.assertEqual((await self.client.get(path)).status, 403)
        with self.assertRaises(aiohttp.WSServerHandshakeError):
            await self.client.ws_connect("/user/alice/api/websockets")

    async def test_only_the_page_its_status_and_its_stream_are_served(self):
        with self.outside():
            for path, status in {"": 200, "selkies-core.js": 200, "assets/x.js": 200, "api/status": 200,
                                 "api/status/": 404, "api": 404, "api/": 404, "api/health": 404, "api/recording": 404,
                                 "api/screenshot": 404, "api/files/": 404, "api/websockets/": 404, "api/ws": 404,
                                 "api/webrtc/signaling": 404, "%61pi/recording": 404}.items():
                self.assertEqual((await self.client.get("/user/alice/" + path)).status, status, path)
            self.assertEqual((await self.client.get("/user/bob/")).status, 404)
            self.assertEqual((await self.client.head("/user/alice/")).status, 200)
            self.assertEqual((await self.client.head("/user/alice/api/recording")).status, 404)
            self.assertEqual((await self.client.post("/user/alice/")).status, 404)
            self.assertEqual((await self.client.get("/user/alice/", data=b"x")).status, 404)


    async def test_every_user_name_is_found(self):
        with self.outside():
            for base, path, status in (
                    ("/user/a%2Bb@example.org/", "/user/a%2Bb@example.org/x.js", 200),
                    ("/user/a%2Bb@example.org/", "/user/a+b@example.org/x.js", 200),
                    ("/user/a%2Bb@example.org/", "/user/a%2Bb@example.org/", 200),
                    ("/user/a%2Bb@example.org/", "/user/a%2Bb@example.org/api/recording", 404),
                    ("/user/a%2Bb@example.org/", "/user/a%2Bb@example.org/%61pi/recording", 404),
                    ("/user/a%2Bb@example.org/", "/user/a%2Bb@example.org", 404),
                    ("/user/a%2Bb@example.org/", "/user/a%2Bb@example.orgx/x.js", 404),
                    ("/user/a%2Bb@example.org/", "/x.js", 404), ("/user/%FF/", "/user/%FE/x.js", 404),
                    ("/user/j%C3%B6%20%7B1%7D/", "/user/j%C3%B6%20%7B1%7D/x.js", 200),
                    ("/user/a/", "/user%2Fa/x.js", 404), ("/", "/x.js", 200)):
                os.environ["TRE_BASE_URL"] = base
                reply = await self.client.get(URL(path, encoded=True))
                self.assertEqual(reply.status, status, path)
                if status == 200:
                    self.assertEqual(await reply.text(), path.rpartition("/")[2])


class PeerTest(unittest.TestCase):
    def test_every_address_of_the_pod_is_recognised(self):
        for address in ("127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "garbage"):
            self.assertTrue(seal.in_this_pod(address), address)
        for address in ("192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1"):
            self.assertFalse(seal.in_this_pod(address), address)
        for effect, expected in ((None, True), (OSError(errno.EADDRINUSE, "in use"), True),
                                 (OSError(errno.EADDRNOTAVAIL, "not local"), False)):
            with self.subTest(effect=effect), mock.patch.object(seal.socket, "socket") as make_socket:
                make_socket.return_value.__enter__.return_value.bind.side_effect = effect
                self.assertIs(seal.in_this_pod("192.0.2.1"), expected)
                make_socket.return_value.__enter__.return_value.bind.assert_called_once_with(("192.0.2.1", 0))


if __name__ == "__main__":
    logging.basicConfig()
    unittest.main()

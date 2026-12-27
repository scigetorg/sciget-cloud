"""What is around the hub, the page and the records in verify_airlock_page.py, in one process in the hub's image.

  443   TLS in front of every host of the browsers, as the Ingress is
  5432  the way from the page to the records, which a test can hold or cut
  9000  the commands of airlock_page_cases.py

It has the socket of the records' server, so what it asks there is asked as the superuser.
"""
import asyncio
import base64
import contextlib
import json
import os
import pathlib
import ssl

import psycopg2
from tornado import httpclient, web

WORK = pathlib.Path("/work")
SETTINGS = json.loads((WORK / "world.json").read_text())
UPSTREAMS, SIBLING, RECORDS = SETTINGS["upstreams"], SETTINGS["sibling"], SETTINGS["records"]
HOP = {"connection", "transfer-encoding", "content-length", "keep-alive", "host"}


class Front(web.RequestHandler):
    """To the server of this host, with what Traefik adds."""

    # A path that goes no further.
    stopped = None

    async def forward(self):
        if self.request.path == self.stopped:
            self.finish("<title>stopped</title>")
            return
        headers = {name: value for name, value in self.request.headers.get_all() if name.lower() not in HOP}
        headers |= {"Host": self.request.host, "X-Forwarded-Proto": "https", "X-Forwarded-Host": self.request.host, "X-Forwarded-Port": "443",
                    "X-Forwarded-For": self.request.remote_ip, "X-Real-Ip": self.request.remote_ip}  # fmt: skip
        try:
            answer = await httpclient.AsyncHTTPClient().fetch(
                UPSTREAMS[self.request.host] + self.request.uri, method=self.request.method, headers=headers, body=self.request.body or None,
                allow_nonstandard_methods=True, follow_redirects=False, raise_error=False, decompress_response=False, request_timeout=100)  # fmt: skip
        except OSError:
            self.set_status(502)
            return
        self.set_status(answer.code, answer.reason)
        for name in ("Server", "Content-Type", "Date"):
            self.clear_header(name)
        for name, value in answer.headers.get_all():
            if name.lower() not in HOP:
                self.add_header(name, value)
        self.finish(answer.body or b"")

    def compute_etag(self):
        return None

    get = post = forward


class Sibling(web.RequestHandler):
    """A notebook on another host of the domain: any page, and cookies for the whole domain."""

    pages = {}

    def get(self, name):
        for cookie in self.get_query_arguments("cookie"):
            self.add_header("Set-Cookie", f"{cookie}; Domain={SETTINGS['site']}; Path=/; Secure")
        self.finish(self.pages.get(name, "<title>nothing</title>"))


class Relay:
    """Bytes between the page and the records. TLS goes through it, from end to end."""

    def __init__(self):
        self.refuses, self.connections = False, {}

    async def serve(self, reader, writer):
        if self.refuses:
            writer.close()
            return
        there, back = await asyncio.open_connection(*RECORDS)
        # What the server says waits for this.
        answers = asyncio.Event()
        answers.set()
        self.connections[writer] = answers

        async def copy(source, target, gate=None):
            with contextlib.suppress(OSError):
                while data := await source.read(65536):
                    if gate:
                        await gate.wait()
                    target.write(data)
                    await target.drain()
            target.close()

        await asyncio.gather(copy(reader, back), copy(there, writer, answers))
        self.connections.pop(writer, None)

    def hold(self):
        for answers in self.connections.values():
            answers.clear()

    def cut(self):
        for writer, answers in list(self.connections.items()):
            writer.transport.abort()
            answers.set()


RELAY = Relay()


def connect():
    connection = psycopg2.connect(host="/var/run/postgresql", user="postgres", dbname="airlock", options="-c timezone=UTC")
    connection.autocommit = True
    return connection


ADMIN = connect()
LOCKS = []


def plain(value):
    return base64.b64encode(value).decode() if isinstance(value, memoryview) else value if isinstance(value, (int, bool, type(None))) else str(value)


def sql(text, *values, role=None, connection=None):
    """The rows, or the SQLSTATE of the refusal."""
    try:
        with contextlib.closing(connect()) if role else contextlib.nullcontext(connection or ADMIN) as own, own.cursor() as cursor:
            if role:
                cursor.execute(f"SET SESSION AUTHORIZATION {role}")
            cursor.execute(text, values)
            return [[plain(value) for value in row] for row in cursor.fetchall()] if cursor.description else []
    except psycopg2.Error as error:
        return error.pgcode or "no code"


def lock(export):
    """Holds the lock on an export, as a recovery or another decision would."""
    connection = connect()
    connection.autocommit = False
    LOCKS.append(connection)
    return sql("SELECT id FROM airlock.export WHERE id = %s FOR UPDATE", export, connection=connection)


def behind_the_lock(text, *values):
    return sql(text, *values, connection=LOCKS[-1])


def unlock():
    connection = LOCKS.pop()
    connection.commit()
    connection.close()


def configure(**changes):
    """The mounted files as the kubelet changes them: the page notices it and ends, and Docker starts it again."""
    directory = WORK / "page"
    for name, text in changes.items():
        path = directory / name
        text = json.dumps(json.loads(path.read_text()) | text) if isinstance(text, dict) else path.read_text() + text
        (directory / "new").write_text(text)
        (directory / "new").replace(path)


COMMANDS = {
    "sql": sql, "lock": lock, "behind_the_lock": behind_the_lock, "unlock": unlock, "configure": configure,
    "hold": RELAY.hold, "cut": RELAY.cut, "refuse": lambda refuses: setattr(RELAY, "refuses", refuses),
    "stop": lambda path: setattr(Front, "stopped", path), "page": lambda name, text: Sibling.pages.update({name: text}),
}  # fmt: skip


class Command(web.RequestHandler):
    async def post(self, name):
        given = json.loads(self.request.body)

        def run():
            return COMMANDS[name](*given["values"], **given["options"])

        # Those of the relay belong to this loop, and no other one may hold it up.
        relay = name in ("hold", "cut", "refuse")
        self.finish(json.dumps({"answer": run() if relay else await asyncio.get_running_loop().run_in_executor(None, run)}))


async def main():
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.load_cert_chain(WORK / "tls.crt", WORK / "tls.key")
    app = web.Application([("/.*", Front)], log_function=lambda handler: None)
    app.add_handlers(SIBLING.replace(".", r"\."), [("/(.*)", Sibling)])
    app.listen(443, ssl_options=tls)
    web.Application([("/(.+)", Command)]).listen(9000)
    await asyncio.start_server(RELAY.serve, "0.0.0.0", 5432)
    await asyncio.Event().wait()


if __name__ == "__main__":
    os.umask(0o022)
    asyncio.run(main())

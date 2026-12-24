"""Stands in for the Ingress: ends TLS on port 443 and passes the bytes on to the gate, headers untouched."""
import asyncio
import ssl


async def pump(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


async def serve(reader, writer):
    try:
        gate = await asyncio.open_connection("127.0.0.1", 8080)
    except OSError:
        writer.close()
        return
    await asyncio.gather(pump(reader, gate[1]), pump(gate[0], writer))


async def main():
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.load_cert_chain("/tls/cert.pem", "/tls/key.pem")
    server = await asyncio.start_server(serve, "", 443, ssl=tls)
    await server.serve_forever()


asyncio.run(main())

"""Takes the place of seal.py in the control run: Selkies as it is, to show that the tests see its leaks."""
from aiohttp import web

Socket = web.WebSocketResponse


def fix_server_settings(settings):
    pass


def application(*middlewares):
    app = web.Application(middlewares=middlewares)
    resolve = app.router.resolve

    async def without_prefix(request):
        return await resolve(request.clone(rel_url=request.path.removeprefix("/user/alice")))
    app.router.resolve = without_prefix
    return app

"""The public address of the one-time links: only /p/ and /acme/ answer there."""
from starlette.responses import JSONResponse


def portal_path(path):
    # /p/ = one-time profile links; /acme/ = a device-bound relay profile fetches its certificate
    # while it is being installed. Everything else (the admin website, its API) stays hidden.
    return path.startswith(('/p/', '/acme/'))


class PortalBoundary:
    """The reverse proxy of the public address sets X-OpenVPN-Portal-Only: 1. The header only
    restricts a request; it never grants anything, so any value restricts (a client's own "0"
    next to the proxy's "1" too)."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        restricted = scope['type'] == 'http' and any(key == b'x-openvpn-portal-only' for key, _ in scope.get('headers', []))
        if restricted and not portal_path(scope['path']):
            await JSONResponse({'detail': 'Not found'}, status_code=404)(scope, receive, send)
            return
        await self.app(scope, receive, send)

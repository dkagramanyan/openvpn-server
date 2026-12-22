"""What the reverse proxy may reach: one-time links (/p/), Xray links (/s/) and device enrolment
(/acme/) from anywhere; the admin website, its API and the 3x-ui panel only from the trusted networks of
Settings → Network. Requests straight to this server (LAN, VPN, the relay and health checks on
loopback) are not restricted here."""
import ipaddress
import os

from starlette.responses import JSONResponse

from .settings import settings

PROXY_HEADERS = (b'x-forwarded-for', b'x-real-ip', b'forwarded')


def portal_path(path):
    # /p/ = one-time profile links; /s/ = the Xray link an app loads every few hours; /acme/ = a device-bound relay profile fetches its certificate
    # while it is being installed. Everything else (the admin website, its API) stays hidden.
    return path.startswith(('/p/', '/s/', '/acme/'))


def in_networks(address, cidrs) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except (TypeError, ValueError):
        return False
    ip = getattr(ip, 'ipv4_mapped', None) or ip
    for cidr in cidrs:
        if cidr.strip() == '*':
            return True
        try:
            if ip in ipaddress.ip_network(cidr.strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def restricted(scope) -> bool:
    """True when only /p/, /s/ and /acme/ may answer. A proxied request counts as trusted only when it
    comes from a gateway address and its client (from X-Forwarded-For) is in a trusted network;
    anything unclear restricts."""
    headers = scope.get('headers', [])
    # The header only restricts a request; it never grants anything, so any value restricts.
    if any(key == b'x-openvpn-portal-only' for key, _ in headers):
        return True
    if not any(key in PROXY_HEADERS for key, _ in headers):
        return False
    try:
        config = settings.read_network()
    except ValueError:
        return True
    proxies = config.get('proxy_cidrs', os.environ.get('FORWARDED_ALLOW_IPS', '127.0.0.1').split(','))
    trusted = (config.get('gateway') or {}).get('trusted_cidrs') or []
    peer = scope.get('state', {}).get('network_peer')
    client = (scope.get('client') or (None,))[0]
    forwarded = any(key == b'x-forwarded-for' for key, _ in headers)
    return not (forwarded and in_networks(peer, proxies) and in_networks(client, trusted))


class PortalBoundary:
    """Runs after NetworkProxyHeaders, so scope["client"] is the client the gateway names."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] in ('http', 'websocket') and not portal_path(scope['path']) and restricted(scope):
            if scope['type'] == 'websocket':
                await send({'type': 'websocket.close', 'code': 1008})
            else:
                await JSONResponse({'detail': 'Not found'}, status_code=404)(scope, receive, send)
            return
        await self.app(scope, receive, send)

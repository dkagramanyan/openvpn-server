"""HTTP API and static frontend: the app, its middleware and its routers."""
from __future__ import annotations

import hashlib
import html
import re
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, backup, core, network, pki, relay_devices, relay_services, watchdog, xray
from .api import ROUTERS
from .api.devices import expire_relay_devices
from .bot_service import key_watch
from .collector import Maintenance
from .core import collector, db, log, mgmt, relay_collector, section_collector, xray_watch
from .mgmt import ManagementError
from .pki import PkiError
from .portal_boundary import PortalBoundary
from .settings import settings
from .startup import bootstrap
from .xui_proxy import PanelProxy

STATIC_DIR = Path(__file__).parent / "static"
maintenance = Maintenance(db, [lambda: pki.ensure_crl_fresh(), backup.ensure_recent, lambda: xray.reconcile(db),
                                 lambda: expire_relay_devices()])


@asynccontextmanager
async def lifespan(_: FastAPI):
    bootstrap()
    if not mgmt.password:
        log.warning("no management password found (%s); connecting without one",
                    settings.management_endpoint()[2])
    collector.start()
    maintenance.start()
    relay_collector.start()
    section_collector.start()
    xray_watch.start()
    key_watch.start()
    dog = watchdog.start()
    core.bot.start()
    yield
    core.bot.stop()
    if dog:
        dog.stop()
    collector.stop()
    maintenance.stop()
    relay_collector.stop()
    section_collector.stop()
    xray_watch.stop()
    key_watch.stop()
    mgmt.close()


app = FastAPI(title="Access server", version=__version__, lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "same-origin")
    h.setdefault("Content-Security-Policy",
                 "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                 "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    if request.url.path.startswith(("/api/", "/p/")):
        h["Cache-Control"] = "no-store"
    elif request.url.path.startswith("/static/"):
        h["Cache-Control"] = "no-cache"
    return response


# The last added runs first: proxy headers (the real client), then the boundary (links only unless
# trusted), then the 3x-ui panel at its path, then the security headers above (not on panel pages).
app.add_middleware(PanelProxy)
app.add_middleware(PortalBoundary)
app.add_middleware(network.NetworkProxyHeaders)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    if request.url.path == "/api/relay/signing":
        return JSONResponse({"detail": "Invalid signing settings"}, status_code=422, headers={"Cache-Control": "no-store"})
    return await request_validation_exception_handler(request, exc)


@app.exception_handler(relay_devices.DeviceLimit)
async def device_limit_error(request: Request, exc: relay_devices.DeviceLimit):
    if getattr(request.state, "native_profile_download", False):
        return profile_download_error(str(exc), 409)
    return JSONResponse({"detail": str(exc)}, status_code=409)


@app.exception_handler(PkiError)
async def pki_error(request: Request, exc: PkiError):
    if getattr(request.state, "native_profile_download", False):
        return profile_download_error(str(exc), 400)
    return JSONResponse({"detail": str(exc)}, status_code=400)


@app.exception_handler(relay_services.SigningUnavailable)
async def signing_error(request: Request, exc: relay_services.SigningUnavailable):
    if getattr(request.state, "native_profile_download", False):
        return profile_download_error(str(exc), 503)
    return JSONResponse({"detail": str(exc)}, status_code=503, headers={"Cache-Control": "no-store", "Retry-After": "5"})


@app.exception_handler(HTTPException)
async def friendly_download_error(request: Request, exc: HTTPException):
    if getattr(request.state, "native_profile_download", False):
        return profile_download_error(str(exc.detail), exc.status_code)
    return await http_exception_handler(request, exc)


def profile_download_error(message, status):
    back = "/#/clients"
    return HTMLResponse('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Profile download unavailable</title><link rel="stylesheet" href="/static/app.css"><main class="download-help">'
        '<h1>Your profile could not be downloaded</h1><p>' + html.escape(message) + '</p>'
        '<p>Stay connected to your approved Wi-Fi, VPN or relay, then try again. If this continues, contact your administrator.</p>'
        '<a class="btn primary" href="' + back + '">Back to clients</a></main></html>', status_code=status, headers={"Cache-Control": "no-store"})


@app.exception_handler(ManagementError)
async def mgmt_error(_: Request, exc: ManagementError):
    return JSONResponse({"detail": f"OpenVPN management interface: {exc}"}, status_code=503)


for api_router in ROUTERS:
    app.include_router(api_router)


@app.get("/healthz")
def healthz():
    if not collector.alive():       # the thread died or hangs: no statistics are being recorded
        raise HTTPException(503, "The collector is not running")
    return {"ok": True, "openvpn": collector.snapshot()["connected"]}


@app.get("/")
def index():
    # Deployments can change assets without changing the release version.
    # Hash their contents so the browser cannot reuse a previous build's UI.
    def versioned(match: re.Match) -> str:
        digest = hashlib.sha256((STATIC_DIR / match[1]).read_bytes()).hexdigest()[:16]
        return f'"/static/{match[1]}?v={digest}"'

    html = re.sub(r'"/static/([\w.-]+)"', versioned, (STATIC_DIR / "index.html").read_text())
    return HTMLResponse(html, headers={"Cache-Control": "no-cache"})


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

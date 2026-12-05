"""ACME for device-bound relay profiles: public, like the /p/ links."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .. import auth, relay, relay_devices
from ..core import db
from ..pki import PkiError
from ..web import client_ip

router = APIRouter()


acme = relay_devices.Acme(db, lambda: relay.acme_base(db))
ACME_BODY = 64 * 1024
# Signed requests run openssl. Those that name no real profile (accounts, wrong codes, bad
# signatures) count per address, and one that does clears the count: a phone's enrolment makes
# three such requests before its order.
acme_limiter = auth.LoginLimiter(threshold=30, max_delay=60)


def acme_reply(body, status=200, location=None, link=None, content_type="application/json"):
    headers = {"Replay-Nonce": acme.nonce(), "Cache-Control": "no-store",
               "Link": f'<{acme.url("directory")}>;rel="index"'}
    if location:
        headers["Location"] = location
    if link:
        headers["Link"] += f', <{link}>;rel="up"'
    if isinstance(body, bytes):
        return Response(body, status_code=status, media_type=content_type, headers=headers)
    return JSONResponse(body, status_code=status, headers=headers)


def acme_problem(exc: relay_devices.AcmeError):
    response = acme_reply({"type": "urn:ietf:params:acme:error:" + exc.kind, "detail": exc.detail}, exc.status)
    response.headers["Content-Type"] = "application/problem+json"
    return response


def acme_ready():
    if not relay.acme_base(db):
        raise HTTPException(404, "Not found")


@router.get("/acme/directory")
def acme_directory():
    acme_ready()
    return JSONResponse(acme.directory(), headers={"Cache-Control": "no-store"})


@router.api_route("/acme/new-nonce", methods=["GET", "HEAD"])
def acme_new_nonce(request: Request):
    acme_ready()
    return Response(status_code=200 if request.method == "HEAD" else 204,
                    headers={"Replay-Nonce": acme.nonce(), "Cache-Control": "no-store",
                             "Link": f'<{acme.url("directory")}>;rel="index"'})


@router.post("/acme/{resource:path}")
async def acme_post(resource: str, request: Request):
    acme_ready()
    key = "acme|" + client_ip(request)
    wait = acme_limiter.attempt(key)
    if wait:
        response = acme_problem(relay_devices.AcmeError(429, "rateLimited", f"Too many requests, try again in {wait}s"))
        response.headers["Retry-After"] = str(wait)
        return response
    if int(request.headers.get("content-length") or 0) > ACME_BODY:
        return acme_problem(relay_devices.AcmeError(413, "malformed", "Request too large"))
    body = await request.body()
    if len(body) > ACME_BODY:
        return acme_problem(relay_devices.AcmeError(413, "malformed", "Request too large"))
    try:
        response = await run_in_threadpool(acme_handle, resource, body)
    except relay_devices.AcmeError as exc:
        return acme_problem(exc)
    except PkiError:
        return acme_problem(relay_devices.AcmeError(500, "serverInternal", "Enrolment failed; try again"))
    if not resource.startswith(("new-account", "acct/")):
        acme_limiter.success(key)       # it named a real profile
    return response


def acme_handle(resource: str, body: bytes):
    if resource == "new-account":
        payload, jwk, account = acme.verify(body, resource, new_account=True)
        # RFC 8555 7.1.2: an account object has its status and its "orders" URL (required).
        return acme_reply({"status": "valid", "orders": account + "/orders"},
                          201 if not (payload or {}).get("onlyReturnExisting") else 200, location=account)
    payload, jwk, account = acme.verify(body, resource)
    if resource.startswith("acct/"):
        # The account (POST-as-GET or an update) and its order list; nothing is kept per account.
        if acme.url(resource) == account:
            return acme_reply({"status": "valid", "orders": account + "/orders"}, location=account)
        if acme.url(resource) == account + "/orders":
            return acme_reply({"orders": []})
        raise relay_devices.AcmeError(403, "unauthorized", "Not this account")
    if resource == "new-order":
        row = acme.new_order(payload, jwk)
        return acme_reply(acme.order(row), 201, location=acme.url("order/" + row["id"]))
    kind, _, rest = resource.partition("/")
    if kind == "order" and rest.endswith("/finalize"):
        row = acme.finalize(acme.device(rest[:-len("/finalize")]), payload, jwk)
        return acme_reply(acme.order(row), location=acme.url("order/" + row["id"]))
    if kind in ("order", "authz", "chall", "cert") and "/" not in rest:
        row = acme.device(rest)
        if kind == "order":
            acme.owned(row, jwk)
            return acme_reply(acme.order(row), location=acme.url("order/" + row["id"]))
        if kind == "authz":
            acme.owned(row, jwk)
            return acme_reply(acme.authz(row))
        if kind == "chall":
            return acme_reply(acme.answer(row, jwk), link=acme.url("authz/" + row["id"]))
        return acme_reply(acme.certificate(row, jwk), content_type="application/pem-certificate-chain")
    raise relay_devices.AcmeError(404, "malformed", "Unknown resource")

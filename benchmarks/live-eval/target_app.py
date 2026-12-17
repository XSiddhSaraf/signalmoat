"""A small shop-like web app used as the protected target in the live evaluation.

It has the surfaces attackers go for: a sign-in form that answers failures
with 200 (so status codes alone miss them), sign-up, a contact form, an MFA
enrolment endpoint, an OAuth device-code approval and a checkout. It reports
sign-in outcomes to SignalMoat with the ``X-SignalMoat-Auth`` header and
writes one JSON line per request it actually receives, so the evaluation can
show which attack requests never reached the app.

Run: uvicorn target_app:app --port 9001   (APP_LOG=path to the request log)
"""

from __future__ import annotations

import json
import os
import secrets
import time
from urllib.parse import parse_qs

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

USERS = {
    "alice": "correct-horse-battery",
    "bob": "s3cure-Passw0rd!",
    "carol": "tulip-orbit-42",
}
for i in range(100):
    USERS[f"user{i:03d}"] = f"pw-{i:03d}-ok"

SESSIONS: dict[str, str] = {}
_LOG_PATH = os.environ.get("APP_LOG", "app_requests.jsonl")
_log = open(_LOG_PATH, "a", buffering=1, encoding="utf-8")  # noqa: SIM115 -- open for the process lifetime


def _record(request: Request, status: int) -> None:
    _log.write(
        json.dumps(
            {
                "t": time.time(),
                "method": request.method,
                "path": request.url.path,
                "status": status,
                "client_ip": request.headers.get("x-signalmoat-client-ip"),
                "agent": request.headers.get("x-signalmoat-agent"),
            }
        )
        + "\n"
    )


def _user_of(request: Request) -> str | None:
    return SESSIONS.get(request.cookies.get("sessionid", ""))


async def _form(request: Request) -> dict[str, str]:
    body = (await request.body()).decode("utf-8", "replace")
    return {k: v[0] for k, v in parse_qs(body).items()}


async def home(request: Request) -> Response:
    _record(request, 200)
    return HTMLResponse("<h1>Shop</h1><a href=/products>Products</a>")


async def products(request: Request) -> Response:
    _record(request, 200)
    return HTMLResponse("<ul>" + "".join(f"<li><a href=/products/{i}>Item {i}</a></li>" for i in range(20)) + "</ul>")


async def product(request: Request) -> Response:
    pid = request.path_params["pid"]
    if not pid.isdigit() or int(pid) >= 20:
        _record(request, 404)
        return PlainTextResponse("not found", status_code=404)
    _record(request, 200)
    return HTMLResponse(f"<h1>Item {pid}</h1>")


async def docs(request: Request) -> Response:
    _record(request, 200)
    return HTMLResponse(f"<h1>Docs: {request.path_params['page']}</h1>")


async def api_items(request: Request) -> Response:
    _record(request, 200)
    return JSONResponse([{"id": i, "name": f"Item {i}"} for i in range(20)])


async def contact(request: Request) -> Response:
    _record(request, 200)
    return JSONResponse({"ok": True})


async def login(request: Request) -> Response:
    if request.method == "GET":
        _record(request, 200)
        return HTMLResponse("<form method=post><input name=user><input name=password type=password></form>")
    form = await _form(request)
    user = form.get("user", "")[:64]
    if user in USERS and secrets.compare_digest(USERS[user], form.get("password", "")):
        token = secrets.token_urlsafe(24)
        SESSIONS[token] = user
        resp = RedirectResponse("/account", status_code=303)
        resp.set_cookie("sessionid", token, httponly=True, samesite="lax")
        resp.headers["X-SignalMoat-Auth"] = f"success; user={user}"
        _record(request, 303)
        return resp
    # Like many real apps: a failed sign-in is a 200 page with an error message.
    resp = HTMLResponse("<p>Invalid user name or password</p>", status_code=200)
    resp.headers["X-SignalMoat-Auth"] = f"failure; user={user or '-'}"
    _record(request, 200)
    return resp


async def account(request: Request) -> Response:
    user = _user_of(request)
    if user is None:
        _record(request, 401)
        return PlainTextResponse("sign in first", status_code=401)
    _record(request, 200)
    return HTMLResponse(f"<h1>Hello {user}</h1>")


async def signup(request: Request) -> Response:
    _record(request, 201)
    return JSONResponse({"created": True}, status_code=201)


async def mfa_add(request: Request) -> Response:
    if _user_of(request) is None:
        _record(request, 401)
        return PlainTextResponse("sign in first", status_code=401)
    _record(request, 200)
    return JSONResponse({"mfa_device": "added"})


async def device_approve(request: Request) -> Response:
    if _user_of(request) is None:
        _record(request, 401)
        return PlainTextResponse("sign in first", status_code=401)
    _record(request, 200)
    return JSONResponse({"device_code": "approved"})


async def checkout(request: Request) -> Response:
    _record(request, 200)
    return JSONResponse({"checkout": "ok"})


async def not_found(request: Request, exc: Exception) -> Response:
    _record(request, 404)
    return PlainTextResponse("not found", status_code=404)


app = Starlette(
    routes=[
        Route("/", home),
        Route("/products", products),
        Route("/products/{pid}", product),
        Route("/docs/{page}", docs),
        Route("/api/items", api_items),
        Route("/api/forms/contact", contact, methods=["POST"]),
        Route("/login", login, methods=["GET", "POST"]),
        Route("/account", account),
        Route("/signup", signup, methods=["POST"]),
        Route("/account/mfa/add", mfa_add, methods=["POST"]),
        Route("/oauth/device/approve", device_approve, methods=["POST"]),
        Route("/checkout", checkout, methods=["GET", "POST"]),
    ],
    exception_handlers={404: not_found},
)

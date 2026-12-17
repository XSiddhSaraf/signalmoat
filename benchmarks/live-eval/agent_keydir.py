"""HTTPS key directory for the evaluation's signing agent (https://agent.test:8443).

Serves /.well-known/http-message-signatures-directory with the agent's
Ed25519 public key as a JWK, the way a real Web Bot Auth signer publishes it.
Run with uvicorn and the TLS certificate that run_eval.py creates.
"""

from __future__ import annotations

import json
import os

from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Route


async def directory(request) -> Response:
    with open(os.environ["AGENT_JWK"], encoding="utf-8") as f:
        jwk = json.load(f)
    return Response(
        json.dumps({"keys": [jwk]}),
        media_type="application/http-message-signatures-directory+json",
    )


app = Starlette(routes=[Route("/.well-known/http-message-signatures-directory", directory)])

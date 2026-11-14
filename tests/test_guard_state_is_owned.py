import copy
from typing import Any, cast

import pytest
from fastapi import Depends, FastAPI, Request, WebSocket
from fastapi.testclient import TestClient
from guard_core.models import SecurityConfig
from starlette.types import ASGIApp, Receive, Scope, Send
from starlette.websockets import WebSocketDisconnect

from guard import SecurityMiddleware
from guard.adapters import GuardState, StarletteGuardRequest
from guard.asgi import PureASGISecurityMiddleware
from guard.websocket import guard_websocket

PEER = "203.0.113.5"


class PresetsTheState:
    """Another middleware, in front of the guard, that sets the attributes the
    engine reads from its state."""

    def __init__(self, app: ASGIApp, preset: dict[str, object]) -> None:
        self.app = app
        self.preset = preset

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            scope.setdefault("state", {}).update(self.preset)
        await self.app(scope, receive, send)


def _app(guard: type, preset: dict[str, object], **config: Any) -> FastAPI:
    base: dict[str, Any] = {
        "enable_redis": False,
        "enable_rate_limiting": False,
        "enable_ip_banning": False,
        "blacklist": [PEER],
    }
    app = FastAPI()
    guard_config = SecurityConfig(**{**base, **config})
    if guard is SecurityMiddleware:
        app.add_middleware(SecurityMiddleware, config=guard_config)
    else:
        app.add_middleware(PureASGISecurityMiddleware, config=guard_config)
    app.add_middleware(PresetsTheState, preset=preset)

    @app.websocket("/ws")
    async def socket(websocket: WebSocket, _: None = Depends(guard_websocket)) -> None:
        await websocket.accept()
        await websocket.send_text(str(getattr(websocket.state, "client_ip", None)))
        await websocket.close()

    @app.get("/who")
    async def who(request: Request) -> dict[str, object]:
        return {"client_ip": getattr(request.state, "client_ip", None)}

    return app


GUARDS = pytest.mark.parametrize(
    "guard", [SecurityMiddleware, PureASGISecurityMiddleware]
)
FOREIGN_VALUES = pytest.mark.parametrize(
    "preset",
    [
        {"client_ip": "127.0.0.1"},
        {"is_whitelisted": True},
        {"is_exempt": True},
        {"client_ip": "127.0.0.1", "is_whitelisted": True, "is_exempt": True},
    ],
    ids=["client_ip", "is_whitelisted", "is_exempt", "all"],
)


@GUARDS
@FOREIGN_VALUES
def test_a_value_another_middleware_set_on_the_state_does_not_bypass_the_blacklist(
    guard: type, preset: dict[str, object]
) -> None:
    with TestClient(_app(guard, preset), client=(PEER, 5000)) as client:
        assert client.get("/who").status_code == 403


@GUARDS
@FOREIGN_VALUES
def test_the_documented_attribute_reads_the_guards_own_value(
    guard: type, preset: dict[str, object]
) -> None:
    app = _app(guard, preset, blacklist=[])
    with TestClient(app, client=("198.51.100.7", 5000)) as client:
        answer = client.get("/who").json()
    assert answer == {"client_ip": "198.51.100.7"}


@FOREIGN_VALUES
def test_a_value_another_middleware_set_on_the_state_does_not_bypass_a_socket_blacklist(
    preset: dict[str, object],
) -> None:
    with TestClient(_app(SecurityMiddleware, preset), client=(PEER, 5000)) as client:
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws"):
                pass


def test_a_socket_reads_the_guards_own_client_ip() -> None:
    app = _app(SecurityMiddleware, {"client_ip": "127.0.0.1"}, blacklist=[])
    with TestClient(app, client=("198.51.100.7", 5000)) as client:
        with client.websocket_connect("/ws") as socket:
            assert socket.receive_text() == "198.51.100.7"


def test_the_state_is_built_once_per_guard_request_and_read_without_a_hook() -> None:
    request = Request({"type": "http", "headers": [], "state": {"client_ip": "x"}})
    guard_request = StarletteGuardRequest(request)
    assert guard_request.state is guard_request.state
    state = cast(Any, guard_request.state)
    assert "__getattr__" not in vars(GuardState)
    assert getattr(state, "client_ip", None) is None
    state.client_ip = PEER
    assert (state.client_ip, request.state.client_ip) == (PEER, PEER)
    del state.client_ip
    assert getattr(state, "client_ip", None) is None
    with pytest.raises(AttributeError):
        del state.client_ip


def test_a_copy_of_the_state_shares_its_values() -> None:
    request = Request({"type": "http", "headers": [], "state": {}})
    state = cast(Any, StarletteGuardRequest(request).state)
    state.client_ip = PEER
    duplicate = copy.copy(state)
    duplicate.is_whitelisted = True
    assert (state.is_whitelisted, duplicate.client_ip) == (True, PEER)
    assert request.state.is_whitelisted is True

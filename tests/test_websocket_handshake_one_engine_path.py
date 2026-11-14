"""An endpoint without route rules gets the same engine checks on the handshake as
one with them: the engine's IP and rate limit checks decide for every endpoint."""

from typing import Any

import pytest
from fastapi import Depends, FastAPI, WebSocket
from fastapi.testclient import TestClient
from guard_core.handlers import ratelimit_handler as ratelimit_handler_module
from guard_core.models import SecurityConfig
from starlette.websockets import WebSocketDisconnect

from guard import websocket as websocket_module
from guard.middleware import SecurityMiddleware
from guard.websocket import guard_websocket

CLIENT = ("127.0.0.1", 12345)


@pytest.fixture(autouse=True)
def _fresh_state() -> None:
    ratelimit_handler_module._by_ip_request_timestamps.clear()
    ratelimit_handler_module._by_ip_autoban_counts.clear()
    websocket_module._ws_detection_middlewares.clear()


def _app(**overrides: Any) -> FastAPI:
    settings: dict[str, Any] = {
        "enable_redis": False,
        "enable_agent": False,
        "enable_penetration_detection": False,
        "enable_rate_limiting": False,
        "ban_on_hostile_signals": False,
    }
    config = SecurityConfig(**{**settings, **overrides})
    app = FastAPI()
    app.add_middleware(SecurityMiddleware, config=config)

    @app.websocket("/ws")
    async def endpoint(
        websocket: WebSocket, _: None = Depends(guard_websocket)
    ) -> None:
        await websocket.accept()
        await websocket.send_text("hello")
        await websocket.close()

    @app.get("/http")
    async def http_endpoint() -> dict[str, str]:
        return {"hello": "http"}

    return app


def _connects(client: TestClient) -> bool:
    try:
        with client.websocket_connect("/ws") as websocket:
            text: str = websocket.receive_text()
            return text == "hello"
    except WebSocketDisconnect:
        return False


def test_an_endpoint_rate_limit_key_applies_to_the_handshake() -> None:
    app = _app(endpoint_rate_limits={"/ws": (1, 60)})

    with TestClient(app, client=CLIENT) as client:
        first = _connects(client)
        second = _connects(client)

    assert (first, second) == (True, False)


def test_handshakes_keep_a_global_budget_apart_from_http_requests() -> None:
    app = _app(enable_rate_limiting=True, rate_limit=1, rate_limit_window=60)

    with TestClient(app, client=CLIENT) as client:
        assert client.get("/http").status_code == 200
        assert client.get("/http").status_code == 429
        first = _connects(client)
        second = _connects(client)

    assert (first, second) == (True, False)

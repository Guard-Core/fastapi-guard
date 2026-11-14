"""The websocket handshake applies the route config of the endpoint to the IP, user
agent and rate limit checks the way the HTTP pipeline does: a decorator on a socket
endpoint (require_ip, block_user_agents, rate_limit, bypass) changes the verdict."""

from collections.abc import Callable
from typing import Any

import pytest
from fastapi import Depends, FastAPI, WebSocket
from fastapi.testclient import TestClient
from guard_core.handlers import ratelimit_handler as ratelimit_handler_module
from guard_core.handlers.ipban_handler import ip_ban_manager_for
from guard_core.models import SecurityConfig
from starlette.websockets import WebSocketDisconnect

from guard import SecurityDecorator, websocket as websocket_module
from guard.middleware import SecurityMiddleware
from guard.websocket import guard_websocket

LOCAL = "127.0.0.1"
OTHER = "198.51.100.9"
Decorate = Callable[[SecurityDecorator], Callable[..., Any]]


@pytest.fixture(autouse=True)
def _fresh_state() -> None:
    ratelimit_handler_module._by_ip_request_timestamps.clear()
    ratelimit_handler_module._by_ip_autoban_counts.clear()
    websocket_module._ws_detection_middlewares.clear()


def _config(**overrides: Any) -> SecurityConfig:
    settings: dict[str, Any] = {
        "enable_redis": False,
        "enable_agent": False,
        "enable_penetration_detection": False,
        "enable_rate_limiting": False,
        "ban_on_hostile_signals": False,
    }
    settings.update(overrides)
    return SecurityConfig(**settings)


def _app(config: SecurityConfig, decorate: Decorate | None = None) -> FastAPI:
    app = FastAPI()
    guard = SecurityDecorator(config)
    app.state.guard_decorator = guard
    app.add_middleware(SecurityMiddleware, config=config)

    async def endpoint(
        websocket: WebSocket, _: None = Depends(guard_websocket)
    ) -> None:
        await websocket.accept()
        await websocket.send_text("hello")
        await websocket.close()

    async def http_endpoint() -> dict[str, str]:
        return {"hello": "http"}

    if decorate is not None:
        endpoint = decorate(guard)(endpoint)
        http_endpoint = decorate(guard)(http_endpoint)
    app.websocket("/ws")(endpoint)
    app.get("/http")(http_endpoint)
    return app


def _socket(
    app: FastAPI, client: str = LOCAL, headers: dict[str, str] | None = None
) -> str:
    with TestClient(app, client=(client, 40000)) as test_client:
        try:
            with test_client.websocket_connect("/ws", headers=headers or {}) as socket:
                text: str = socket.receive_text()
                return "open:" + text
        except WebSocketDisconnect as closed:
            return f"closed:{closed.code}:{closed.reason}"


def _sockets(app: FastAPI, count: int = 2) -> list[str]:
    outcomes: list[str] = []
    with TestClient(app, client=(LOCAL, 40000)) as test_client:
        for _ in range(count):
            try:
                with test_client.websocket_connect("/ws") as socket:
                    outcomes.append("open:" + socket.receive_text())
            except WebSocketDisconnect as closed:
                outcomes.append(f"closed:{closed.code}:{closed.reason}")
    return outcomes


def _http(
    app: FastAPI, client: str = LOCAL, headers: dict[str, str] | None = None
) -> int:
    with TestClient(app, client=(client, 40000)) as test_client:
        status: int = test_client.get("/http", headers=headers or {}).status_code
        return status


def test_a_route_whitelist_refuses_a_client_outside_it_and_admits_one_inside() -> None:
    app = _app(_config(), lambda g: g.require_ip(whitelist=[OTHER]))

    assert _http(app, LOCAL) == 403
    assert _socket(app, LOCAL) == "closed:1008:IP not allowed"
    assert _http(app, OTHER) == 200
    assert _socket(app, OTHER) == "open:hello"


def test_a_route_blacklist_refuses_the_client_it_names_and_admits_others() -> None:
    app = _app(_config(), lambda g: g.require_ip(blacklist=[LOCAL]))

    assert _http(app, LOCAL) == 403
    assert _socket(app, LOCAL) == "closed:1008:IP not allowed"
    assert _http(app, OTHER) == 200
    assert _socket(app, OTHER) == "open:hello"


def test_a_route_whitelist_does_not_lift_the_global_blacklist() -> None:
    app = _app(_config(blacklist=[LOCAL]), lambda g: g.require_ip(whitelist=[LOCAL]))

    assert _http(app, LOCAL) == 403
    assert _socket(app, LOCAL) == "closed:1008:IP not allowed"


def test_a_route_whitelist_overrides_the_global_whitelist() -> None:
    app = _app(
        _config(whitelist=[LOCAL]), lambda g: g.require_ip(whitelist=[LOCAL, OTHER])
    )

    assert _http(app, OTHER) == 200
    assert _socket(app, OTHER) == "open:hello"


def test_a_route_bypass_of_the_ip_check_overrides_the_global_blacklist() -> None:
    app = _app(_config(blacklist=[LOCAL]), lambda g: g.bypass(["ip"]))

    assert _http(app, LOCAL) == 200
    assert _socket(app, LOCAL) == "open:hello"


def test_the_global_blacklist_still_refuses_an_endpoint_without_a_decorator() -> None:
    app = _app(_config(blacklist=[LOCAL]))

    assert _http(app, LOCAL) == 403
    assert _socket(app, LOCAL) == "closed:1008:IP not allowed"


@pytest.mark.parametrize(
    "decorate",
    [
        None,
        lambda g: g.require_ip(whitelist=[OTHER]),
        lambda g: g.require_ip(blacklist=[LOCAL]),
        lambda g: g.bypass(["ip"]),
    ],
    ids=["no-decorator", "route-whitelist", "route-blacklist", "bypass-ip"],
)
def test_a_banned_client_stays_refused_whatever_the_route_declares(
    decorate: Decorate | None,
) -> None:
    config = _config(enable_ip_banning=True)
    app = _app(config, decorate)
    with TestClient(app, client=(OTHER, 40000)) as client:
        assert client.portal is not None
        client.portal.call(ip_ban_manager_for(config).ban_ip, OTHER, 300, "test")

        assert client.get("/http").status_code == 403
        with pytest.raises(WebSocketDisconnect) as closed:
            with client.websocket_connect("/ws"):
                pass
    assert closed.value.reason == "IP banned"


def test_a_route_user_agent_block_refuses_the_agent_it_names() -> None:
    app = _app(_config(), lambda g: g.block_user_agents(["badbot"]))
    bad, good = {"User-Agent": "badbot/1.0"}, {"User-Agent": "goodbot/1.0"}

    assert _http(app, headers=bad) == 403
    assert _socket(app, headers=bad) == "closed:1008:User agent not allowed"
    assert _http(app, headers=good) == 200
    assert _socket(app, headers=good) == "open:hello"


def test_a_route_rate_limit_stricter_than_the_global_one_refuses_the_second() -> None:
    config = _config(enable_rate_limiting=True, rate_limit=100)
    app = _app(config, lambda g: g.rate_limit(requests=1, window=60))

    assert [_http(app), _http(app)] == [200, 429]
    assert _sockets(_app(config, lambda g: g.rate_limit(requests=1, window=60))) == [
        "open:hello",
        "closed:1008:Rate limit exceeded",
    ]


def test_a_route_bypass_of_the_rate_limit_check_admits_the_second() -> None:
    config = _config(enable_rate_limiting=True, rate_limit=1)
    app = _app(config, lambda g: g.bypass(["rate_limit"]))

    assert _socket(app) == "open:hello"
    assert _socket(app) == "open:hello"


def test_the_global_rate_limit_still_applies_without_a_decorator() -> None:
    app = _app(_config(enable_rate_limiting=True, rate_limit=1))

    assert _socket(app) == "open:hello"
    assert _socket(app) == "closed:1008:Rate limit exceeded"

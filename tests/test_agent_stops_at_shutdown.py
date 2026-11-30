"""The guard agent is stopped when the app shuts down, so what it buffered is
flushed, its liveness key is deleted and `agent_stop_timeout` acts (LEDGER 6.1371)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from guard_agent import GuardAgentHandler
from guard_agent._buffer_liveness import LIVENESS_NAMESPACE
from guard_agent.models import SecurityEvent
from guard_agent.transport import HTTPTransport
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.handlers.redis_handler import RedisManager
from guard_core.models import SecurityConfig
from guard_core.protocols.agent_protocol import AgentHandlerProtocol

from guard._middleware_state import get_state
from guard.asgi import PureASGISecurityMiddleware
from guard.lifespan import _find_security_middleware, guard_lifespan
from guard.middleware import SecurityMiddleware
from tests.redis_isolation import REDIS_URL

MiddlewareClass = type[SecurityMiddleware] | type[PureASGISecurityMiddleware]


def _find_middleware(app: FastAPI) -> SecurityMiddleware:
    middleware = _find_security_middleware(app)
    assert middleware is not None
    return middleware


@dataclass
class AgentWire:
    events: list[SecurityEvent] = field(default_factory=list)
    stops: int = 0


@pytest.fixture
def agent_wire(monkeypatch: pytest.MonkeyPatch) -> Iterator[AgentWire]:
    wire = AgentWire()
    monkeypatch.setattr(GuardAgentHandler, "_instance", None)

    async def nothing(self: HTTPTransport) -> None:
        return None

    async def accept_events(
        self: HTTPTransport, events: list[SecurityEvent], *payload: object
    ) -> bool:
        wire.events.extend(events)
        return True

    async def accept_other(self: HTTPTransport, *payload: object) -> bool:
        return True

    monkeypatch.setattr(HTTPTransport, "initialize", nothing)
    monkeypatch.setattr(HTTPTransport, "close", nothing)
    monkeypatch.setattr(HTTPTransport, "_send_events_trimming", accept_events)
    monkeypatch.setattr(HTTPTransport, "_send_metrics_trimming", accept_other)
    monkeypatch.setattr(HTTPTransport, "send_status", accept_other)
    stop = GuardAgentHandler.stop

    async def counted_stop(self: GuardAgentHandler) -> None:
        wire.stops += 1
        await stop(self)

    monkeypatch.setattr(GuardAgentHandler, "stop", counted_stop)
    yield wire


def _config(stop_timeout: float | None = None) -> SecurityConfig:
    return SecurityConfig(
        enable_redis=False,
        enable_agent=True,
        agent_api_key="sk-test-0123456789",
        agent_stop_timeout=stop_timeout,
        enable_rate_limiting=False,
        enable_ip_banning=False,
        blocked_user_agents=["badbot"],
    )


def _redis_config(prefix: str) -> SecurityConfig:
    return SecurityConfig(
        enable_redis=True,
        redis_url=REDIS_URL,
        redis_prefix=prefix,
        enable_agent=True,
        agent_api_key="sk-test-0123456789",
        enable_rate_limiting=False,
        enable_ip_banning=False,
        blocked_user_agents=["badbot"],
    )


def _app(
    config: SecurityConfig,
    *,
    lifespan: bool,
    middleware: MiddlewareClass = SecurityMiddleware,
) -> FastAPI:
    app = FastAPI(lifespan=guard_lifespan) if lifespan else FastAPI()
    app.add_middleware(middleware, config=config)

    @app.get("/")
    def root() -> dict[str, bool]:
        return {"ok": True}

    return app


def _blocked_request(client: TestClient) -> None:
    assert client.get("/", headers={"user-agent": "badbot"}).status_code == 403


@pytest.mark.parametrize("middleware", [SecurityMiddleware, PureASGISecurityMiddleware])
def test_the_lifespan_shutdown_stops_the_agent_once_and_sends_what_it_buffered(
    agent_wire: AgentWire, middleware: MiddlewareClass
) -> None:
    app = _app(_config(), lifespan=True, middleware=middleware)
    with TestClient(app) as client:
        _blocked_request(client)
        assert agent_wire.events == []
    assert agent_wire.stops == 1
    assert [event.endpoint for event in agent_wire.events] == ["/"]


def test_the_lifespan_stops_the_agent_before_it_ends_itself(
    agent_wire: AgentWire,
) -> None:
    stops_when_the_lifespan_ended: list[int] = []

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with guard_lifespan(app):
            yield
        stops_when_the_lifespan_ended.append(agent_wire.stops)

    app = FastAPI(lifespan=lifespan)
    app.add_middleware(SecurityMiddleware, config=_config())
    with TestClient(app):
        pass
    assert stops_when_the_lifespan_ended == [1]


@pytest.mark.parametrize("middleware", [SecurityMiddleware, PureASGISecurityMiddleware])
def test_an_app_without_guard_lifespan_stops_the_agent_at_shutdown_complete(
    agent_wire: AgentWire, middleware: MiddlewareClass
) -> None:
    app = _app(_config(), lifespan=False, middleware=middleware)
    with TestClient(app) as client:
        _blocked_request(client)
        assert agent_wire.stops == 0
    assert agent_wire.stops == 1
    assert [event.endpoint for event in agent_wire.events] == ["/"]


def test_the_agent_is_stopped_once_when_the_lifespan_and_the_middleware_both_stop_it(
    agent_wire: AgentWire,
) -> None:
    config = _config()
    first = _app(config, lifespan=True)
    second = _app(config, lifespan=False)
    with TestClient(first) as first_client:
        _blocked_request(first_client)
        with TestClient(second) as second_client:
            _blocked_request(second_client)
        assert agent_wire.stops == 0
    assert agent_wire.stops == 1


def test_apps_sharing_a_config_stop_the_agent_when_the_last_lifespan_ends(
    agent_wire: AgentWire,
) -> None:
    config = _config()
    first, second = _app(config, lifespan=True), _app(config, lifespan=True)
    with TestClient(second) as second_client:
        with TestClient(first) as first_client:
            _blocked_request(first_client)
            _blocked_request(second_client)
        assert agent_wire.stops == 0
        assert agent_wire.events == []
    assert agent_wire.stops == 1
    assert len(agent_wire.events) == 2


def test_the_agents_last_redis_delete_comes_before_redis_is_closed(
    agent_wire: AgentWire, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, object]] = []
    delete, close = RedisManager.delete, RedisManager.close

    async def recording_delete(self: RedisManager, namespace: str, *keys: str) -> None:
        calls.append(("delete", namespace))
        await delete(self, namespace, *keys)

    async def recording_close(self: RedisManager) -> None:
        calls.append(("close", None))
        await close(self)

    monkeypatch.setattr(RedisManager, "delete", recording_delete)
    monkeypatch.setattr(RedisManager, "close", recording_close)
    config = _redis_config("test:fastapi_guard:agent_stop:")
    with TestClient(_app(config, lifespan=True)) as client:
        _blocked_request(client)
    names = [name for name, _ in calls]
    assert ("delete", LIVENESS_NAMESPACE) in calls
    assert "close" in names
    assert max(i for i, name in enumerate(names) if name == "delete") < names.index(
        "close"
    )


def _failing_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fail(self: HandlerInitializer, **_: object) -> None:
        raise RuntimeError("the agent stop failed")

    monkeypatch.setattr(HandlerInitializer, "shutdown_agent_integrations", fail)


def test_a_stop_that_raises_still_releases_redis_and_the_app(
    agent_wire: AgentWire, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed: list[bool] = []
    close = RedisManager.close

    async def recording_close(self: RedisManager) -> None:
        closed.append(True)
        await close(self)

    monkeypatch.setattr(RedisManager, "close", recording_close)
    _failing_stop(monkeypatch)
    config = _redis_config("test:fastapi_guard:agent_stop_raises:")
    app = _app(config, lifespan=True)
    with pytest.raises(RuntimeError, match="the agent stop failed"):
        with TestClient(app) as client:
            client.get("/")
            assert get_state(config, None, app) is not None
    assert closed
    assert get_state(config, None, app) is None


def test_a_stop_that_never_returns_does_not_hang_the_shutdown(
    agent_wire: AgentWire,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def hang(self: GuardAgentHandler) -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(GuardAgentHandler, "stop", hang)
    config = _config(stop_timeout=0.05)
    app = _app(config, lifespan=True)
    with caplog.at_level(logging.WARNING):
        with TestClient(app) as client:
            client.get("/")
    assert get_state(config, None, app) is None
    assert "did not finish stopping" in caplog.text


def test_a_stop_cut_at_its_bound_is_not_repeated_by_the_middleware_twin(
    agent_wire: AgentWire,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def hang(self: GuardAgentHandler) -> None:
        agent_wire.stops += 1
        await asyncio.Event().wait()

    monkeypatch.setattr(GuardAgentHandler, "stop", hang)
    app = _app(_config(stop_timeout=0.05), lifespan=True)
    with caplog.at_level(logging.WARNING):
        with TestClient(app) as client:
            client.get("/")
    assert agent_wire.stops == 1
    assert caplog.text.count("did not finish stopping") == 1


def test_an_overrun_is_logged_once_by_the_adapter_not_by_the_engine(
    agent_wire: AgentWire,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def hang(self: GuardAgentHandler) -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(GuardAgentHandler, "stop", hang)
    config = _config(stop_timeout=0.05)
    app = _app(config, lifespan=True)
    with caplog.at_level(logging.WARNING):
        with TestClient(app) as client:
            client.get("/")
            adapter_logger = _find_middleware(app).logger.name
    lines = [r for r in caplog.records if "did not finish stopping" in r.getMessage()]
    assert [(r.name, Path(r.pathname).name) for r in lines] == [
        (adapter_logger, "lifespan.py")
    ]


@pytest.mark.parametrize("middleware", [SecurityMiddleware, PureASGISecurityMiddleware])
def test_a_handler_without_a_config_is_bound_by_agent_stop_timeout(
    agent_wire: AgentWire,
    monkeypatch: pytest.MonkeyPatch,
    middleware: MiddlewareClass,
) -> None:
    bounds: list[float] = []
    real_wait_for = asyncio.wait_for

    async def spy(awaitable: Awaitable[object], timeout: float | None) -> object:
        if "NoConfigAgent.stop" not in getattr(awaitable, "__qualname__", ""):
            return await real_wait_for(awaitable, timeout)
        assert timeout is not None
        bounds.append(timeout)
        return await real_wait_for(awaitable, 0.02)

    class NoConfigAgent:
        async def stop(self) -> None:
            await asyncio.Event().wait()

    monkeypatch.setattr(asyncio, "wait_for", spy)
    app = _app(_config(stop_timeout=2.0), lifespan=True, middleware=middleware)
    with TestClient(app) as client:
        client.get("/")
        composite = _find_middleware(app).handler_initializer.composite_handler
        assert composite is not None
        composite._handlers = [cast(AgentHandlerProtocol, NoConfigAgent())]
    assert bounds == [3.0]

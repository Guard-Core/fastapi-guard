"""The agent is stopped by the last app that holds it, once, within its own timeout:
not by the last app of the config, and not twice on the timeout path
(LEDGER 6.1374, 6.1375)."""

from __future__ import annotations

import asyncio
import logging
import os
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from guard_agent import GuardAgentHandler
from guard_agent.models import SecurityEvent
from guard_agent.transport import HTTPTransport
from guard_core.decorators import SecurityDecorator
from guard_core.models import SecurityConfig

from guard.asgi import PureASGISecurityMiddleware
from guard.lifespan import guard_lifespan
from guard.middleware import SecurityMiddleware

MiddlewareClass = type[SecurityMiddleware] | type[PureASGISecurityMiddleware]


@dataclass
class AgentWire:
    events: list[SecurityEvent] = field(default_factory=list)
    stopped: Counter[int] = field(default_factory=Counter)

    @property
    def stops(self) -> int:
        return sum(self.stopped.values())


def _patch_the_wire(monkeypatch: pytest.MonkeyPatch, wire: AgentWire) -> None:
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


@pytest.fixture
def agent_wire(monkeypatch: pytest.MonkeyPatch) -> Iterator[AgentWire]:
    """One agent per process, as guard-agent builds it."""
    wire = AgentWire()
    monkeypatch.setattr(GuardAgentHandler, "_instance", None)
    _patch_the_wire(monkeypatch, wire)
    stop = GuardAgentHandler.stop

    async def counted_stop(self: GuardAgentHandler) -> None:
        wire.stopped[id(self)] += 1
        await stop(self)

    monkeypatch.setattr(GuardAgentHandler, "stop", counted_stop)
    yield wire


@pytest.fixture
def one_agent_per_warm_state(
    agent_wire: AgentWire, monkeypatch: pytest.MonkeyPatch
) -> AgentWire:
    """Each warm state builds its own agent, as two processes' agents would be."""

    def fresh(cls: type[GuardAgentHandler], config: object) -> GuardAgentHandler:
        agent = object.__new__(cls)
        agent._initialized = False
        agent._owner_pid = os.getpid()
        return agent

    monkeypatch.setattr(GuardAgentHandler, "__new__", fresh)
    return agent_wire


def _config() -> SecurityConfig:
    return SecurityConfig(
        enable_redis=False,
        enable_agent=True,
        agent_api_key="sk-test-0123456789",
        agent_stop_timeout=0.05,
        enable_rate_limiting=False,
        enable_ip_banning=False,
        blocked_user_agents=["badbot"],
    )


def _app(
    config: SecurityConfig,
    *,
    lifespan: bool,
    decorated: bool = False,
    middleware: MiddlewareClass = SecurityMiddleware,
) -> FastAPI:
    app = FastAPI(lifespan=guard_lifespan) if lifespan else FastAPI()
    if decorated:
        app.state.guard_decorator = SecurityDecorator(config)
    app.add_middleware(middleware, config=config)

    @app.get("/")
    def root() -> dict[str, bool]:
        return {"ok": True}

    return app


def _blocked_request(client: TestClient) -> None:
    assert client.get("/", headers={"user-agent": "badbot"}).status_code == 403


def test_two_apps_on_one_config_with_different_decorators_flush_both_agents_once(
    one_agent_per_warm_state: AgentWire,
) -> None:
    wire = one_agent_per_warm_state
    config = _config()
    first = _app(config, lifespan=True, decorated=True)
    second = _app(config, lifespan=True, decorated=True)
    with TestClient(second) as second_client:
        with TestClient(first) as first_client:
            _blocked_request(first_client)
            _blocked_request(second_client)
            assert wire.events == []
    assert sorted(wire.stopped.values()) == [1, 1]
    assert len(wire.events) == 2


@pytest.mark.parametrize("middleware", [SecurityMiddleware, PureASGISecurityMiddleware])
def test_apps_sharing_an_agent_without_guard_lifespan_stop_it_after_the_second(
    agent_wire: AgentWire, middleware: MiddlewareClass
) -> None:
    config = _config()
    first = _app(config, lifespan=False, middleware=middleware)
    second = _app(config, lifespan=False, middleware=middleware)
    with TestClient(second) as second_client:
        with TestClient(first) as first_client:
            _blocked_request(first_client)
            _blocked_request(second_client)
        stops_after_the_first_app_ended = agent_wire.stops
    assert stops_after_the_first_app_ended == 0
    assert agent_wire.stops == 1
    assert len(agent_wire.events) == 2


def test_one_agent_shared_by_two_decorators_is_stopped_after_the_last_of_them(
    agent_wire: AgentWire,
) -> None:
    config = _config()
    first = _app(config, lifespan=True, decorated=True)
    second = _app(config, lifespan=True, decorated=True)
    with TestClient(second) as second_client:
        with TestClient(first) as first_client:
            _blocked_request(first_client)
        stops_after_the_first_app_ended = agent_wire.stops
        _blocked_request(second_client)
    assert stops_after_the_first_app_ended == 0
    assert agent_wire.stops == 1
    assert len(agent_wire.events) == 2


def test_the_second_warm_state_still_reaches_its_agent_after_the_first_stopped(
    one_agent_per_warm_state: AgentWire,
) -> None:
    wire = one_agent_per_warm_state
    config = _config()
    first = _app(config, lifespan=True, decorated=True)
    second = _app(config, lifespan=True, decorated=True)
    with TestClient(second) as second_client:
        with TestClient(first) as first_client:
            _blocked_request(first_client)
        assert len(wire.events) == 1
        _blocked_request(second_client)
        assert wire.stops == 1
    assert sorted(wire.stopped.values()) == [1, 1]
    assert len(wire.events) == 2

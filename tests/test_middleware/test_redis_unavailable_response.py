import os

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from guard_core.exceptions import GuardRedisError
from guard_core.handlers.ipban_handler import reset_global_state
from guard_core.handlers.ratelimit_handler import RateLimitManager
from guard_core.handlers.redis_handler import RedisManager
from guard_core.models import SecurityConfig

from guard import SecurityDecorator
from guard._middleware_state import clear_state_registry
from guard.lifespan import guard_lifespan
from guard.middleware import SecurityMiddleware
from tests.test_decorators.test_middleware_integration import (
    REDIS_PREFIX,
    config_for_setter,
    guarded_app,
)

REDIS_URL = os.getenv("REDIS_URL") or "redis://localhost:6379"

DEAD_REDIS_URL = "redis://127.0.0.1:6399"


def _app_with_dead_redis() -> FastAPI:
    config = SecurityConfig(redis_url=DEAD_REDIS_URL)
    app = FastAPI()
    app.add_middleware(SecurityMiddleware, config=config)

    @app.get("/")
    async def root() -> dict[str, bool]:
        return {"ok": True}

    return app


def test_requests_get_503_with_retry_after_while_redis_is_unreachable() -> None:
    app = _app_with_dead_redis()

    with TestClient(app, client=("127.0.0.1", 12345)) as client:
        for _ in range(3):
            response = client.get("/")
            assert response.status_code == 503
            assert response.headers["Retry-After"] == "5"


def test_next_request_succeeds_once_redis_initialization_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _app_with_dead_redis()

    with TestClient(app, client=("127.0.0.1", 12345)) as client:
        first = client.get("/")
        assert first.status_code == 503

        real_initialize = RedisManager.initialize

        async def _fake_initialize(self: RedisManager) -> None:
            self.config.redis_url = REDIS_URL
            await real_initialize(self)

        monkeypatch.setattr(RedisManager, "initialize", _fake_initialize)

        second = client.get("/")
        assert second.status_code == 200

        assert client.portal is not None
        client.portal.call(RedisManager(SecurityConfig()).close)


def test_lifespan_warmer_logs_and_continues_when_redis_is_unreachable_at_startup() -> (
    None
):
    config = SecurityConfig(redis_url=DEAD_REDIS_URL)
    app = FastAPI(lifespan=guard_lifespan)
    app.add_middleware(SecurityMiddleware, config=config)

    @app.get("/")
    async def root() -> dict[str, bool]:
        return {"ok": True}

    with TestClient(app, client=("127.0.0.1", 12345)) as client:
        response = client.get("/")
        assert response.status_code == 503
        assert response.headers["Retry-After"] == "5"


async def _redis_away_then_back(
    call: str, fail_open: bool, monkeypatch: pytest.MonkeyPatch
) -> list[tuple[int, str | None]]:
    await reset_global_state()
    clear_state_registry()
    RateLimitManager._instance = None
    there = False
    real_initialize = RedisManager.initialize
    config = config_for_setter(
        enable_redis=True,
        redis_url=REDIS_URL,
        redis_prefix=f"{REDIS_PREFIX}{call}:",
        redis_fail_open=fail_open,
    )
    decorator = SecurityDecorator(config)
    app, live = guarded_app(
        config,
        decorator,
        {
            "login": lambda d: d.require_auth(type="bearer"),
            "page": lambda d: d.usage_monitor(max_calls=4, window=600, action="ban"),
        },
        through_state=call == "state",
    )

    async def initialize(self: RedisManager) -> None:
        if call == "during":
            live.set_decorator_handler(decorator)
        if not there:
            self._redis = None
            raise GuardRedisError(503, "Redis connection failed")
        await real_initialize(self)

    monkeypatch.setattr(RedisManager, "initialize", initialize)
    if call == "before":
        live.set_decorator_handler(decorator)
    transport = httpx.ASGITransport(app=app, client=("203.0.113.9", 1))
    async with httpx.AsyncClient(
        transport=transport, base_url="http://app.test"
    ) as client:

        async def get(path: str) -> tuple[int, str | None]:
            response = await client.get(path)
            return response.status_code, response.headers.get("Retry-After")

        await get("/plain")
        if call == "after":
            live.set_decorator_handler(decorator)
        away = [await get("/login"), *[await get("/page") for _ in range(3)]]
        there = True
        back = [await get("/login"), *[await get("/page") for _ in range(6)]]
    assert live.redis_handler is not None
    await live.redis_handler.close()
    return away + back


@pytest.mark.parametrize("fail_open", [True, False])
@pytest.mark.parametrize("call", ["state", "before", "during", "after"])
async def test_route_rules_hold_when_redis_is_away_at_start_and_back_later(
    call: str, fail_open: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers = await _redis_away_then_back(call, fail_open, monkeypatch)

    assert answers[0] == ((401, None) if fail_open else (503, "5"))
    assert answers[4] == (401, None)
    assert answers[-1] == (403, None)
    if call != "state":
        assert answers == await _redis_away_then_back("state", fail_open, monkeypatch)

import asyncio
import os
from collections.abc import Callable
from typing import Any, cast
from unittest.mock import AsyncMock, Mock, patch

import httpx
import pytest
from fastapi import Depends, FastAPI, Request, Response, WebSocket
from fastapi.routing import APIRoute
from guard_agent.client import GuardAgentHandler
from guard_core.decorators.base import RouteConfig
from guard_core.detection_result import DetectionResult
from guard_core.handlers.behavior_handler import BehaviorRule
from guard_core.handlers.cloud_handler import cloud_handler
from guard_core.handlers.ipban_handler import reset_global_state
from guard_core.handlers.ratelimit_handler import RateLimitManager
from guard_core.handlers.redis_handler import RedisManager
from guard_core.protocols import GuardResponse
from guard_core.protocols.middleware_protocol import GuardMiddlewareProtocol
from guard_core.utils import extract_client_ip
from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse

from guard import SecurityConfig, SecurityDecorator, guard_websocket
from guard._middleware_state import clear_state_registry
from guard.adapters import StarletteGuardResponse
from guard.lifespan import guard_lifespan
from guard.middleware import SecurityMiddleware

REDIS_URL = os.getenv("REDIS_URL") or "redis://localhost:6379"
REDIS_PREFIX = os.getenv("REDIS_PREFIX") or "test:fastapi_guard:"


def _http_scope(
    *, path: str = "/test", headers: list[tuple[bytes, bytes]] | None = None
) -> dict:
    return {
        "type": "http",
        "method": "GET",
        "path": path,
        "root_path": "",
        "query_string": b"",
        "headers": headers or [],
        "client": ("127.0.0.1", 5555),
        "scheme": "http",
        "server": ("testserver", 80),
        "state": {},
    }


async def test_set_decorator_handler() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    decorator = SecurityDecorator(config)
    middleware.set_decorator_handler(decorator)

    assert middleware.guard_decorator is decorator

    middleware.set_decorator_handler(None)
    assert middleware.guard_decorator is None


Wire = Callable[[SecurityDecorator], Callable[..., Any]]


class _Geo:
    is_initialized = True
    initialize = initialize_redis = initialize_agent = refresh = close = AsyncMock()

    def get_country(self, ip: str) -> str:
        return "CN"

    def check_country_access(
        self,
        ip: str,
        blocked_countries: list[str],
        whitelist_countries: list[str] | None = None,
    ) -> tuple[bool, str]:
        return True, "CN"


def config_for_setter(**options: Any) -> SecurityConfig:
    options = {
        "enable_redis": False,
        "enforce_https": False,
        "rate_limit": 10**6,
        "auto_ban_threshold": 10**6,
        **options,
    }
    return SecurityConfig(**options)


def _view(name: str) -> Callable[[], dict]:
    def view() -> dict:
        return {}

    view.__name__ = view.__qualname__ = f"page_{name}"
    return view


def guarded_app(
    config: SecurityConfig,
    decorator: SecurityDecorator,
    rules: dict[str, Wire],
    *,
    through_state: bool = False,
    lifespan: Any = None,
) -> tuple[FastAPI, SecurityMiddleware]:
    app = FastAPI(lifespan=lifespan)
    app.add_api_route("/plain", _view("plain"))
    for name, rule in rules.items():
        app.add_api_route(
            f"/{name}", rule(decorator)(_view(name)), methods=["GET", "POST"]
        )
    if through_state:
        app.state.guard_decorator = decorator
    app.add_middleware(SecurityMiddleware, config=config)
    app.middleware_stack = app.build_middleware_stack()
    live: Any = app.middleware_stack
    while not isinstance(live, SecurityMiddleware):
        live = live.app
    return app, live


async def ask(
    app: FastAPI,
    path: str,
    visitor: str = "203.0.113.1",
    method: str = "GET",
    **request: Any,
) -> int:
    transport = httpx.ASGITransport(
        app=app, client=(visitor, 1), raise_app_exceptions=False
    )
    async with httpx.AsyncClient(
        transport=transport, base_url="http://app.test"
    ) as client:
        return (await client.request(method, path, **request)).status_code


async def _refuse(request: Any) -> StarletteGuardResponse:
    return StarletteGuardResponse(PlainTextResponse("no", status_code=418))


_ATTACK = {"params": {"q": "<script>alert(1)</script>"}}
_EVERY_RULE: dict[str, tuple[Wire, dict[str, Any]]] = {
    "require_ip": (lambda d: d.require_ip(whitelist=["198.51.100.1"]), {}),
    "block_countries": (lambda d: d.block_countries(["CN"]), {}),
    "allow_countries": (lambda d: d.allow_countries(["US"]), {}),
    "block_clouds": (lambda d: d.block_clouds(["AWS"]), {}),
    "time_window": (lambda d: d.time_window("00:00", "00:00"), {}),
    "honeypot_detection": (
        lambda d: d.honeypot_detection(["trap"]),
        {"method": "POST", "data": {"trap": "x"}},
    ),
    "require_https": (lambda d: d.require_https(), {}),
    "require_auth": (lambda d: d.require_auth(type="bearer"), {}),
    "api_key_auth": (lambda d: d.api_key_auth(), {}),
    "require_authorization_header": (
        lambda d: d.require_authorization_header(),
        {},
    ),
    "require_headers": (lambda d: d.require_headers({"X-Staff": "required"}), {}),
    "block_user_agents": (
        lambda d: d.block_user_agents(["httpx"]),
        {"headers": {"User-Agent": "httpx"}},
    ),
    "content_type_filter": (
        lambda d: d.content_type_filter(["application/json"]),
        {"method": "POST", "content": b"a", "headers": {"Content-Type": "text/plain"}},
    ),
    "max_request_size": (
        lambda d: d.max_request_size(3),
        {"method": "POST", "content": b"abcdef"},
    ),
    "require_referrer": (
        lambda d: d.require_referrer(["app.test"]),
        {"headers": {"Referer": "https://evil.example/"}},
    ),
    "custom_validation": (lambda d: d.custom_validation(_refuse), {}),
    "rate_limit": (lambda d: d.rate_limit(requests=2, window=60), {}),
    "geo_rate_limit": (lambda d: d.geo_rate_limit({"CN": (2, 60)}), {}),
    "usage_monitor": (
        lambda d: d.usage_monitor(max_calls=2, window=60, action="ban"),
        {},
    ),
    "return_monitor": (
        lambda d: d.return_monitor(
            "status:200", max_occurrences=2, window=60, action="ban"
        ),
        {},
    ),
    "behavior_analysis": (
        lambda d: d.behavior_analysis([BehaviorRule("usage", 2, 60, action="ban")]),
        {},
    ),
    "suspicious_frequency": (
        lambda d: d.suspicious_frequency(max_frequency=0.04, window=60, action="ban"),
        {},
    ),
    "bypass": (lambda d: d.bypass(["penetration"]), _ATTACK),
    "suspicious_detection": (
        lambda d: d.suspicious_detection(enabled=False),
        _ATTACK,
    ),
    "detection_exclusion": (lambda d: d.detection_exclusion(params={"q"}), _ATTACK),
}


async def _ask_five_times(place: str, call: str, rule: str) -> list[int]:
    await reset_global_state()
    clear_state_registry()
    RateLimitManager._instance = None
    wire, request = _EVERY_RULE[rule]
    # The scan is by far the slowest step, so only the rules that steer it run it.
    config = config_for_setter(
        geo_ip_handler=_Geo(),
        blocked_countries=["ZZ"],
        enable_penetration_detection=request is _ATTACK,
    )
    decorator = SecurityDecorator(config)
    # "state-late": the rules stand on app.state and the setter gets an empty
    # decorator. "setter-late": the other way round.
    rules_on, _, moment = call.rpartition("-")
    app, live = guarded_app(
        config,
        decorator,
        {rule: wire},
        through_state=call == "state" or rules_on == "state",
        lifespan=guard_lifespan if place == "lifespan" else None,
    )
    given = SecurityDecorator(config) if rules_on == "state" else decorator
    if rules_on == "setter":
        app.state.guard_decorator = SecurityDecorator(config)
    if place == "shared":
        other, _ = guarded_app(config, decorator, {})
        await ask(other, "/plain", "203.0.113.201")
    async with app.router.lifespan_context(app):
        if moment == "early":
            live.set_decorator_handler(given)
        await ask(app, "/plain", "203.0.113.200")
        if moment == "late":
            live.set_decorator_handler(given)
        return [await ask(app, f"/{rule}", **request) for _ in range(5)]


@pytest.fixture
def offline_clouds(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    refresh = AsyncMock()
    monkeypatch.setattr(cloud_handler, "refresh", refresh)
    monkeypatch.setattr(cloud_handler, "refresh_async", refresh)
    monkeypatch.setattr(
        type(cloud_handler),
        "is_cloud_ip",
        lambda self, ip, providers=None: bool(providers),
    )
    return refresh


_TWO_DECORATOR_CALLS = ["state-early", "state-late", "setter-early", "setter-late"]
_SETTER_CASES = [
    (place, call, rule)
    for place in ["one", "shared", "lifespan"]
    for call in ["early", "late", *_TWO_DECORATOR_CALLS]
    for rule in _EVERY_RULE
    if place == "one"
    or call not in _TWO_DECORATOR_CALLS
    or rule in ["require_auth", "rate_limit", "usage_monitor"]
]


@pytest.mark.parametrize(("place", "call", "rule"), _SETTER_CASES)
async def test_setter_puts_every_route_rule_in_force(
    place: str, call: str, rule: str, offline_clouds: AsyncMock
) -> None:
    expected = await _ask_five_times("one", "state", rule)

    assert await _ask_five_times(place, call, rule) == expected


_LOGIN: dict[str, Wire] = {"login": lambda d: d.require_auth(type="bearer")}


@pytest.mark.parametrize("moment", ["during_start", "after_start", "called_twice"])
async def test_setter_with_requests_in_flight_refuses_them_all(moment: str) -> None:
    config = config_for_setter()
    first_decorator, final_decorator = SecurityDecorator(config), None
    final_rules, headers = _LOGIN, {}
    app, live = guarded_app(config, first_decorator, _LOGIN)
    if moment == "called_twice":
        final_rules = {"login": lambda d: d.require_headers({"X-Staff": "required"})}
        headers = {"Authorization": "Bearer t"}
        final_decorator = SecurityDecorator(config)
        final_rules["login"](final_decorator)(cast(APIRoute, app.routes[-1]).endpoint)
    reference_config = config_for_setter()
    reference, _ = guarded_app(
        reference_config,
        SecurityDecorator(reference_config),
        final_rules,
        through_state=True,
    )
    expected = await ask(reference, "/login", headers=headers)
    whole, reached, go_on = (
        SecurityMiddleware.initialize,
        asyncio.Event(),
        asyncio.Event(),
    )
    starts = []

    async def held(self: SecurityMiddleware) -> None:
        starts.append(self)
        await whole(self)
        reached.set()
        await go_on.wait()

    with patch.object(SecurityMiddleware, "initialize", held):
        first = asyncio.create_task(ask(app, "/plain"))
        await reached.wait()
        if moment != "during_start":
            go_on.set()
            await first
        live.set_decorator_handler(first_decorator)
        if final_decorator is not None:
            live.set_decorator_handler(final_decorator)
        many = [
            asyncio.create_task(ask(app, "/login", headers=headers)) for _ in range(20)
        ]
        asyncio.get_running_loop().call_soon(go_on.set)
        answers = await asyncio.gather(*many)
        await first

    assert expected != 200
    assert answers == [expected] * 20
    assert starts == [live]


async def _two_processes_one_redis(
    wiring: str, monkeypatch: pytest.MonkeyPatch
) -> tuple[list[int], int]:
    await reset_global_state()
    clear_state_registry()
    prefix = f"{REDIS_PREFIX}{wiring}:"
    rules: dict[str, Wire] = {
        "page": lambda d: d.usage_monitor(max_calls=5, window=600, action="ban")
    }
    guards = []
    for _ in range(2):
        monkeypatch.setattr(RedisManager, "_instance", None)
        config = config_for_setter(
            enable_redis=True, redis_url=REDIS_URL, redis_prefix=prefix
        )
        decorator = SecurityDecorator(config)
        app, live = guarded_app(
            config, decorator, rules, through_state=wiring == "state"
        )
        await ask(app, "/plain")
        if wiring == "setter":
            live.set_decorator_handler(decorator)
        guards.append((app, live))
    answers = [await ask(guards[turn % 2][0], "/page") for turn in range(7)]
    redis_handler = guards[0][1].redis_handler
    assert redis_handler is not None
    async with redis_handler.get_connection() as connection:
        keys = [key async for key in connection.scan_iter(match=f"{prefix}*behavior*")]
    await redis_handler.close()
    return answers, len(keys)


async def test_two_processes_share_one_counter_after_a_late_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reference = await _two_processes_one_redis("state", monkeypatch)
    late = await _two_processes_one_redis("setter", monkeypatch)

    assert late == reference
    # The sixth hit is over the limit of five and bans, so the seventh is refused.
    assert late == ([200] * 6 + [403], 1)


@pytest.fixture
def agent_stand_in() -> Any:
    agent = AsyncMock(spec=GuardAgentHandler)
    with patch("guard_agent.guard_agent", return_value=agent):
        yield agent


def _agent_config(**options: Any) -> SecurityConfig:
    return config_for_setter(enable_agent=True, agent_api_key="k" * 16, **options)


@pytest.mark.parametrize("wiring", ["state", "setter"])
async def test_late_decorator_reports_to_the_agent_started_once(
    wiring: str, agent_stand_in: AsyncMock
) -> None:
    config = _agent_config()
    decorator = SecurityDecorator(config)
    app, live = guarded_app(config, decorator, _LOGIN, through_state=wiring == "state")
    await ask(app, "/plain")
    if wiring == "setter":
        live.set_decorator_handler(decorator)

    assert await ask(app, "/login") == 401

    agent_stand_in.start.assert_awaited_once()
    assert decorator.agent_handler is live.agent_handler
    assert decorator.behavior_tracker.agent_handler is live.agent_handler
    sent = [c.args[0].event_type for c in agent_stand_in.send_event.await_args_list]
    assert "authentication_failed" in sent


async def _start_counts(
    wiring: str, refresh: AsyncMock, agent: AsyncMock
) -> tuple[int, int, int, int]:
    clear_state_registry()
    refresh.reset_mock()
    agent.reset_mock()
    config = _agent_config(lazy_init=False, block_cloud_providers={"AWS"})
    decorator = SecurityDecorator(config)
    whole = SecurityMiddleware.initialize
    with patch.object(
        SecurityMiddleware, "initialize", autospec=True, side_effect=whole
    ) as start:
        app, live = guarded_app(
            config,
            decorator,
            _LOGIN,
            through_state=wiring == "state",
            lifespan=guard_lifespan,
        )
        async with app.router.lifespan_context(app):
            with patch.object(live.logger, "warning") as warning:
                await ask(app, "/plain")
                if wiring == "setter":
                    live.set_decorator_handler(decorator)
                assert await ask(app, "/login") == 401
    unwarmed = [c for c in warning.call_args_list if "lifespan hook" in str(c)]
    return (
        start.await_count,
        refresh.await_count,
        agent.start.await_count,
        len(unwarmed),
    )


async def test_late_decorator_starts_nothing_twice(
    offline_clouds: AsyncMock, agent_stand_in: AsyncMock
) -> None:
    reference = await _start_counts("state", offline_clouds, agent_stand_in)
    late = await _start_counts("setter", offline_clouds, agent_stand_in)

    assert late == reference
    assert late[0] == late[2] == 1 and late[3] == 0


class _AgentFailsOnce(SecurityDecorator):
    failed = False

    async def initialize_agent(
        self, agent_handler: Any, geo_ip_handler: Any = None
    ) -> None:
        if not self.failed:
            self.failed = True
            raise RuntimeError("agent is away")
        await super().initialize_agent(agent_handler, geo_ip_handler)


async def test_failed_late_step_is_the_only_thing_repeated(
    agent_stand_in: AsyncMock,
) -> None:
    config = _agent_config()
    decorator = _AgentFailsOnce(config)
    app, live = guarded_app(config, decorator, _LOGIN)
    await ask(app, "/plain")
    live.set_decorator_handler(decorator)
    with patch.object(live, "initialize") as whole:
        assert await ask(app, "/login") == 500
        assert await ask(app, "/login") == 401

    whole.assert_not_called()
    assert decorator.agent_handler is live.agent_handler


async def test_setter_with_none_drops_route_rules_and_keeps_global_ones() -> None:
    config = config_for_setter(blocked_user_agents=["badbot"])
    decorator = SecurityDecorator(config)
    app, live = guarded_app(config, decorator, _LOGIN)
    live.set_decorator_handler(decorator)
    assert await ask(app, "/login") == 401

    live.set_decorator_handler(None)

    assert await ask(app, "/login") == 200
    assert await ask(app, "/login", headers={"User-Agent": "badbot"}) == 403


@pytest.mark.parametrize("later", ["rule_elsewhere", "no_rule", "none"])
@pytest.mark.parametrize("wiring", ["state", "setter"])
async def test_setter_leaves_other_apps_of_the_config_protected(
    wiring: str, later: str
) -> None:
    config = config_for_setter()
    decorator, other = SecurityDecorator(config), SecurityDecorator(config)
    if later == "rule_elsewhere":
        other.require_auth(type="bearer")(_view("elsewhere"))

    def another_app() -> tuple[FastAPI, SecurityMiddleware]:
        app, live = guarded_app(
            config, decorator, _LOGIN, through_state=wiring == "state"
        )
        if wiring == "setter":
            live.set_decorator_handler(decorator)
        return app, live

    (first, first_live), (second, _) = another_app(), another_app()
    assert [await ask(first, "/login"), await ask(second, "/login")] == [401, 401]

    first_live.set_decorator_handler(None if later == "none" else other)
    await ask(first, "/plain")
    third, _ = guarded_app(config, decorator, _LOGIN, through_state=wiring == "state")
    if wiring == "setter":
        third.state.guard_decorator = decorator

    assert [await ask(second, "/login"), await ask(third, "/login")] == [401, 401]


class _DictReadsCounted(SecurityMiddleware):
    reads = 0

    @property
    def __dict__(self) -> Any:
        _DictReadsCounted.reads += 1
        return super().__dict__


async def test_building_the_checks_leaves_the_guards_dictionary_unread() -> None:
    config = config_for_setter()
    live = _DictReadsCounted(FastAPI(), config=config)

    await live.initialize()
    live.set_decorator_handler(SecurityDecorator(config))

    assert _DictReadsCounted.reads == 0


@pytest.mark.parametrize("wiring", ["state", "setter"])
async def test_the_checks_ask_a_whole_middleware_and_the_guard_stays_small(
    wiring: str,
) -> None:
    config = config_for_setter()
    decorator = SecurityDecorator(config)
    app, live = guarded_app(config, decorator, _LOGIN, through_state=wiring == "state")
    if wiring == "setter":
        live.set_decorator_handler(decorator)
    await ask(app, "/plain")

    checks = cast(Any, live.security_pipeline).checks
    assert all(isinstance(c.middleware, GuardMiddlewareProtocol) for c in checks)
    # From 31 attributes on Python reads each one of them more slowly.
    assert len(vars(live)) <= 30


async def test_late_decorator_counts_with_the_tracker_the_events_read(
    agent_stand_in: AsyncMock,
) -> None:
    config = _agent_config(enable_enrichment=True)
    decorator = SecurityDecorator(config)
    app, live = guarded_app(config, decorator, _LOGIN)
    await ask(app, "/plain")
    live.set_decorator_handler(decorator)

    await ask(app, "/plain")

    tracker = live.handler_initializer.behavior_tracker
    assert tracker is not None
    assert decorator.behavior_tracker is tracker


class _AgentWaits(SecurityDecorator):
    def __init__(self, config: SecurityConfig) -> None:
        super().__init__(config)
        self.arrived, self.go_on = asyncio.Event(), asyncio.Event()

    async def initialize_agent(
        self, agent_handler: Any, geo_ip_handler: Any = None
    ) -> None:
        self.arrived.set()
        await self.go_on.wait()
        await super().initialize_agent(agent_handler, geo_ip_handler)


async def test_a_second_call_during_the_late_start_wins(
    agent_stand_in: AsyncMock,
) -> None:
    config = _agent_config()
    waits, newest = _AgentWaits(config), SecurityDecorator(config)
    app, live = guarded_app(config, waits, _LOGIN)
    newest.require_headers({"X-Staff": "required"})(
        cast(APIRoute, app.routes[-1]).endpoint
    )
    await ask(app, "/plain")
    live.set_decorator_handler(waits)
    bearer = {"Authorization": "Bearer t"}
    waiting = asyncio.create_task(ask(app, "/login", headers=bearer))
    await waits.arrived.wait()
    live.set_decorator_handler(newest)
    waits.go_on.set()

    assert await waiting == 400
    assert await ask(app, "/login", headers=bearer) == 400
    assert newest.agent_handler is live.agent_handler


class _TeapotRefusals(SecurityMiddleware):
    async def create_error_response(
        self, status_code: int, default_message: str
    ) -> GuardResponse:
        return await super().create_error_response(418, default_message)


async def test_a_guards_own_error_response_is_what_a_refused_visitor_gets() -> None:
    config = config_for_setter(blocked_user_agents=["badbot"])
    decorator = SecurityDecorator(config)
    app = FastAPI()
    app.add_api_route("/plain", _view("plain"))
    app.add_middleware(_TeapotRefusals, config=config)
    app.middleware_stack = app.build_middleware_stack()
    live: Any = app.middleware_stack
    while not isinstance(live, _TeapotRefusals):
        live = live.app
    bot = {"User-Agent": "badbot"}
    assert await ask(app, "/plain", headers=bot) == 418

    live.set_decorator_handler(decorator)

    assert await ask(app, "/plain", headers=bot) == 418


async def _attack_over_websocket(app: FastAPI, visitor: str) -> None:
    sent: list[Any] = []

    async def receive() -> dict:
        return {"type": "websocket.connect"}

    async def send(message: Any) -> None:
        sent.append(message)

    scope = {
        "type": "websocket",
        "path": "/ws",
        "raw_path": b"/ws",
        "root_path": "",
        "scheme": "ws",
        "query_string": b"q=%3Cscript%3Ealert(1)%3C/script%3E",
        "headers": [(b"host", b"app.test")],
        "client": (visitor, 1),
        "server": ("app.test", 80),
        "subprotocols": [],
    }
    await app(scope, receive, send)
    assert sent[0]["type"] == "websocket.close"


@pytest.mark.parametrize(
    ("start", "visitor"),
    [
        ("first_request", "203.0.113.11"),
        ("guard_lifespan", "203.0.113.12"),
        ("websocket", "203.0.113.13"),
    ],
)
async def test_setter_keeps_the_strikes(start: str, visitor: str) -> None:
    config = config_for_setter(enable_penetration_detection=True, auto_ban_threshold=3)
    decorator = SecurityDecorator(config)
    app, live = guarded_app(
        config,
        decorator,
        {},
        through_state=True,
        lifespan=guard_lifespan if start == "guard_lifespan" else None,
    )

    async def page(websocket: WebSocket, _: None = Depends(guard_websocket)) -> None:
        await websocket.accept()

    app.add_api_websocket_route("/ws", page)
    async with app.router.lifespan_context(app):
        await ask(app, "/plain", visitor, **_ATTACK)
        if start != "websocket":
            await ask(app, "/plain", visitor, **_ATTACK)
        live.set_decorator_handler(decorator)
        if start == "websocket":
            await ask(app, "/plain", "203.0.113.14")
            await _attack_over_websocket(app, visitor)

        assert await ask(app, "/plain", visitor, **_ATTACK) == 403


_COUNTED: dict[str, Wire] = {
    "usage": lambda d: d.usage_monitor(max_calls=4, window=600, action="ban"),
    "return": lambda d: d.return_monitor(
        "status:200", max_occurrences=4, window=600, action="ban"
    ),
}
_COUNT_CASES = [
    (kind, store, wiring, "first")
    for kind in _COUNTED
    for store in ["memory", "redis"]
    for wiring in ["state", "setter"]
] + [("usage", "memory", "state", "second")]


@pytest.mark.parametrize(("kind", "store", "wiring", "asked"), _COUNT_CASES)
async def test_setter_keeps_the_counts(
    kind: str, store: str, wiring: str, asked: str
) -> None:
    visitor = f"198.51.100.{_COUNT_CASES.index((kind, store, wiring, asked)) + 1}"
    redis: dict[str, Any] = {
        "enable_redis": True,
        "redis_url": REDIS_URL,
        "redis_prefix": f"{REDIS_PREFIX}{visitor}:",
    }
    config = config_for_setter(**(redis if store == "redis" else {}))
    decorator = SecurityDecorator(config)
    rules = {"used": _COUNTED[kind]}

    def another_app() -> tuple[FastAPI, SecurityMiddleware]:
        app, live = guarded_app(
            config, decorator, rules, through_state=wiring == "state"
        )
        if wiring == "setter":
            live.set_decorator_handler(decorator)
        return app, live

    (first, live), (second, _) = another_app(), another_app()
    app = first if asked == "first" else second

    async def used(times: int) -> list[int]:
        return [await ask(app, "/used", visitor) for _ in range(times)]

    answers = await used(3)
    for times in (1, 5):
        later = SecurityDecorator(config)
        if wiring == "setter":  # the same page, or its rule would be gone
            later._route_configs.update(decorator._route_configs)
        live.set_decorator_handler(later)
        answers += await used(times)

    assert answers == [200] * 5 + [403] * 4


async def test_setter_keeps_app_state_rules_for_requests_under_way() -> None:
    config = config_for_setter()
    app, live = guarded_app(
        config, SecurityDecorator(config), _LOGIN, through_state=True
    )
    await ask(app, "/plain")
    arrived, go_on = [asyncio.Event() for _ in range(20)], asyncio.Event()
    waiting = iter(arrived)

    async def held(*args: Any) -> str:
        next(waiting).set()
        await go_on.wait()
        return await extract_client_ip(*args)

    with patch("guard.middleware.extract_client_ip", held):
        many = [asyncio.create_task(ask(app, "/login")) for _ in range(20)]
        await asyncio.gather(*(one.wait() for one in arrived))
        live.set_decorator_handler(SecurityDecorator(config))
        go_on.set()

        assert await asyncio.gather(*many) == [401] * 20


@pytest.mark.parametrize(("page", "warnings"), [("login", 1), ("other", 0)])
async def test_setter_warns_about_pages_with_rules_on_both_decorators(
    page: str, warnings: int
) -> None:
    config = config_for_setter()
    given = SecurityDecorator(config)
    app, live = guarded_app(
        config, SecurityDecorator(config), _LOGIN, through_state=True
    )
    if page == "other":
        app.add_api_route("/other", _view("other"))
    endpoint = cast(APIRoute, app.routes[-1]).endpoint
    given.require_headers({"X-Staff": "required"})(endpoint)
    live.set_decorator_handler(given)

    with patch.object(live.logger, "warning") as warning:
        answers = [await ask(app, "/login") for _ in range(3)]

    assert answers == [401] * 3
    named = [
        call.args[1]
        for call in warning.call_args_list
        if "set_decorator_handler" in call.args[0]
    ]
    assert len(named) == warnings
    assert all(name.endswith("page_login") for name in named)


async def test_get_endpoint_id_with_route() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/test",
        "query_string": b"",
        "headers": [],
        "server": ("localhost", 8000),
        "root_path": "",
        "state": {},
    }
    mock_request = Request(scope)
    mock_request.state.guard_endpoint_id = "test_module.test_function"

    endpoint_id = middleware._get_endpoint_id(mock_request)
    assert endpoint_id == "test_module.test_function"

    scope2 = {
        "type": "http",
        "method": "GET",
        "path": "/test",
        "query_string": b"",
        "headers": [],
        "server": ("localhost", 8000),
        "root_path": "",
        "state": {},
    }
    mock_request2 = Request(scope2)
    endpoint_id = middleware._get_endpoint_id(mock_request2)
    assert endpoint_id == "GET:/test"


async def test_should_bypass_check() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    assert not middleware.route_resolver.should_bypass_check("ip", None)

    mock_route_config = Mock()
    mock_route_config.bypassed_checks = {"ip"}
    assert middleware.route_resolver.should_bypass_check("ip", mock_route_config)
    assert not middleware.route_resolver.should_bypass_check(
        "rate_limit", mock_route_config
    )

    mock_route_config.bypassed_checks = {"all"}
    assert middleware.route_resolver.should_bypass_check("ip", mock_route_config)
    assert middleware.route_resolver.should_bypass_check(
        "rate_limit", mock_route_config
    )


async def test_check_route_ip_access_invalid_ip() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_route_config = Mock()
    mock_route_config.ip_blacklist = None
    mock_route_config.ip_whitelist = None
    mock_route_config.blocked_countries = None
    mock_route_config.whitelist_countries = None

    result = await middleware._check_route_ip_access("invalid_ip", mock_route_config)
    assert result is False


async def test_check_route_ip_access_blacklist() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_route_config = Mock()
    mock_route_config.ip_blacklist = ["192.168.1.100", "10.0.0.0/8"]
    mock_route_config.ip_whitelist = None
    mock_route_config.blocked_countries = None
    mock_route_config.whitelist_countries = None

    result = await middleware._check_route_ip_access("192.168.1.100", mock_route_config)
    assert result is False

    result = await middleware._check_route_ip_access("10.0.0.1", mock_route_config)
    assert result is False

    result = await middleware._check_route_ip_access("8.8.8.8", mock_route_config)
    assert result is None


async def test_check_route_ip_access_whitelist() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_route_config = Mock()
    mock_route_config.ip_blacklist = None
    mock_route_config.ip_whitelist = ["192.168.1.100", "10.0.0.0/8"]
    mock_route_config.blocked_countries = None
    mock_route_config.whitelist_countries = None

    result = await middleware._check_route_ip_access("192.168.1.100", mock_route_config)
    assert result is True

    result = await middleware._check_route_ip_access("10.0.0.1", mock_route_config)
    assert result is True

    result = await middleware._check_route_ip_access("8.8.8.8", mock_route_config)
    assert result is False


async def test_check_route_ip_access_countries() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_geo_handler = Mock()
    middleware.geo_ip_handler = mock_geo_handler

    mock_route_config = Mock()
    mock_route_config.ip_blacklist = None
    mock_route_config.ip_whitelist = None

    mock_route_config.blocked_countries = ["XX"]
    mock_route_config.whitelist_countries = None
    mock_geo_handler.get_country.return_value = "XX"

    result = await middleware._check_route_ip_access("8.8.8.8", mock_route_config)
    assert result is False

    mock_route_config.blocked_countries = None
    mock_route_config.whitelist_countries = ["US"]
    mock_geo_handler.get_country.return_value = "US"

    result = await middleware._check_route_ip_access("8.8.8.8", mock_route_config)
    assert result is True

    mock_geo_handler.get_country.return_value = "XX"
    result = await middleware._check_route_ip_access("8.8.8.8", mock_route_config)
    assert result is False

    mock_geo_handler.get_country.return_value = None
    result = await middleware._check_route_ip_access("8.8.8.8", mock_route_config)
    assert result is False


async def test_check_user_agent_allowed() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_route_config = Mock()
    mock_route_config.blocked_user_agents = [r"badbot"]

    with patch("guard_core.utils.is_user_agent_allowed", return_value=True):
        result = await middleware._check_user_agent_allowed("badbot", mock_route_config)
        assert result is False

        result = await middleware._check_user_agent_allowed(
            "goodbot", mock_route_config
        )
        assert result is True

    with patch(
        "guard_core.utils.is_user_agent_allowed", return_value=False
    ) as mock_global:
        result = await middleware._check_user_agent_allowed("somebot", None)
        assert result is False
        mock_global.assert_called_once()


async def test_time_window_error_handling() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    invalid_time_restrictions = {"invalid": "data"}

    with patch.object(middleware.logger, "error") as mock_error:
        result = await middleware._check_time_window(invalid_time_restrictions)
        assert result is True
        mock_error.assert_called_once()


async def test_time_window_overnight() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    time_restrictions = {"start": "22:00", "end": "06:00"}

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value.strftime.return_value = "23:00"
        result = await middleware._check_time_window(time_restrictions)
        assert result is True

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value.strftime.return_value = "05:00"
        result = await middleware._check_time_window(time_restrictions)
        assert result is True

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value.strftime.return_value = "12:00"
        result = await middleware._check_time_window(time_restrictions)
        assert result is False


async def test_time_window_normal() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    time_restrictions = {"start": "09:00", "end": "17:00"}

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value.strftime.return_value = "12:00"
        result = await middleware._check_time_window(time_restrictions)
        assert result is True

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value.strftime.return_value = "20:00"
        result = await middleware._check_time_window(time_restrictions)
        assert result is False


async def test_behavioral_rules_without_guard_decorator() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    middleware.guard_decorator = None

    mock_request = Mock()
    mock_request.state.guard_decorator = None
    mock_route_config = Mock()
    mock_route_config.behavior_rules = [BehaviorRule("usage", threshold=5, window=3600)]

    await middleware._process_decorator_usage_rules(
        mock_request, "127.0.0.1", mock_route_config
    )
    await middleware._process_decorator_return_rules(
        mock_request, Mock(), "127.0.0.1", mock_route_config
    )


async def test_behavioral_usage_rules_with_decorator() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_guard_decorator = Mock()
    mock_behavior_tracker = Mock()
    mock_guard_decorator.behavior_tracker = mock_behavior_tracker
    middleware.guard_decorator = mock_guard_decorator

    mock_request = Mock()
    mock_request.scope = {
        "route": Mock(endpoint=Mock(__module__="test", __qualname__="test_func"))
    }
    mock_request.method = "GET"
    mock_request.url.path = "/test"
    mock_request.state.guard_decorator = mock_guard_decorator

    mock_route_config = Mock()
    usage_rule = BehaviorRule("usage", threshold=5, window=3600)
    mock_route_config.behavior_rules = [usage_rule]

    mock_behavior_tracker.track_endpoint_usage = AsyncMock(return_value=False)

    await middleware._process_decorator_usage_rules(
        mock_request, "127.0.0.1", mock_route_config
    )
    mock_behavior_tracker.apply_action.assert_not_called()

    mock_behavior_tracker.track_endpoint_usage = AsyncMock(return_value=True)
    mock_behavior_tracker.apply_action = AsyncMock()

    await middleware._process_decorator_usage_rules(
        mock_request, "127.0.0.1", mock_route_config
    )


async def test_behavioral_return_rules_with_decorator() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_guard_decorator = Mock()
    mock_behavior_tracker = Mock()
    mock_guard_decorator.behavior_tracker = mock_behavior_tracker
    middleware.guard_decorator = mock_guard_decorator

    mock_request = Mock()
    mock_request.scope = {
        "route": Mock(endpoint=Mock(__module__="test", __qualname__="test_func"))
    }
    mock_request.method = "GET"
    mock_request.url.path = "/test"
    mock_request.state.guard_decorator = mock_guard_decorator

    mock_response = Mock()
    mock_route_config = Mock()
    return_rule = BehaviorRule(
        "return_pattern", threshold=3, window=3600, pattern="win"
    )
    mock_route_config.behavior_rules = [return_rule]

    mock_behavior_tracker.track_return_pattern = AsyncMock(return_value=False)

    await middleware._process_decorator_return_rules(
        mock_request, mock_response, "127.0.0.1", mock_route_config
    )
    mock_behavior_tracker.apply_action.assert_not_called()

    mock_behavior_tracker.track_return_pattern = AsyncMock(return_value=True)
    mock_behavior_tracker.apply_action = AsyncMock()

    await middleware._process_decorator_return_rules(
        mock_request, mock_response, "127.0.0.1", mock_route_config
    )


async def test_get_route_decorator_config_no_route_id() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_request = Mock()
    mock_request.state = Mock(spec=[])

    result = middleware.route_resolver.get_route_config(mock_request)
    assert result is None


async def test_get_route_decorator_config_no_guard_decorator() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_request = Mock()
    mock_request.state = Mock()
    mock_request.state.guard_route_id = "some_route"
    mock_request.state.guard_decorator = None

    result = middleware.route_resolver.get_route_config(mock_request)
    assert result is None


async def test_get_route_decorator_config_fallback_to_middleware_decorator() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    decorator = SecurityDecorator(config)
    middleware.set_decorator_handler(decorator)

    mock_request = Mock()
    mock_request.state = Mock()
    mock_request.state.guard_route_id = "nonexistent_route"
    mock_request.state.guard_decorator = None

    result = middleware.route_resolver.get_route_config(mock_request)
    assert result is None


async def test_get_route_decorator_config_no_matching_route() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    decorator = SecurityDecorator(config)

    mock_request = Mock()
    mock_request.url.path = "/nonexistent"
    mock_request = Mock()
    mock_request.state = Mock()
    mock_request.state.guard_route_id = "nonexistent_route"
    mock_request.state.guard_decorator = decorator

    result = middleware.route_resolver.get_route_config(mock_request)
    assert result is None


async def test_bypass_all_security_checks() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_route_config = RouteConfig()
    mock_route_config.bypassed_checks = {"all"}

    mock_request = Request(_http_scope())

    async def mock_call_next(request: Request) -> Response:
        return Response("bypassed", status_code=200)

    with patch.object(
        middleware.route_resolver, "get_route_config", return_value=mock_route_config
    ):
        response = await middleware.dispatch(mock_request, mock_call_next)
        assert response.status_code == 200


async def test_bypass_all_security_checks_with_custom_modifier() -> None:
    app = FastAPI()

    async def custom_modifier(response: GuardResponse) -> GuardResponse:
        del response
        return StarletteGuardResponse(Response("custom modified", status_code=202))

    config = SecurityConfig(custom_response_modifier=custom_modifier)
    middleware = SecurityMiddleware(app, config=config)

    mock_route_config = RouteConfig()
    mock_route_config.bypassed_checks = {"all"}

    mock_request = Request(_http_scope())

    async def mock_call_next(request: Request) -> Response:
        return Response("bypassed", status_code=200)

    with patch.object(
        middleware.route_resolver, "get_route_config", return_value=mock_route_config
    ):
        response = await middleware.dispatch(mock_request, mock_call_next)
        assert response.status_code == 202
        assert response.body == b"custom modified"


@pytest.mark.parametrize(
    "test_case,expected_status,description",
    [
        (
            {
                "max_request_size": 100,
                "headers": Headers(raw=[(b"content-length", b"200")]),
            },
            413,
            "Test route-specific request size limits",
        ),
        (
            {
                "allowed_content_types": ["application/json"],
                "headers": Headers(raw=[(b"content-type", b"text/plain")]),
            },
            415,
            "Test route-specific content type filtering",
        ),
        (
            {
                "custom_validators": [
                    AsyncMock(
                        return_value=StarletteGuardResponse(
                            Response("Custom validation failed", status_code=400)
                        )
                    )
                ],
                "headers": Headers(raw=[]),
            },
            400,
            "Test custom validator returning a Response object",
        ),
        (
            {
                "custom_validators": [AsyncMock(return_value=None)],
                "headers": Headers(raw=[]),
            },
            200,
            "Test custom validator returning None (allows request to proceed)",
        ),
    ],
)
async def test_route_specific_middleware_validations(
    test_case: dict, expected_status: int, description: str
) -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    mock_route_config = RouteConfig()

    for attr, value in test_case.items():
        if attr != "headers":
            setattr(mock_route_config, attr, value)

    mock_request = Request(_http_scope(headers=test_case["headers"].raw))
    mock_request.state.client_ip = "127.0.0.1"

    async def mock_call_next(request: Request) -> Response:
        return Response("ok", status_code=200)

    with patch.object(
        middleware.route_resolver, "get_route_config", return_value=mock_route_config
    ):
        with patch(
            "guard_core.utils.detect_penetration_attempt",
            return_value=DetectionResult(is_threat=False, trigger_info=""),
        ):
            response = await middleware.dispatch(mock_request, mock_call_next)
            assert response.status_code == expected_status


async def test_route_specific_rate_limit_with_redis() -> None:
    app = FastAPI()
    config = SecurityConfig(enable_redis=True, redis_url=REDIS_URL)
    middleware = SecurityMiddleware(app, config=config)

    mock_redis_handler = Mock()
    middleware.redis_handler = mock_redis_handler

    mock_route_config = RouteConfig()
    mock_route_config.rate_limit = 5
    mock_route_config.rate_limit_window = 60

    mock_request = Request(_http_scope())
    mock_request.state.client_ip = "127.0.0.1"
    mock_request.state.is_whitelisted = False

    async def mock_call_next(request: Request) -> Response:
        return Response("ok", status_code=200)

    with patch.object(
        middleware.route_resolver, "get_route_config", return_value=mock_route_config
    ):
        with patch.object(
            middleware.rate_limit_handler,
            "check_rate_limit",
            new_callable=AsyncMock,
            return_value=None,
        ) as mock_check:
            with patch(
                "guard_core.utils.detect_penetration_attempt",
                return_value=DetectionResult(is_threat=False, trigger_info=""),
            ):
                await middleware.dispatch(mock_request, mock_call_next)
                assert mock_check.call_count >= 2
                route_call = mock_check.call_args_list[0]
                assert route_call[1]["endpoint_path"] == "/test"
                assert route_call[1]["rate_limit"] == 5
                assert route_call[1]["rate_limit_window"] == 60

import os
from datetime import datetime
from typing import Any, cast
from unittest.mock import AsyncMock, Mock, patch

import pytest
from fastapi import FastAPI, Request, Response
from guard_core._utils.route_gate import route_unknown_to_decorator_problem
from guard_core.decorators.base import RouteConfig
from guard_core.detection_result import DetectionResult
from guard_core.exceptions import MisconfigurationError
from guard_core.handlers.behavior_handler import BehaviorRule
from guard_core.protocols import GuardResponse
from httpx import ASGITransport, AsyncClient
from starlette.datastructures import Headers

from guard import SecurityConfig, SecurityDecorator
from guard.adapters import StarletteGuardRequest, StarletteGuardResponse
from guard.middleware import SecurityMiddleware


def _guard_state(request: Any) -> Any:
    """The state the guard reads: a value someone else set on request.state is not
    the guard's own, so a test that stands in for the guard writes here."""
    return cast(Any, StarletteGuardRequest(request).state)


REDIS_URL = os.getenv("REDIS_URL") or "redis://localhost:6379"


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
    _guard_state(mock_request).guard_endpoint_id = "test_module.test_function"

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
        assert result is False
        mock_error.assert_called_once()
        assert "request denied" in mock_error.call_args.args[0]


async def test_time_window_overnight() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    time_restrictions = {"start": "22:00", "end": "06:00"}

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value = datetime(2026, 1, 1, 23, 0)
        result = await middleware._check_time_window(time_restrictions)
        assert result is True

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value = datetime(2026, 1, 1, 5, 0)
        result = await middleware._check_time_window(time_restrictions)
        assert result is True

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value = datetime(2026, 1, 1, 12, 0)
        result = await middleware._check_time_window(time_restrictions)
        assert result is False


async def test_time_window_normal() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    time_restrictions = {"start": "09:00", "end": "17:00"}

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value = datetime(2026, 1, 1, 12, 0)
        result = await middleware._check_time_window(time_restrictions)
        assert result is True

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value = datetime(2026, 1, 1, 20, 0)
        result = await middleware._check_time_window(time_restrictions)
        assert result is False


async def test_behavioral_rules_without_guard_decorator() -> None:
    app = FastAPI()
    config = SecurityConfig()
    middleware = SecurityMiddleware(app, config=config)

    middleware.guard_decorator = None

    mock_request = Mock()
    mock_request.scope = {"type": "http", "path": "/test"}
    _guard_state(mock_request).guard_decorator = None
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
        "type": "http",
        "path": "/test",
        "route": Mock(endpoint=Mock(__module__="test", __qualname__="test_func")),
    }
    mock_request.method = "GET"
    mock_request.url.path = "/test"
    _guard_state(mock_request).guard_decorator = mock_guard_decorator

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
        "type": "http",
        "path": "/test",
        "route": Mock(endpoint=Mock(__module__="test", __qualname__="test_func")),
    }
    mock_request.method = "GET"
    mock_request.url.path = "/test"
    _guard_state(mock_request).guard_decorator = mock_guard_decorator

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
    config = SecurityConfig(fail_on_misconfiguration=False)
    middleware = SecurityMiddleware(app, config=config)

    decorator = SecurityDecorator(config)
    middleware.set_decorator_handler(decorator)

    mock_request = Mock()
    mock_request.state = Mock()
    mock_request.state.guard_route_id = "nonexistent_route"
    mock_request.state.guard_decorator = None

    result = middleware.route_resolver.get_route_config(mock_request)
    assert result is None


def _request_of_an_unknown_route(config: SecurityConfig) -> tuple[Mock, Any]:
    middleware = SecurityMiddleware(FastAPI(), config=config)
    mock_request = Mock()
    mock_request.state = Mock()
    mock_request.state.guard_route_id = "nonexistent_route"
    mock_request.state.guard_decorator = SecurityDecorator(config)
    return mock_request, middleware


async def test_get_route_decorator_config_no_matching_route() -> None:
    mock_request, middleware = _request_of_an_unknown_route(
        SecurityConfig(fail_on_misconfiguration=False)
    )

    result = middleware.route_resolver.get_route_config(mock_request)
    assert result is None


async def test_get_route_decorator_config_no_matching_route_is_refused_by_default() -> (
    None
):
    mock_request, middleware = _request_of_an_unknown_route(SecurityConfig())

    with pytest.raises(MisconfigurationError) as refused:
        middleware.route_resolver.get_route_config(mock_request)

    assert [p.kind for p in refused.value.problems] == [
        route_unknown_to_decorator_problem("nonexistent_route").kind
    ]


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
                "body": b"plain text",
            },
            415,
            "Test route-specific content type filtering",
        ),
        (
            {
                "allowed_content_types": ["application/json"],
                "headers": Headers(raw=[(b"content-type", b"text/plain")]),
            },
            200,
            "Test a body-less request with any content type is not filtered",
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
        if attr not in ("headers", "body"):
            setattr(mock_route_config, attr, value)

    body = test_case.get("body", b"")

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    mock_request = Request(_http_scope(headers=test_case["headers"].raw), receive)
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


async def test_route_specific_rate_limit_counts_apart_from_the_global_limit() -> None:
    app = FastAPI()
    config = SecurityConfig(
        enable_redis=False,
        enable_penetration_detection=False,
        rate_limit=1000,
        rate_limit_window=60,
        trusted_proxies=("127.0.0.1",),
        whitelist=(),
    )
    decorator = SecurityDecorator(config)

    @decorator.rate_limit(requests=5, window=60)
    @app.get("/limited")
    async def limited() -> dict[str, str]:
        return {"ok": "yes"}

    @app.get("/open")
    async def open_route() -> dict[str, str]:
        return {"ok": "yes"}

    app.add_middleware(SecurityMiddleware, config=config)
    app.state.guard_decorator = decorator

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        limited_codes = [(await client.get("/limited")).status_code for _ in range(7)]
        open_codes = [(await client.get("/open")).status_code for _ in range(7)]

    assert limited_codes == [200] * 5 + [429] * 2
    assert open_codes == [200] * 7


async def test_decorator_usage_rules_wrapper_returns_the_throttle_response() -> None:
    app = FastAPI()
    middleware = SecurityMiddleware(app, config=SecurityConfig(enable_redis=False))

    def throttled_request() -> Mock:
        request = Mock()
        request.method = "GET"
        request.scope = {"type": "http", "path": "/throttled"}
        state = _guard_state(request)
        state.guard_decorator = None
        state.guard_route_id = "test.throttled"
        state.guard_exclusion_scoped = False
        return request

    route_config = Mock()
    route_config.behavior_rules = [
        BehaviorRule("usage", threshold=1, window=60, action="throttle")
    ]
    first = await middleware._process_decorator_usage_rules(
        throttled_request(), "127.0.0.1", route_config
    )
    second = await middleware._process_decorator_usage_rules(
        throttled_request(), "127.0.0.1", route_config
    )
    assert first is None
    assert second is not None and second.status_code == 429


async def test_second_usage_rules_call_on_one_request_records_nothing_more() -> None:
    app = FastAPI()
    middleware = SecurityMiddleware(app, config=SecurityConfig(enable_redis=False))
    request = Mock()
    request.method = "GET"
    request.scope = {"type": "http", "path": "/stored"}
    state = _guard_state(request)
    state.guard_decorator = None
    state.guard_route_id = "test.stored"
    state.guard_exclusion_scoped = False
    route_config = Mock()
    route_config.behavior_rules = [
        BehaviorRule("usage", threshold=1, window=60, action="throttle")
    ]
    tracker = middleware.handler_initializer.behavior_tracker
    assert tracker is not None

    def recorded_hits() -> int:
        return sum(
            len(timestamps)
            for bucket in tracker.usage_counts.values()
            for timestamps in bucket.values()
        )

    first = await middleware._process_decorator_usage_rules(
        request, "127.0.0.1", route_config
    )
    hits_after_one_call = recorded_hits()
    second = await middleware._process_decorator_usage_rules(
        request, "127.0.0.1", route_config
    )

    assert hits_after_one_call == 1
    assert recorded_hits() == hits_after_one_call
    assert first is None
    assert second is None


@pytest.mark.parametrize(
    ("hour", "allowed"), [(3, False), (10, True), (20, False)], ids=["3", "10", "20"]
)
async def test_time_window_single_digit_hour_bound_is_compared_as_time(
    hour: int, allowed: bool
) -> None:
    middleware = SecurityMiddleware(FastAPI(), config=SecurityConfig())

    with patch("guard_core.core.validation.validator.datetime") as mock_datetime:
        mock_datetime.now.return_value = datetime(2026, 1, 1, hour, 0)
        result = await middleware._check_time_window({"start": "9:00", "end": "17:00"})
    assert result is allowed

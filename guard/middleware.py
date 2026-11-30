import asyncio
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING

from fastapi import Request, Response
from fastapi.encoders import jsonable_encoder
from guard_core import apply_security_headers_settings
from guard_core.adapter_support import (
    hold_app_scope,
    initialize_agent_handler,
    observe_sampled_key,
    release_app_scope,
)
from guard_core.core.behavioral import BehavioralProcessor
from guard_core.core.bypass import BypassHandler
from guard_core.core.events import MetricsCollector, SecurityEventBus
from guard_core.core.initialization import HandlerInitializer
from guard_core.core.responses import ErrorResponseFactory
from guard_core.core.routing import RouteConfigResolver
from guard_core.core.validation import RequestValidator
from guard_core.decorators.base import BaseSecurityDecorator, RouteConfig
from guard_core.exceptions import GuardRedisError
from guard_core.handlers.cloud_handler import cloud_handler_for
from guard_core.handlers.cors_handler import CorsHandler, is_preflight
from guard_core.handlers.ratelimit_handler import RateLimitManager
from guard_core.handlers.security_headers_handler import security_headers_manager
from guard_core.models import SecurityConfig
from guard_core.protocols import AgentHandlerProtocol, GuardResponse
from guard_core.protocols.agent_protocol import JsonValue
from guard_core.protocols.request_protocol import GuardRequest
from guard_core.utils import (
    extract_client_ip,
    setup_custom_logging,
)
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response as StarletteResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from guard._declared_path_params import (
    check_declared_path_params_on_request,
    report_declared_path_params,
)
from guard._initialization import (
    adopt_warm_state,
    build_engine_collaborators,
    build_event_dependent_contexts,
    build_security_pipeline,
    register_state_of,
    warn_if_eager_init_not_honored,
)
from guard._lifespan_warm import (
    stop_before_shutdown_complete,
    warm_before_startup_complete,
)
from guard._response_headers import apply_cors_to_response
from guard._route_gate_host import (
    hold_route_gate_host,
    release_route_gate_host,
)
from guard._route_resolution import (
    _RouteResolution,
)
from guard.adapters import (
    StarletteGuardRequest,
    StarletteResponseFactory,
    unwrap_response,
    wrap_call_next,
)

if TYPE_CHECKING:
    from guard_agent import AgentConfig

    from guard._middleware_state import MiddlewareState


def _load_agent_handler_class() -> Callable[["AgentConfig"], AgentHandlerProtocol]:
    from guard_agent import GuardAgentHandler

    return GuardAgentHandler


_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS = 60
_INIT_OUTAGE_SAMPLE_KEY = "redis_unavailable_during_initialization"
_init_outage_lock = threading.Lock()
_init_outage_samples: OrderedDict[str, float] = OrderedDict()


def _sample_init_outage_line() -> bool:
    return observe_sampled_key(
        _init_outage_samples,
        _init_outage_lock,
        _INIT_OUTAGE_SAMPLE_KEY,
        window=_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS,
        max_tracked=1,
    )


_PIPELINE_NOT_INITIALIZED = (
    "The security pipeline is not built: the middleware handled a request "
    "before initialization completed"
)


class SecurityMiddleware(_RouteResolution, BaseHTTPMiddleware):
    # Built by build_event_dependent_contexts, which __init__ and the decorator
    # adoption call.
    response_factory: ErrorResponseFactory
    validator: RequestValidator
    bypass_handler: BypassHandler
    behavioral_processor: BehavioralProcessor
    event_bus: SecurityEventBus
    metrics_collector: MetricsCollector
    handler_initializer: HandlerInitializer
    route_resolver: RouteConfigResolver
    _global_throttle_rules: bool

    def __init__(self, app: ASGIApp, *, config: SecurityConfig) -> None:
        super().__init__(app)
        self.app = app
        self.config = config
        self.logger = setup_custom_logging(
            config.custom_log_file, log_format=config.log_format
        )
        self.last_cloud_ip_refresh = 0
        self.suspicious_request_counts: dict[str, dict[str, int]] = {}
        self.last_cleanup = time.time()
        self.rate_limit_handler = RateLimitManager(config)
        self.guard_decorator: BaseSecurityDecorator | None = None

        self._configure_security_headers(config)

        self.geo_ip_handler = config.geo_ip_handler

        self.redis_handler = None
        if config.enable_redis:
            from guard_core.handlers.redis_handler import RedisManager

            self.redis_handler = RedisManager(config)

        self.agent_handler: AgentHandlerProtocol | None
        self.agent_handler, self.agent_degraded = initialize_agent_handler(
            config,
            self.logger,
            _load_agent_handler_class,
            "pip install fastapi-guard[agent]",
        )

        self.security_pipeline = None
        self._routing_app = None
        self._route_matches = OrderedDict()
        self._route_matches_of = None
        # True after a route walk in which a route's matches() raised: the walk is
        # synchronous, so the request that ran it reads this right after.
        self._route_walk_failed = False

        self._guard_response_factory = StarletteResponseFactory()

        build_engine_collaborators(self)
        self._build_event_dependent_contexts()

        self._initialized = False
        self._init_lock = asyncio.Lock()
        self._cors_handler: CorsHandler | None = (
            CorsHandler(config) if config.enable_cors else None
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            owner = scope.get("app")
            send = warm_before_startup_complete(
                send, lambda: self._warm_on_lifespan_startup(owner)
            )
            send = stop_before_shutdown_complete(
                send, lambda: self._stop_agent_on_shutdown(owner)
            )
            try:
                await super().__call__(scope, receive, send)
            finally:
                self._forget_agent_hold(owner)
            return
        await super().__call__(scope, receive, send)

    async def _stop_agent_on_shutdown(self, owner: object = None) -> None:
        from guard.lifespan import stop_agent_unless_a_lifespan_holds_it

        await stop_agent_unless_a_lifespan_holds_it(self, owner)

    def _forget_agent_hold(self, owner: object) -> None:
        from guard.lifespan import forget_agent_hold

        forget_agent_hold(self, owner)

    async def _warm_on_lifespan_startup(self, app: object) -> None:
        from guard.lifespan import _warm_middleware_or_adopt, hold_agent_of

        await _warm_middleware_or_adopt(self, app)
        hold_agent_of(self, app)

    def _is_initialized(self) -> bool:
        return self._initialized

    def mark_initialized(self) -> None:
        self._initialized = True

    def _register_state(self, owner: object) -> None:
        register_state_of(self, owner)

    def _adopt_warm_state(self, state: "MiddlewareState") -> None:
        adopt_warm_state(self, state)

    def _build_event_dependent_contexts(self) -> None:
        build_event_dependent_contexts(self)

    def _build_security_pipeline(self) -> None:
        build_security_pipeline(self)

    def _warn_if_eager_init_not_honored(self) -> None:
        warn_if_eager_init_not_honored(self)

    async def _ensure_initialized(self, request: Request | None = None) -> None:
        check_declared_path_params_on_request(
            self.config,
            request.scope.get("app") if request else self._routing_app,
            self.guard_decorator,
        )
        if not self._is_initialized():
            await self._initialize_once(request)
        await self.handler_initializer.complete_decorator_adoption()

    async def _initialize_once(self, request: Request | None) -> None:
        async with self._init_lock:
            if self._is_initialized():
                return

            from guard._decorator_adoption import adopt_app_state_decorator
            from guard._middleware_state import get_state, state_owner

            decorator = adopt_app_state_decorator(self.guard_decorator, request)
            owner = state_owner(request, self)
            warm = get_state(self.config, decorator, owner)
            if warm is not None:
                self.guard_decorator = decorator
                self.route_resolver.context.guard_decorator = decorator
                self._adopt_warm_state(warm)
                self._initialized = True
                return

            if decorator is not self.guard_decorator:
                self._adopt_decorator(decorator)
            self._warn_if_eager_init_not_honored()
            report_declared_path_params(
                self.config,
                request.scope.get("app") if request else self._routing_app,
                self.guard_decorator,
            )
            await self.initialize()
            self._register_state(owner)
            self._initialized = True

    @property
    def guard_response_factory(self) -> StarletteResponseFactory:
        return self._guard_response_factory

    @property
    def agent_stats(self) -> dict[str, JsonValue]:
        if self.agent_handler is None:
            return {"enabled": False, "degraded": self.agent_degraded}
        handler_stats = self.agent_handler.get_stats()
        return {"enabled": True, "degraded": self.agent_degraded, **handler_stats}

    def _configure_security_headers(self, config: SecurityConfig) -> None:
        apply_security_headers_settings(security_headers_manager, config)

    def set_decorator_handler(
        self, decorator_handler: BaseSecurityDecorator | None
    ) -> None:
        self._adopt_decorator(decorator_handler)

    def _adopt_decorator(self, decorator: BaseSecurityDecorator | None) -> None:
        # The engine goes first: it can raise, and then nothing here changes. The
        # contexts bind after it returns, so a request on another thread never sees
        # the decorator before its ban manager is injected.
        previous = self.guard_decorator
        self.handler_initializer.adopt_decorator(decorator)
        self.geo_ip_handler = self.handler_initializer.geo_ip_handler
        self.guard_decorator = decorator
        self.route_resolver.context.guard_decorator = decorator
        self.response_factory.context.guard_decorator = decorator
        behavioral = self.behavioral_processor.context
        behavioral.guard_decorator = decorator
        behavioral.behavior_tracker = self.handler_initializer.behavior_tracker
        if self._is_initialized():
            from guard._middleware_state import unregister_state

            owner = self._routing_app if self._routing_app is not None else self
            unregister_state(self.config, previous, owner)
            self._register_state(owner)

    async def _check_time_window(self, time_restrictions: dict[str, str]) -> bool:
        result: bool = await self.validator.check_time_window(time_restrictions)
        return result

    async def _check_route_ip_access(
        self, client_ip: str, route_config: RouteConfig
    ) -> bool | None:
        from guard_core.core.checks.helpers import check_route_ip_access

        result: bool | None = await check_route_ip_access(client_ip, route_config, self)
        return result

    async def _check_user_agent_allowed(
        self, user_agent: str, route_config: RouteConfig | None
    ) -> bool:
        from guard_core.core.checks.helpers import check_user_agent_allowed

        result: bool = await check_user_agent_allowed(
            user_agent, route_config, self.config
        )
        return result

    async def _process_response(
        self,
        request: Request,
        response: Response,
        response_time: float,
        route_config: RouteConfig | None,
    ) -> Response:
        from guard.adapters import StarletteGuardResponse

        guard_request = StarletteGuardRequest(request)
        guard_response = StarletteGuardResponse(response)
        result = await self.response_factory.process_response(
            guard_request,
            guard_response,
            response_time,
            route_config,
            process_behavioral_rules=self.behavioral_processor.process_return_rules,
            process_global_behavioral_rules=(
                self.behavioral_processor.process_global_return_rules
            ),
        )
        return unwrap_response(result)

    async def static_file_exists(self, path: str) -> bool:
        return await self._static_file_exists(path)

    def resolve_route(
        self, path: str
    ) -> tuple[tuple[object, tuple[tuple[str, str], ...]], ...]:
        return self._resolve_route_identities(path)

    def allowed_methods(self, path: str) -> tuple[str, ...]:
        return self._allowed_methods(path)

    def static_route_prefixes(self) -> tuple[str, ...]:
        return self._static_route_prefixes()

    def _build_preflight_starlette_response(
        self, cors_handler: CorsHandler, request_headers: Mapping[str, str]
    ) -> StarletteResponse:
        preflight = cors_handler.build_preflight_response(request_headers)
        return StarletteResponse(
            content=preflight.body,
            status_code=preflight.status_code,
            headers=preflight.headers,
        )

    def _inject_cors_headers(
        self, response: Response, request_headers: Mapping[str, str]
    ) -> None:
        if self._cors_handler is None:
            return
        apply_cors_to_response(
            response, self._cors_handler.build_response_headers(request_headers)
        )

    async def _handle_preflight(
        self, request: Request, guard_request: StarletteGuardRequest
    ) -> Response | None:
        cors_handler = self._cors_handler
        if cors_handler is None:
            return None
        if not is_preflight(request.method, request.headers):
            return None
        pipeline = self.security_pipeline
        if pipeline is None:
            raise RuntimeError(_PIPELINE_NOT_INITIALIZED)
        blocking = await pipeline.execute(guard_request)
        if blocking is not None:
            blocked = unwrap_response(blocking)
            self._inject_cors_headers(blocked, request.headers)
            return blocked
        return self._build_preflight_starlette_response(cors_handler, request.headers)

    async def _handle_passthrough(
        self,
        request: Request,
        guard_request: StarletteGuardRequest,
        wrapped_call_next: Callable[[GuardRequest], Awaitable[GuardResponse]],
    ) -> Response | None:
        passthrough = await self.bypass_handler.handle_passthrough(
            guard_request, wrapped_call_next
        )
        if passthrough is None:
            return None
        passthrough_response = unwrap_response(passthrough)
        self._inject_cors_headers(passthrough_response, request.headers)
        return passthrough_response

    async def _handle_security_bypass(
        self,
        request: Request,
        guard_request: StarletteGuardRequest,
        wrapped_call_next: Callable[[GuardRequest], Awaitable[GuardResponse]],
        route_config: RouteConfig | None,
    ) -> Response | None:
        bypass = await self.bypass_handler.handle_security_bypass(
            guard_request, wrapped_call_next, route_config
        )
        if bypass is None:
            return None
        bypass_response = unwrap_response(bypass)
        self._inject_cors_headers(bypass_response, request.headers)
        return bypass_response

    async def _handle_pipeline_block(
        self, request: Request, guard_request: StarletteGuardRequest
    ) -> Response | None:
        pipeline = self.security_pipeline
        if pipeline is None:
            raise RuntimeError(_PIPELINE_NOT_INITIALIZED)
        blocking = await pipeline.execute(guard_request)
        if blocking is None:
            return None
        blocked = unwrap_response(blocking)
        self._inject_cors_headers(blocked, request.headers)
        return blocked

    async def _redis_unavailable_response(self) -> Response:
        guard_response = await self.create_error_response(
            503, "Service temporarily unavailable"
        )
        guard_response.headers["Retry-After"] = "5"
        return unwrap_response(guard_response)

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        try:
            await self._ensure_initialized(request)
        except GuardRedisError as e:
            if self.config.passive_mode:
                if _sample_init_outage_line():
                    self.logger.error(
                        "Redis unavailable during initialization: %s "
                        "(passive_mode=True, request passed through unguarded)",
                        e,
                    )
                return await call_next(request)
            self.logger.error("Redis unavailable during initialization: %s", e)
            response = await self._redis_unavailable_response()
            self._inject_cors_headers(response, request.headers)
            return response

        token = hold_app_scope(self.config)
        host_token = hold_route_gate_host(request.headers.get("host", ""))
        try:
            return await self._dispatch_after_init(request, call_next)
        finally:
            release_route_gate_host(host_token)
            release_app_scope(token)

    async def _dispatch_after_init(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        guard_request = StarletteGuardRequest(request)
        wrapped_call_next = wrap_call_next(call_next, request)
        self._populate_guard_state(guard_request, request)

        preflight_response = await self._handle_preflight(request, guard_request)
        if preflight_response is not None:
            return preflight_response

        passthrough_response = await self._handle_passthrough(
            request, guard_request, wrapped_call_next
        )
        if passthrough_response is not None:
            return passthrough_response

        client_ip = await extract_client_ip(
            guard_request, self.config, self.agent_handler
        )
        route_config = self.route_resolver.get_route_config(guard_request)

        bypass_response = await self._handle_security_bypass(
            request, guard_request, wrapped_call_next, route_config
        )
        if bypass_response is not None:
            return bypass_response

        blocked_response = await self._handle_pipeline_block(request, guard_request)
        if blocked_response is not None:
            return blocked_response

        throttled_response = await self._apply_usage_rules(
            request, guard_request, client_ip, route_config
        )
        if throttled_response is not None:
            return throttled_response

        start_time = time.time()
        response = await call_next(request)
        response_time = time.time() - start_time

        processed = await self._process_response(
            request, response, response_time, route_config
        )
        self._inject_cors_headers(processed, request.headers)
        return processed

    async def _apply_usage_rules(
        self,
        request: Request,
        guard_request: StarletteGuardRequest,
        client_ip: str | None,
        route_config: RouteConfig | None,
    ) -> Response | None:
        has_route_rules = route_config is not None and bool(route_config.behavior_rules)
        if not client_ip or not (has_route_rules or self._global_throttle_rules):
            return None
        refused = await self.behavioral_processor.process_usage_rules(
            guard_request, client_ip, route_config
        )
        if refused is None:
            return None
        response = unwrap_response(refused)
        self._inject_cors_headers(response, request.headers)
        return response

    async def _process_decorator_usage_rules(
        self, request: Request, client_ip: str, route_config: RouteConfig
    ) -> Response | None:
        guard_request = StarletteGuardRequest(request)
        refused = await self.behavioral_processor.process_usage_rules(
            guard_request, client_ip, route_config
        )
        return None if refused is None else unwrap_response(refused)

    async def _process_decorator_return_rules(
        self,
        request: Request,
        response: Response,
        client_ip: str,
        route_config: RouteConfig,
    ) -> None:
        from guard.adapters import StarletteGuardResponse

        guard_request = StarletteGuardRequest(request)
        guard_response = StarletteGuardResponse(response)
        await self.behavioral_processor.process_return_rules(
            guard_request, guard_response, client_ip, route_config
        )

    def _get_endpoint_id(self, request: Request) -> str:
        guard_request = StarletteGuardRequest(request)
        result: str = self.behavioral_processor.get_endpoint_id(guard_request)
        return result

    async def refresh_cloud_ip_ranges(self) -> None:
        if not self.config.block_cloud_providers:
            return

        providers: set[str] = {
            str(provider) for provider in self.config.block_cloud_providers
        }

        cloud_manager = cloud_handler_for(self.config)
        if self.config.enable_redis and self.redis_handler:
            await cloud_manager.refresh_async(
                providers,
                ttl=self.config.cloud_ip_refresh_interval,
            )
        else:
            await cloud_manager.refresh(providers)
        self.last_cloud_ip_refresh = int(time.time())

    async def create_error_response(
        self, status_code: int, default_message: str
    ) -> GuardResponse:
        return await self.response_factory.create_error_response(
            status_code, default_message
        )

    async def reset(self) -> None:
        await self.rate_limit_handler.reset()

    async def initialize(self) -> None:
        if self.security_pipeline is None:
            self._build_security_pipeline()

        await self.handler_initializer.initialize_redis_handlers()
        self.geo_ip_handler = self.handler_initializer.geo_ip_handler

        await self.handler_initializer.initialize_agent_integrations()

        if self.handler_initializer.composite_handler is not None:
            self.agent_handler = self.handler_initializer.composite_handler
            self.event_bus = self.handler_initializer.build_event_bus(
                geo_ip_handler=self.geo_ip_handler
            )
            self.metrics_collector = self.handler_initializer.build_metrics_collector()
            self._build_event_dependent_contexts()

    def get_initialization_status(self) -> dict[str, JsonValue]:
        status = self.handler_initializer.get_initialization_status()
        encoded: dict[str, JsonValue] = jsonable_encoder(status)
        return encoded

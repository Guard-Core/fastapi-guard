from typing import TYPE_CHECKING

from guard_core.core.behavioral import BehavioralContext, BehavioralProcessor
from guard_core.core.bypass import BypassContext, BypassHandler
from guard_core.core.events import MetricsCollector, SecurityEventBus
from guard_core.core.initialization import HandlerInitializer
from guard_core.core.responses import ErrorResponseFactory, ResponseContext
from guard_core.core.routing import RouteConfigResolver, RoutingContext
from guard_core.core.validation import RequestValidator, ValidationContext

if TYPE_CHECKING:
    from guard._middleware_state import MiddlewareState
    from guard.middleware import SecurityMiddleware


def build_engine_collaborators(middleware: "SecurityMiddleware") -> None:
    middleware.event_bus = SecurityEventBus(
        middleware.agent_handler, middleware.config, middleware.geo_ip_handler
    )
    middleware.metrics_collector = MetricsCollector(
        middleware.agent_handler, middleware.config
    )

    middleware.handler_initializer = HandlerInitializer(
        config=middleware.config,
        redis_handler=middleware.redis_handler,
        agent_handler=middleware.agent_handler,
        geo_ip_handler=middleware.geo_ip_handler,
        rate_limit_handler=middleware.rate_limit_handler,
        guard_decorator=middleware.guard_decorator,
        adapter="fastapi-guard",
    )

    routing_context = RoutingContext(
        config=middleware.config,
        logger=middleware.logger,
        guard_decorator=middleware.guard_decorator,
    )
    middleware.route_resolver = RouteConfigResolver(routing_context)
    middleware._global_throttle_rules = any(
        rule.action == "throttle" for rule in middleware.config.global_behavior_rules
    )


def register_state_of(middleware: "SecurityMiddleware", owner: object) -> None:
    from guard._middleware_state import MiddlewareState, register_state

    register_state(
        middleware.config,
        middleware.guard_decorator,
        MiddlewareState(
            security_pipeline=middleware.security_pipeline,
            composite_handler=middleware.handler_initializer.composite_handler,
            event_bus=middleware.event_bus,
            metrics_collector=middleware.metrics_collector,
            response_factory=middleware.response_factory,
            validator=middleware.validator,
            bypass_handler=middleware.bypass_handler,
            behavioral_processor=middleware.behavioral_processor,
            handler_initializer=middleware.handler_initializer,
            agent_handler=middleware.agent_handler,
        ),
        owner,
    )


def adopt_warm_state(
    middleware: "SecurityMiddleware", state: "MiddlewareState"
) -> None:
    middleware.security_pipeline = state.security_pipeline
    middleware.event_bus = state.event_bus
    middleware.metrics_collector = state.metrics_collector
    middleware.response_factory = state.response_factory
    middleware.validator = state.validator
    middleware.bypass_handler = state.bypass_handler
    middleware.behavioral_processor = state.behavioral_processor
    middleware.handler_initializer = state.handler_initializer
    if state.composite_handler is not None:
        middleware.agent_handler = state.composite_handler
    elif state.agent_handler is not None:
        middleware.agent_handler = state.agent_handler


def build_event_dependent_contexts(middleware: "SecurityMiddleware") -> None:
    response_context = ResponseContext(
        config=middleware.config,
        logger=middleware.logger,
        metrics_collector=middleware.metrics_collector,
        agent_handler=middleware.agent_handler,
        redis_handler=middleware.redis_handler,
        guard_decorator=middleware.guard_decorator,
        response_factory=middleware._guard_response_factory,
    )
    middleware.response_factory = ErrorResponseFactory(response_context)

    validation_context = ValidationContext(
        config=middleware.config,
        logger=middleware.logger,
        event_bus=middleware.event_bus,
    )
    middleware.validator = RequestValidator(validation_context)

    bypass_context = BypassContext(
        config=middleware.config,
        logger=middleware.logger,
        event_bus=middleware.event_bus,
        route_resolver=middleware.route_resolver,
        response_factory=middleware.response_factory,
        validator=middleware.validator,
    )
    middleware.bypass_handler = BypassHandler(bypass_context)

    behavioral_context = BehavioralContext(
        config=middleware.config,
        logger=middleware.logger,
        event_bus=middleware.event_bus,
        guard_decorator=middleware.guard_decorator,
        behavior_tracker=middleware.handler_initializer.behavior_tracker,
        middleware=middleware,
    )
    middleware.behavioral_processor = BehavioralProcessor(behavioral_context)


def build_security_pipeline(middleware: "SecurityMiddleware") -> None:
    from guard_core.core.checks import DEFAULT_CHECK_CLASSES, build_default_pipeline

    pipeline = build_default_pipeline(middleware)
    middleware.security_pipeline = pipeline
    middleware.logger.info(
        f"Security pipeline initialized with {len(pipeline)} checks: "
        f"{pipeline.get_check_names()} "
        f"({len(DEFAULT_CHECK_CLASSES) - len(pipeline)} skipped)"
    )


def warn_if_eager_init_not_honored(middleware: "SecurityMiddleware") -> None:
    if middleware.config.lazy_init:
        return
    middleware.logger.warning(
        "lazy_init=False was set, but SecurityMiddleware is initializing on "
        "the first request instead of at ASGI startup because no lifespan "
        "hook warmed it. Wire guard.lifespan.guard_lifespan (or "
        "make_lifespan/guard_startup) into the app to get true boot-time "
        "initialization."
    )

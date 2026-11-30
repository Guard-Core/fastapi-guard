import threading
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import TypeVar, overload

from guard_core import release_app
from guard_core.adapter_support import REDIS_HANDLERS
from guard_core.core.events._handler_stop_bound import (
    DEFAULT_HANDLER_STOP_SECONDS,
    HANDLER_STOP_MARGIN_SECONDS,
)
from guard_core.core.initialization import HandlerInitializer
from guard_core.exceptions import GuardRedisError
from guard_core.handlers.redis_handler import RedisManager
from guard_core.models import SecurityConfig

from guard._declared_path_params import report_declared_path_params
from guard._decorator_adoption import resolve_app_state_decorator
from guard._middleware_state import drop_states_of, get_state
from guard.asgi import PureASGISecurityMiddleware
from guard.middleware import SecurityMiddleware

AppT = TypeVar("AppT")


_SECURITY_MIDDLEWARES = (SecurityMiddleware, PureASGISecurityMiddleware)


def _engine_of(node: object) -> SecurityMiddleware | None:
    # The pure-ASGI class holds a SecurityMiddleware as its engine.
    if isinstance(node, PureASGISecurityMiddleware):
        return node._engine
    return node if isinstance(node, SecurityMiddleware) else None


def _declared_security_entry(
    app: object,
) -> tuple[type, Mapping[str, object]] | None:
    for entry in getattr(app, "user_middleware", None) or ():
        cls = getattr(entry, "cls", None)
        if isinstance(cls, type) and issubclass(cls, _SECURITY_MIDDLEWARES):
            kwargs: Mapping[str, object] | None = getattr(entry, "kwargs", None)
            if kwargs is None:
                kwargs = getattr(entry, "options", {})
            return cls, kwargs
    return None


def _find_security_middleware(app: object) -> SecurityMiddleware | None:
    return _built_security_middleware(app) or _cold_security_middleware(app)


def _find_security_config(app: object) -> SecurityConfig | None:
    entry = _declared_security_entry(app)
    if entry is None:
        return None
    config = entry[1].get("config")
    return config if isinstance(config, SecurityConfig) else None


def _find_security_redis_handler(app: object) -> RedisManager | None:
    config = _find_security_config(app)
    if config is None or not config.enable_redis:
        return None
    handler = REDIS_HANDLERS.lookup(config)
    if isinstance(handler, RedisManager) and handler.is_connected_on_this_loop():
        return handler
    return None


def _built_security_middleware(app: object) -> SecurityMiddleware | None:
    node = getattr(app, "middleware_stack", None)
    while node is not None:
        engine = _engine_of(node)
        if engine is not None:
            return engine
        node = getattr(node, "app", None)
    return None


def _cold_security_middleware(app: object) -> SecurityMiddleware | None:
    state = getattr(app, "state", None)
    kept = getattr(state, "_guard_cold_security_middleware", None)
    if isinstance(kept, SecurityMiddleware):
        return kept
    entry = _declared_security_entry(app)
    if entry is None:
        return None
    # Built before the app's own stack exists, once: it is kept on the app.
    built = _engine_of(entry[0](app, **entry[1]))
    if state is not None:
        state._guard_cold_security_middleware = built
    return built


async def initialize_like_http_if_cold(app: object, config: SecurityConfig) -> None:
    decorator = resolve_app_state_decorator(app)
    if get_state(config, decorator) is not None:
        return
    middleware = _built_security_middleware(app) or _cold_security_middleware(app)
    if middleware is None:
        return
    if middleware.guard_decorator is None and decorator is not None:
        middleware._adopt_decorator(decorator)
    await middleware._ensure_initialized()


async def _warm_middleware_or_adopt(
    middleware: SecurityMiddleware, app: object
) -> None:
    decorator = resolve_app_state_decorator(app)
    if decorator is not None and decorator is not middleware.guard_decorator:
        middleware._adopt_decorator(decorator)
    middleware._routing_app = app
    warm = get_state(middleware.config, middleware.guard_decorator, app)
    if warm is not None:
        middleware._adopt_warm_state(warm)
        middleware.mark_initialized()
        return
    report_declared_path_params(middleware.config, app, middleware.guard_decorator)
    try:
        await middleware.initialize()
    except GuardRedisError as e:
        middleware.logger.error(
            "Redis unavailable during startup initialization: %s; startup "
            "continues. With redis_fail_open=True requests are served without "
            "Redis and the engine reconnects in the background; with "
            "redis_fail_open=False requests get 503 until Redis is reachable",
            e,
        )
        return
    middleware.mark_initialized()
    middleware._register_state(app)


async def _release_redis_hold(app: object) -> None:
    handler = _find_security_redis_handler(app)
    if handler is not None:
        await handler.close()


def _release_the_app(app: object) -> None:
    config = _find_security_config(app)
    if config is None:
        return
    release_app(config)
    drop_states_of(config, app)


# Keyed by id(config): SecurityConfig is unhashable, so no WeakKeyDictionary. An id
# is only held while a lifespan using that config runs, and every increment is paired
# with a decrement in the same finally, so a recycled id cannot meet a stale entry.
# The lock covers lifespans on loops in different threads (or a free-threaded build):
# it is taken twice per app lifetime, never on the request path.
_RUNNING_LIFESPANS: dict[int, int] = {}
_RUNNING_LIFESPANS_LOCK = threading.Lock()


# The engine's own bound of an agent stop: guard-agent's default for the seconds its
# stop() spends on the last flush, and what the rest of the stop (cancelling its
# loops, closing its transport) may take beyond that flush.
_DEFAULT_AGENT_STOP_SECONDS = DEFAULT_HANDLER_STOP_SECONDS
AGENT_STOP_MARGIN_SECONDS = HANDLER_STOP_MARGIN_SECONDS


# Which warm state's agent each running app holds, by the app's id: an app holds one
# from its warm start to its stop (its lifespan ending or its shutdown.complete). The
# agent is stopped by the last app holding it, not by the last app of the config:
# apps on one config with different decorators hold different warm states.
_AGENT_HOLDS: dict[int, HandlerInitializer] = {}


def _holder_id(middleware: SecurityMiddleware, owner: object | None) -> int:
    return id(owner if owner is not None else middleware)


def hold_agent_of(middleware: SecurityMiddleware, owner: object | None) -> None:
    with _RUNNING_LIFESPANS_LOCK:
        _AGENT_HOLDS[_holder_id(middleware, owner)] = middleware.handler_initializer


def forget_agent_hold(middleware: SecurityMiddleware, owner: object | None) -> None:
    with _RUNNING_LIFESPANS_LOCK:
        _AGENT_HOLDS.pop(_holder_id(middleware, owner), None)


def _initializer_no_running_app_holds(
    middleware: SecurityMiddleware, owner: object | None
) -> HandlerInitializer | None:
    """Drop the owner's hold. The warm state it held, or None when another running
    app holds that warm state or one that shares its agent handler, which that app
    still needs (guard-agent's handler is one object per process)."""
    with _RUNNING_LIFESPANS_LOCK:
        held = (
            _AGENT_HOLDS.pop(_holder_id(middleware, owner), None)
            or middleware.handler_initializer
        )
        agent = held.agent_handler
        for other in _AGENT_HOLDS.values():
            if other is held or (agent is not None and other.agent_handler is agent):
                return None
    return held


async def stop_agent_within_its_deadline(
    middleware: SecurityMiddleware, initializer: HandlerInitializer | None = None
) -> None:
    """Flush and stop the agent of a warm state (the middleware's own by default),
    once: the engine's stop is a no-op when the agent is already stopped. The engine
    bounds each handler's stop by that handler's own `stop_timeout`, or by
    `agent_stop_timeout` for a handler with none, plus a margin; a stop that outlasts
    it is abandoned so the shutdown goes on, and the overrun is logged here."""
    overruns = await (
        initializer or middleware.handler_initializer
    ).shutdown_agent_integrations(
        report_overruns=False,
        fallback_seconds=middleware.config.agent_stop_timeout
        or _DEFAULT_AGENT_STOP_SECONDS,
    )
    for overrun in overruns:
        middleware.logger.warning(
            "The guard agent did not finish stopping within %.1f s at shutdown: "
            "the events it still held are dropped",
            overrun.seconds,
        )


async def stop_agent_unless_a_lifespan_holds_it(
    middleware: SecurityMiddleware, owner: object | None = None
) -> None:
    """Flush and stop the agent of the warm state the owner held, once, unless
    another running app still holds it. A stopped agent is not stopped again."""
    initializer = _initializer_no_running_app_holds(middleware, owner)
    if initializer is not None:
        await stop_agent_within_its_deadline(middleware, initializer)


def _enter_lifespan_of(config: SecurityConfig | None) -> None:
    if config is not None:
        with _RUNNING_LIFESPANS_LOCK:
            _RUNNING_LIFESPANS[id(config)] = _RUNNING_LIFESPANS.get(id(config), 0) + 1


def _is_last_lifespan_of(config: SecurityConfig | None) -> bool:
    if config is None:
        return True
    with _RUNNING_LIFESPANS_LOCK:
        remaining = _RUNNING_LIFESPANS[id(config)] - 1
        if remaining:
            _RUNNING_LIFESPANS[id(config)] = remaining
            return False
        del _RUNNING_LIFESPANS[id(config)]
        return True


@asynccontextmanager
async def _guarded_app_lifetime(app: object) -> AsyncIterator[None]:
    """Warm the app, then release it however the lifespan ends (a startup failure,
    a cancellation, a normal shutdown, a close that raises). Apps sharing one config
    release it only when the last of them stops."""
    config = _find_security_config(app)
    _enter_lifespan_of(config)
    middleware: SecurityMiddleware | None = None
    try:
        middleware = _find_security_middleware(app)
        if middleware is not None:
            try:
                await _warm_middleware_or_adopt(middleware, app)
            finally:
                hold_agent_of(middleware, app)
        yield
    finally:
        try:
            if middleware is not None:
                await stop_agent_unless_a_lifespan_holds_it(middleware, app)
        finally:
            if _is_last_lifespan_of(config):
                try:
                    await _release_redis_hold(app)
                finally:
                    _release_the_app(app)


@asynccontextmanager
async def guard_lifespan(app: object) -> AsyncIterator[None]:
    async with _guarded_app_lifetime(app):
        yield


async def guard_startup(app: object) -> None:
    middleware = _find_security_middleware(app)
    if middleware is not None:
        await _warm_middleware_or_adopt(middleware, app)


@overload
def make_lifespan(
    existing_lifespan: None = None,
) -> Callable[[object], AbstractAsyncContextManager[None]]: ...


@overload
def make_lifespan(
    existing_lifespan: Callable[[AppT], AbstractAsyncContextManager[None]],
) -> Callable[[AppT], AbstractAsyncContextManager[None]]: ...


@overload
def make_lifespan(
    existing_lifespan: Callable[
        [AppT], AbstractAsyncContextManager[Mapping[str, object]]
    ],
) -> Callable[[AppT], AbstractAsyncContextManager[Mapping[str, object]]]: ...


def make_lifespan(
    existing_lifespan: Callable[
        [AppT], AbstractAsyncContextManager[Mapping[str, object] | None]
    ]
    | None = None,
) -> Callable[[AppT], AbstractAsyncContextManager[Mapping[str, object] | None]]:
    @asynccontextmanager
    async def combined(app: AppT) -> AsyncIterator[Mapping[str, object] | None]:
        async with _guarded_app_lifetime(app):
            if existing_lifespan is not None:
                async with existing_lifespan(app) as state:
                    yield state
            else:
                yield None

    return combined

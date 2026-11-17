from __future__ import annotations

import copy
import gc
import pickle
import weakref
from collections.abc import Callable

import pytest
from fastapi import Depends, FastAPI, WebSocket
from fastapi.testclient import TestClient
from guard_core.models import SecurityConfig

from guard._middleware_state import get_state, register_state
from guard.lifespan import guard_lifespan
from guard.middleware import SecurityMiddleware
from guard.websocket import (
    _DETECTION_ATTRIBUTE,
    _get_ws_detection_middleware,
    _resolve_shared_suspicious_counts,
    guard_websocket,
)

# guard-core keeps one config in each of three singletons (the last config each was
# handed): SusPatternsManager._config, the module-level ip_ban_manager and
# _ban_threshold_report._remembered_context. Which of them hold one depends on what
# ran last, so up to three configs may outlive every app. More is a leaked app.
ENGINE_SINGLETON_CONFIGS = 3


def _app(config: SecurityConfig, lifespan: bool = False) -> FastAPI:
    app = FastAPI(lifespan=guard_lifespan) if lifespan else FastAPI()
    app.add_middleware(SecurityMiddleware, config=config)

    @app.get("/")
    def root() -> dict[str, bool]:
        return {"ok": True}

    @app.websocket("/ws")
    async def ws(websocket: WebSocket, _: None = Depends(guard_websocket)) -> None:
        await websocket.accept()
        await websocket.send_text("ok")

    return app


def _request_once(app: FastAPI) -> None:
    with TestClient(app) as client:
        client.get("/")


def _connect_websocket_once(app: FastAPI) -> None:
    with (
        TestClient(app, client=("127.0.0.1", 12345)) as client,
        client.websocket_connect("/ws"),
    ):
        pass


def _alive(configs: list[weakref.ref[SecurityConfig]]) -> int:
    gc.collect()
    return sum(1 for reference in configs if reference() is not None)


def _serve_apps(
    apps: int, serve: Callable[[FastAPI], None], own: list[weakref.ref[SecurityConfig]]
) -> int:
    for _ in range(apps):
        config = SecurityConfig(enable_redis=False)
        own.append(weakref.ref(config))
        serve(_app(config))
        del config
    return _alive(own)


@pytest.mark.parametrize("serve", [_request_once, _connect_websocket_once])
def test_dropped_apps_do_not_keep_their_security_config(
    serve: Callable[[FastAPI], None],
) -> None:
    own: list[weakref.ref[SecurityConfig]] = []
    live_after_10 = _serve_apps(10, serve, own)
    live_after_50 = _serve_apps(40, serve, own)
    assert live_after_10 <= ENGINE_SINGLETON_CONFIGS
    assert live_after_50 <= ENGINE_SINGLETON_CONFIGS


def test_one_app_reuses_one_detection_middleware_across_connections() -> None:
    config = SecurityConfig(enable_redis=False)
    app = _app(config)
    with TestClient(app, client=("127.0.0.1", 12345)) as client:
        with client.websocket_connect("/ws"):
            first = _get_ws_detection_middleware(config)
        with client.websocket_connect("/ws"):
            second = _get_ws_detection_middleware(config)
    assert first is second


def test_state_is_reused_by_a_rebuilt_middleware_and_the_websocket_path() -> None:
    config = SecurityConfig(enable_redis=False)
    app = _app(config, lifespan=True)
    with TestClient(app) as client:
        client.get("/")
        warm = get_state(config)
        assert warm is not None
        app.middleware_stack = app.build_middleware_stack()
        client.get("/")
        assert get_state(config) is warm
        assert _resolve_shared_suspicious_counts(app, config) is not None


def test_a_new_app_never_gets_a_dead_apps_state() -> None:
    dead_config = SecurityConfig(enable_redis=False)
    app = _app(dead_config)
    _request_once(app)
    dead_state = weakref.ref(get_state(dead_config))
    dead_config_id = id(dead_config)
    del app, dead_config
    # The two engine singletons still hold the last config; hand them another.
    _request_once(_app(SecurityConfig(enable_redis=False)))
    gc.collect()
    assert dead_state() is None
    # Allocate configs until one lands on the freed id (best effort), then check
    # that none of them finds a state it never registered.
    kept = []
    for _ in range(500):
        fresh = SecurityConfig(enable_redis=False)
        kept.append(fresh)
        assert get_state(fresh) is None
        if id(fresh) == dead_config_id:
            break
    new_app = _app(kept[-1])
    _request_once(new_app)
    assert get_state(kept[-1]) is not None


class _SlottedOwner:
    __slots__ = ("__weakref__",)


def test_an_owner_without_room_for_the_store_uses_the_ownerless_registry() -> None:
    config = SecurityConfig(enable_redis=False)
    app = _app(config)
    _request_once(app)
    state = get_state(config)
    assert state is not None
    other = SecurityConfig(enable_redis=False)
    register_state(other, None, state, _SlottedOwner())
    assert get_state(other) is state


def _model_copy(config: SecurityConfig) -> SecurityConfig:
    return config.model_copy()


def _model_copy_update(config: SecurityConfig) -> SecurityConfig:
    return config.model_copy(update={"rate_limit": 7})


def _pickle_round_trip(config: SecurityConfig) -> SecurityConfig:
    clone: SecurityConfig = pickle.loads(pickle.dumps(config))
    return clone


@pytest.mark.parametrize(
    "copy_config",
    [_model_copy, _model_copy_update, copy.copy, copy.deepcopy, _pickle_round_trip],
)
def test_a_copied_config_gets_its_own_detection_middleware(
    copy_config: Callable[[SecurityConfig], SecurityConfig],
) -> None:
    config = SecurityConfig(enable_redis=False)
    original = _get_ws_detection_middleware(config)
    clone = copy_config(config)
    middleware = _get_ws_detection_middleware(clone)
    assert middleware is not original
    assert middleware.config is clone
    assert _get_ws_detection_middleware(clone) is middleware
    assert _get_ws_detection_middleware(config) is original
    assert original.config is config


def _copy_forms() -> list[Callable[[SecurityConfig], SecurityConfig]]:
    forms: list[Callable[[SecurityConfig], SecurityConfig]] = [
        _model_copy,
        _model_copy_update,
        copy.copy,
        copy.deepcopy,
        _pickle_round_trip,
    ]
    replace = getattr(copy, "replace", None)
    return [*forms, replace] if replace is not None else forms


@pytest.mark.parametrize("copy_config", _copy_forms())
def test_a_copy_of_a_config_that_served_a_websocket_carries_no_parked_record(
    copy_config: Callable[[SecurityConfig], SecurityConfig],
) -> None:
    config = SecurityConfig(enable_redis=False)
    app = _app(config)
    with (
        TestClient(app, client=("127.0.0.1", 12345)) as client,
        client.websocket_connect("/ws"),
    ):
        pass
    parked = config.__dict__[_DETECTION_ATTRIBUTE]
    clone = copy_config(config)
    assert _DETECTION_ATTRIBUTE not in clone.__dict__
    assert config.__dict__[_DETECTION_ATTRIBUTE] is parked

"""An in-place change of a route list is seen the same as one that changes its length:
a same-length swap, a reorder, a change inside a mounted or included router, and a
sub-app mounted after startup. The table is walked once per change, never per
request."""

import logging
from collections.abc import Callable
from typing import Any

import pytest
from fastapi import APIRouter, FastAPI
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from guard import SecurityDecorator, _declared_path_params
from tests.test_declared_path_params import (
    CLASSES,
    LOGGER,
    _app,
    _config,
    _get,
    _missing,
    _problems,
)
from tests.test_declared_path_params_late_routes import _declare_ok

Mutation = Callable[[list[Any], Any], object]


def _ghost(decorator: SecurityDecorator, path: str) -> Route:
    @decorator.detection_exclusion(path_params={"ghost"})
    async def view(request: Any) -> JSONResponse:
        return JSONResponse({"ok": True})

    return Route(path, view)


def _plain(path: str) -> Route:
    async def view(request: Any) -> JSONResponse:
        return JSONResponse({"ok": True})

    return Route(path, view)


def _index_of(app: FastAPI, path: str) -> int:
    return next(i for i, r in enumerate(app.routes) if getattr(r, "path", "") == path)


@pytest.fixture
def walks(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    found: list[int] = []
    real = _declared_path_params.declared_path_param_problems

    def counting(*args: Any) -> Any:
        found.append(1)
        return real(*args)

    monkeypatch.setattr(_declared_path_params, "declared_path_param_problems", counting)
    return found


async def _warm(app: FastAPI) -> None:
    # The second request settles the decorator the first one adopted: after it the
    # table is walked only when it changes.
    assert await _get(app, "/ok") == 200
    assert await _get(app, "/ok") == 200


def _built(middleware_class: type) -> FastAPI:
    return _app(middleware_class, _config(fail_on_misconfiguration=False), _declare_ok)


SAME_LENGTH: dict[str, Mutation] = {
    "item": lambda routes, bad: routes.__setitem__(1, bad),
    "slice": lambda routes, bad: routes.__setitem__(slice(1, 2), [bad]),
    "reverse": lambda routes, bad: routes.reverse(),
    "sort": lambda routes, bad: routes.sort(
        key=lambda r: getattr(r, "path", ""), reverse=True
    ),
}
CHANGES_LENGTH: dict[str, Mutation] = {
    "append": lambda routes, bad: routes.append(bad),
    "insert": lambda routes, bad: routes.insert(0, bad),
    "extend": lambda routes, bad: routes.extend([bad]),
    "iadd": lambda routes, bad: routes.__iadd__([bad]),
    "delitem": lambda routes, bad: routes.__delitem__(0),
    "pop": lambda routes, bad: routes.pop(),
    "remove": lambda routes, bad: routes.remove(routes[0]),
    "clear": lambda routes, bad: routes.clear(),
}
EVERY_MUTATOR = {**SAME_LENGTH, **CHANGES_LENGTH}


@CLASSES
@pytest.mark.parametrize("name", list(EVERY_MUTATOR))
async def test_each_mutator_of_the_apps_routes_walks_the_table_once(
    middleware_class: type, name: str, walks: list[int]
) -> None:
    app = _built(middleware_class)
    await _warm(app)
    walks.clear()

    EVERY_MUTATOR[name](app.router.routes, _plain("/swapped"))
    for _ in range(5):
        await _get(app, "/ok")

    assert len(walks) == 1


@CLASSES
async def test_a_same_length_swap_for_a_bad_route_is_reported(
    middleware_class: type, caplog: pytest.LogCaptureFixture
) -> None:
    app = _built(middleware_class)
    caplog.set_level(logging.WARNING, logger=LOGGER)
    await _warm(app)
    assert _problems(caplog) == []

    app.router.routes[_index_of(app, "/other")] = _ghost(
        app.state.guard_decorator, "/swapped/{item_id}"
    )
    assert await _get(app, "/ok") == 200

    (problem,) = _problems(caplog)
    assert _missing("/swapped/{item_id}") in problem


@CLASSES
async def test_a_swap_inside_a_mounted_router_is_reported(
    middleware_class: type, caplog: pytest.LogCaptureFixture
) -> None:
    app = _built(middleware_class)
    inner = Mount("/m", routes=[Mount("/n", routes=[_plain("/seed")])])
    app.router.routes.append(inner)
    caplog.set_level(logging.WARNING, logger=LOGGER)
    await _warm(app)
    assert _problems(caplog) == []

    nested: Any = inner.routes[0]
    nested.routes[0] = _ghost(app.state.guard_decorator, "/y/{item_id}")
    assert await _get(app, "/ok") == 200

    assert len(_problems(caplog)) == 1


@CLASSES
async def test_a_swap_in_a_sub_app_mounted_after_startup_is_reported(
    middleware_class: type, caplog: pytest.LogCaptureFixture
) -> None:
    app = _built(middleware_class)
    caplog.set_level(logging.WARNING, logger=LOGGER)
    await _warm(app)
    sub = Starlette(routes=[_plain("/seed")])
    app.mount("/late", sub)
    await _warm(app)
    assert _problems(caplog) == []

    sub.router.routes[0] = _ghost(app.state.guard_decorator, "/y/{item_id}")
    assert await _get(app, "/ok") == 200

    assert len(_problems(caplog)) == 1


@CLASSES
async def test_a_swap_inside_an_included_router_walks_the_table(
    middleware_class: type, walks: list[int]
) -> None:
    app = _built(middleware_class)
    router = APIRouter(prefix="/inc")

    async def seed() -> dict[str, bool]:
        return {"seed": True}

    router.add_api_route("/seed", seed)
    app.include_router(router)
    await _warm(app)
    walks.clear()

    router.routes[0] = _plain("/swapped")
    assert await _get(app, "/ok") == 200

    assert len(walks) == 1


@CLASSES
async def test_assigning_a_new_list_of_the_same_length_is_seen(
    middleware_class: type, walks: list[int]
) -> None:
    app = _built(middleware_class)
    assert await _get(app, "/ok") == 200
    walks.clear()

    app.router.routes = list(reversed(app.router.routes))
    assert await _get(app, "/ok") == 200

    assert len(walks) == 1


@CLASSES
async def test_starlette_registration_still_works_and_the_list_stays_a_list(
    middleware_class: type,
) -> None:
    app = _built(middleware_class)
    assert await _get(app, "/ok") == 200

    async def added(request: Any) -> JSONResponse:
        return JSONResponse({"added": True})

    app.router.add_route("/added", added)
    app.mount("/sub", Starlette(routes=[_plain("/x")]))
    late = APIRouter()

    async def included() -> dict[str, bool]:
        return {"included": True}

    late.add_api_route("/included", included)
    app.include_router(late)

    assert isinstance(app.router.routes, list)
    assert [
        await _get(app, path) for path in ("/added", "/sub/x", "/included", "/ok")
    ] == [200, 200, 200, 200]


@CLASSES
async def test_a_list_type_of_the_users_own_is_left_as_it_is(
    middleware_class: type,
) -> None:
    class OwnList(list[Any]):
        pass

    app = _built(middleware_class)
    app.router.routes = OwnList(app.router.routes)
    assert await _get(app, "/ok") == 200

    assert type(app.router.routes) is OwnList

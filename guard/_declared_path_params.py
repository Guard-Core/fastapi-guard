from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass

from guard_core.adapter_support import (
    Problem,
    config_logger,
    detection_exclusion_path_param_problems,
    report_route_declaration_problems,
    route_unknown_to_decorator_problem,
)
from guard_core.decorators.base import BaseSecurityDecorator, RouteConfig
from guard_core.models import SecurityConfig
from starlette.routing import Host, Mount, Router

from guard._owned_mounts import owns_its_routes
from guard._revised_routes import ROUTE_MUTATIONS, RevisedRoutes


def _templates_and_endpoints(
    routes: Iterable[object], base: str = ""
) -> Iterator[tuple[str, object]]:
    for route in routes:
        included = getattr(route, "effective_route_contexts", None)
        if callable(included):
            for context in included():
                yield base + context.path, context.endpoint
        elif isinstance(route, (Mount, Host)) and owns_its_routes(route):
            continue
        elif isinstance(route, Mount):
            yield from _templates_and_endpoints(route.routes, base + route.path)
        elif isinstance(route, Host):
            yield from _templates_and_endpoints(route.routes, base)
        elif (endpoint := getattr(route, "endpoint", None)) is not None:
            yield base + getattr(route, "path", ""), endpoint


def _route_configs(
    routes: Iterable[object], guard_decorator: BaseSecurityDecorator
) -> Iterator[tuple[str, str | None, RouteConfig | None]]:
    for template, endpoint in _templates_and_endpoints(routes):
        route_id = getattr(endpoint, "_guard_route_id", None)
        route_config = guard_decorator.get_route_config(route_id) if route_id else None
        yield template, route_id, route_config


def declared_path_param_problems(
    app: object, guard_decorator: BaseSecurityDecorator | None
) -> list[Problem]:
    routes = getattr(app, "routes", None)
    if guard_decorator is None or routes is None:
        return []
    problems: list[Problem] = []
    unknown: dict[str, Problem] = {}
    for template, route_id, route_config in _route_configs(routes, guard_decorator):
        if route_id and route_config is None:
            unknown.setdefault(
                str(route_id), route_unknown_to_decorator_problem(str(route_id))
            )
        elif declared := getattr(route_config, "excluded_detection_path_params", None):
            problems += detection_exclusion_path_param_problems(
                str(route_id), template, declared
            )
    return problems + list(unknown.values())


def report_declared_path_params(
    config: SecurityConfig,
    app: object,
    guard_decorator: BaseSecurityDecorator | None,
    *,
    problems: list[Problem] | None = None,
    log_refusal: bool = False,
) -> None:
    """The one report point, at the lifespan warm, at the lazy first request and
    again whenever the route table changes (a route can be added after startup).
    With fail_on_misconfiguration every request raises a fresh error from the
    cached problems and the refusal is logged once per change; without it each
    problem is warned once."""
    if problems is None:
        problems = declared_path_param_problems(app, guard_decorator)
    if log_refusal and problems and config.fail_on_misconfiguration:
        config_logger.error(
            "Every request is refused until this is fixed: %s", "; ".join(problems)
        )
    report_route_declaration_problems(
        config, problems, logger=config_logger, stacklevel=2
    )


# One entry per route list: (index of the parent entry, index of the route in it,
# id of the list, its length, or -1 when the list notes its own changes). The list is
# the app's own routes, an included router's, a Mount's or a Host's. The cache keeps
# these numbers and the problem strings, never a router or a list, so it cannot keep
# the app alive.
_Layout = tuple[tuple[int, int, int, int], ...]
_CACHE_ATTRIBUTE = "guard_declared_path_params_cache"


@dataclass(frozen=True)
class _Cache:
    layout: _Layout
    decorator_id: int
    problems: tuple[Problem, ...]
    # The number ROUTE_MUTATIONS held when the walk began: an in-place change of a
    # route list since then (a swap, an append) shows as a different number.
    mutations: int
    # Counts the layouts built for this app, so what is keyed on the route table
    # (the middleware's route-match cache) can tell it changed.
    revision: int = 1


def route_table_revision(app: object) -> int:
    cache = getattr(getattr(app, "state", None), _CACHE_ATTRIBUTE, None)
    return cache.revision if isinstance(cache, _Cache) else 0


def _routes_of(route: object) -> Sequence[object] | None:
    included = getattr(route, "original_router", None)
    if included is not None:
        routes: Sequence[object] = included.routes
        return routes
    if isinstance(route, (Mount, Host)):
        return route.routes
    return None


def _identity(routes: Sequence[object]) -> int:
    # An empty list may be rebuilt on every access (a Mount of a plain ASGI app),
    # so only its length counts until it holds a route.
    return id(routes) if routes else 0


def _owning_router(app: object) -> Router | None:
    """The Router whose ``routes`` attribute holds the list: the app's own router, or
    the Router itself. A Mount or Host exposes the list through a read-only property,
    so the list is swapped on the Router behind it, never on the Mount."""
    if isinstance(app, Router):
        return app
    router = getattr(app, "router", None)
    return router if isinstance(router, Router) else None


def _router_behind(route: object) -> Router | None:
    included = getattr(route, "original_router", None)
    if included is not None:
        return _owning_router(included)
    if isinstance(route, Mount):
        return _owning_router(getattr(route, "_base_app", None))
    if isinstance(route, Host):
        return _owning_router(route.app)
    return None


def _swap_for_a_list_that_notes_changes(router: Router | None) -> None:
    # shortcut: a reference kept to the old list before the swap sees changes this
    # check never does, upgrade when Starlette exposes a route table revision. A
    # Router whose routes cannot be assigned keeps the length and identity rules.
    if router is None or type(router.routes) is not list:
        # Already swapped, or a list type of the user's own, which stays as it is.
        return
    try:
        router.routes = RevisedRoutes(router.routes)
    except AttributeError:
        return


def _length_rule(routes: Sequence[object]) -> int:
    return -1 if isinstance(routes, RevisedRoutes) else len(routes)


def _layout_of(root: Sequence[object]) -> _Layout:
    layout = [(-1, -1, _identity(root), _length_rule(root))]
    pending = [(0, root)]
    while pending:
        parent, routes = pending.pop()
        for index, route in enumerate(routes):
            _swap_for_a_list_that_notes_changes(_router_behind(route))
            nested = _routes_of(route)
            if nested is not None:
                layout.append((parent, index, _identity(nested), _length_rule(nested)))
                pending.append((len(layout) - 1, nested))
    return tuple(layout)


def _layout_holds(root: Sequence[object], layout: _Layout) -> bool:
    resolved: list[Sequence[object]] = []
    for parent, index, identity, length in layout:
        if parent < 0:
            routes: Sequence[object] | None = root
        else:
            try:
                child = resolved[parent][index]
            except IndexError:
                # A threadpool thread shrank the parent after its length was checked.
                return False
            routes = _routes_of(child)
        if (
            routes is None
            or _identity(routes) != identity
            or (length >= 0 and len(routes) != length)
        ):
            return False
        resolved.append(routes)
    return True


def _rebuilt_cache(
    app: object,
    state: object,
    guard_decorator: BaseSecurityDecorator | None,
    previous: object,
    root: Sequence[object],
) -> _Cache:
    mutations = ROUTE_MUTATIONS.value
    _swap_for_a_list_that_notes_changes(_owning_router(app))
    cache = _Cache(
        _layout_of(getattr(app, "routes", root)),
        id(guard_decorator),
        tuple(declared_path_param_problems(app, guard_decorator)),
        mutations,
        previous.revision + 1 if isinstance(previous, _Cache) else 1,
    )
    setattr(state, _CACHE_ATTRIBUTE, cache)
    return cache


def check_declared_path_params_on_request(
    config: SecurityConfig, app: object, guard_decorator: BaseSecurityDecorator | None
) -> None:
    """Per request, in the number of route lists and not of routes: walk the whole
    table again only when a list changed. While problems stand and the flag is on,
    every request raises a fresh error built from the cached problems. An app with
    no decorator keeps the layout too, for the route-match cache."""
    root = getattr(app, "routes", None)
    state = getattr(app, "state", None)
    if not isinstance(root, Sequence) or state is None:
        return
    found = getattr(state, _CACHE_ATTRIBUTE, None)
    if (
        isinstance(found, _Cache)
        and found.mutations == ROUTE_MUTATIONS.value
        and found.decorator_id == id(guard_decorator)
        and _layout_holds(root, found.layout)
    ):
        if found.problems and config.fail_on_misconfiguration:
            report_declared_path_params(
                config, app, guard_decorator, problems=list(found.problems)
            )
        return
    cache = _rebuilt_cache(app, state, guard_decorator, found, root)
    if guard_decorator is not None:
        report_declared_path_params(
            config,
            app,
            guard_decorator,
            problems=list(cache.problems),
            log_refusal=True,
        )

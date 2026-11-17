import asyncio
import logging
import stat
import threading
import weakref
from collections import OrderedDict
from collections.abc import Iterable, Iterator, Mapping

from fastapi import Request
from guard_core.adapter_support import observe_sampled_key
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.core.checks.route_prefixes import template_route_prefix
from starlette.routing import Host, Match, Mount, get_route_path
from starlette.staticfiles import StaticFiles
from starlette.types import Scope

from guard._declared_path_params import route_table_revision
from guard._owned_mounts import owns_its_routes
from guard._route_gate_host import route_gate_host
from guard.adapters import StarletteGuardRequest


def _static_file_is_served(static_files: StaticFiles, scope: Scope) -> bool:
    try:
        _, file_stat = static_files.lookup_path(static_files.get_path(scope))
    except ValueError:
        return False
    return file_stat is not None and stat.S_ISREG(file_stat.st_mode)


_ROUTE_MATCH_FAILURE_SAMPLE_WINDOW_SECONDS = 60
_route_match_failure_lock = threading.Lock()
_route_match_failure_samples: OrderedDict[str, float] = OrderedDict()


def _sample_route_match_failure_line(route: object) -> bool:
    return observe_sampled_key(
        _route_match_failure_samples,
        _route_match_failure_lock,
        type(route).__qualname__,
        window=_ROUTE_MATCH_FAILURE_SAMPLE_WINDOW_SECONDS,
        max_tracked=64,
    )


_FULL = (Match.FULL,)
_MOUNT_TEMPLATE = "guard_mount_template"
_ROUTE_TEMPLATE = "guard_route_template"
_OWNED_ROUTES = "guard_owned_routes"
_ROUTE_MATCH_CACHE_SIZE = 4096
_ROUTE_MATCH_KEY_MAX_LENGTH = 256
_RouteMatch = tuple[object, dict[str, object], str | None, bool]


def _bounded_key_part(text: str) -> str | int:
    return text if len(text) <= _ROUTE_MATCH_KEY_MAX_LENGTH else hash(text)


_FULL_OR_PARTIAL = (Match.FULL, Match.PARTIAL)


def _path_params(values: Mapping[str, object]) -> tuple[tuple[str, str], ...]:
    return tuple(sorted((name, str(value)) for name, value in values.items()))


def _router_route_prefixes(routes: Iterable[object], base: str) -> list[str]:
    prefixes: list[str] = []
    for route in routes:
        path = getattr(route, "path", None)
        if path is None:
            prefixes.append("/")
        elif isinstance(route, Mount):
            mounted = base + path
            prefixes.append(mounted)
            inner = route.routes
            prefixes.extend(
                _router_route_prefixes(inner, mounted) if inner else [mounted + "/"]
            )
        else:
            prefixes.append(template_route_prefix(base + path))
    return prefixes


def _route_id_of(endpoint: object, owned: bool) -> str | None:
    # An app mounted with a guard middleware of its own enforces its routes itself.
    return None if owned else getattr(endpoint, "_guard_route_id", None)


class _RouteResolution:
    """The route walk SecurityMiddleware answers the pipeline with: which route a
    request or a path reaches, its template and its endpoint identity."""

    logger: logging.Logger
    security_pipeline: SecurityCheckPipeline | None
    _routing_app: object
    _route_matches: OrderedDict[tuple[object, ...], _RouteMatch]
    _route_matches_of: tuple[weakref.ref[object], int] | None
    _route_walk_failed: bool

    def _resolve_route(self, request: Request) -> object:
        return self._resolve_route_with_params(request.scope)[0]

    def _resolve_route_with_params(
        self, scope: Scope
    ) -> tuple[object, dict[str, object]]:
        route, params, _, _ = self._resolve_route_match(scope)
        return route, params

    def _resolve_route_match(
        self, scope: Scope
    ) -> tuple[object, dict[str, object], str | None, bool]:
        route = scope.get("route")
        if route:
            return (
                route,
                scope.get("path_params", {}),
                getattr(route, "path", None),
                False,
            )
        host = route_gate_host()
        app = scope.get("app")
        if not host or app is None:
            return self._walk_route_match(scope)
        matches = self._route_matches_for(app)
        # Attacker-chosen text is keyed by its hash (randomized per process, so a
        # collision cannot be built) and the cache is an LRU: at most 4096 short keys.
        key = (
            scope.get("type"),
            scope.get("method"),
            _bounded_key_part(scope.get("path", "")),
            _bounded_key_part(scope.get("root_path", "")),
            _bounded_key_part(host),
        )
        found = matches.get(key)
        if found is not None:
            matches.move_to_end(key)
            return found[0], dict(found[1]), found[2], found[3]
        match = self._walk_route_match(scope)
        if self._route_walk_failed:
            return match
        matches[key] = match
        if len(matches) > _ROUTE_MATCH_CACHE_SIZE:
            matches.popitem(last=False)
        return match

    def _route_matches_for(
        self, app: object
    ) -> OrderedDict[tuple[object, ...], _RouteMatch]:
        # Valid while this app's route table holds the layout the per-request check
        # (check_declared_path_params_on_request) last saw: a route added later, at
        # the top or under a Mount, bumps the revision and empties the cache.
        revision = route_table_revision(app)
        held = self._route_matches_of
        if held is None or held[0]() is not app or held[1] != revision:
            self._route_matches.clear()
            self._route_matches_of = (weakref.ref(app), revision)
        return self._route_matches

    def _walk_route_match(self, scope: Scope) -> _RouteMatch:
        self._route_walk_failed = False
        route, params, matched = next(
            self._matching_routes_in_scope(scope, _FULL), (None, {}, {})
        )
        return (
            route,
            params,
            matched.get(_ROUTE_TEMPLATE),
            matched.get(_OWNED_ROUTES, False),
        )

    def _matching_routes(
        self, scope: Scope, accepted: tuple[Match, ...]
    ) -> Iterator[tuple[object, dict[str, object]]]:
        for route, params, _ in self._matching_routes_in_scope(scope, accepted):
            yield route, params

    def _matching_routes_in_scope(
        self, scope: Scope, accepted: tuple[Match, ...]
    ) -> Iterator[tuple[object, dict[str, object], Scope]]:
        app = scope.get("app")
        routes = getattr(app, "routes", None)
        if not routes:
            return
        redirect_slashes = getattr(
            getattr(app, "router", app), "redirect_slashes", False
        )
        yield from self._match_router(routes, scope, set(), redirect_slashes, accepted)

    def _match_router(
        self,
        routes: Iterable[object],
        scope: Scope,
        seen: set[tuple[int, object, object]],
        redirect_slashes: bool,
        accepted: tuple[Match, ...],
    ) -> Iterator[tuple[object, dict[str, object], Scope]]:
        # Starlette's router answers a path none of its routes match with a 307 to the
        # same path with the trailing slash toggled, when a route matches there, so that
        # route's decorator config is the one that governs this request. Each router
        # decides with its own redirect_slashes: a mounted app for the paths under its
        # mount, the including app for an included router's routes.
        found = False
        for match in self._match_route(routes, scope, seen, accepted):
            found = True
            yield match
        if found or not redirect_slashes:
            return
        route_path = get_route_path(scope)
        if route_path == "/" or any(
            self._route_match(r, scope)[0] != Match.NONE for r in routes
        ):
            return
        path = scope["path"]
        toggled = path.rstrip("/") if route_path.endswith("/") else f"{path}/"
        yield from self._match_route(routes, {**scope, "path": toggled}, seen, accepted)

    def _match_route(
        self,
        routes: Iterable[object],
        scope: Scope,
        seen: set[tuple[int, object, object]],
        accepted: tuple[Match, ...],
    ) -> Iterator[tuple[object, dict[str, object], Scope]]:
        # This middleware is a BaseHTTPMiddleware, so it runs before the router
        # and scope["route"] is unset. Replicate Starlette's matching, descending
        # into sub-routers / mounts (FastAPI's include_router inserts a wrapper
        # route whose real routes are nested inside), so per-route decorator
        # config resolves for path-parameter and include_router routes, not only
        # routes flattened directly onto the app. Each hit is the route, the path
        # parameters Starlette captured on the way down and the scope the route
        # was matched with (its root_path tells a static mount where it starts).
        if not self._first_visit(seen, routes, scope):
            return
        for r in routes:
            match, child = self._route_match(r, scope)
            if match not in accepted:
                continue
            candidate = r
            r = self._unwrap_candidate(r)
            params = child.get("path_params", {})
            child_scope = {**scope, **child}
            # The template is declared text only: each Mount's own path template and
            # the route's, never root_path, which carries the end user's value. A
            # FastAPI include proxy holds the path with the include prefix applied,
            # which the unwrapped route lacks.
            mount_template = scope.get(_MOUNT_TEMPLATE, "")
            own = getattr(candidate, "path", None)
            if not isinstance(own, str):
                own = getattr(r, "path", None)
            if isinstance(own, str):
                child_scope[_ROUTE_TEMPLATE] = mount_template + own
            if getattr(r, "endpoint", None) is not None:
                yield r, params, child_scope
                continue
            if not self._first_visit(seen, r, child_scope):
                continue
            sub_routes = self._sub_routes(r)
            if not sub_routes:
                yield r, params, child_scope
            else:
                self._enter_mount(r, child_scope, mount_template)
                # A Mount with middleware keeps the mounted app, whose routes these
                # are, in _base_app and the middleware-wrapped one in app.
                mounted = getattr(r, "_base_app", getattr(r, "app", None))
                yield from self._match_router(
                    sub_routes,
                    child_scope,
                    seen,
                    getattr(
                        getattr(mounted, "router", mounted), "redirect_slashes", False
                    ),
                    accepted,
                )

    def _enter_mount(
        self, route: object, child_scope: Scope, mount_template: str
    ) -> None:
        if isinstance(route, Mount):
            child_scope[_MOUNT_TEMPLATE] = mount_template + route.path
        if isinstance(route, (Mount, Host)) and owns_its_routes(route):
            child_scope[_OWNED_ROUTES] = True

    def _first_visit(
        self, seen: set[tuple[int, object, object]], node: object, scope: Scope
    ) -> bool:
        # Replaces a fixed depth cap, which silently abandoned the walk and left
        # deeply nested routes unresolved. Marking the route and its sub-route
        # collection stops mount cycles and keeps a graph that reaches the same
        # collection by many paths linear rather than exponential. Ids are safe as
        # keys: every collection walked is owned by a live app, router or route
        # held on the call stack, so none can be freed and recycled mid-walk.
        key = (id(node), scope.get("path"), scope.get("root_path"))
        if key in seen:
            return False
        seen.add(key)
        return True

    def _unwrap_candidate(self, route: object) -> object:
        # FastAPI's include machinery matches through _EffectiveRouteContext proxies
        # that hold the prefix-corrected route; that inner route is what carries the
        # endpoint and the sub-routes, and its child scope is already applied here.
        return (
            getattr(route, "starlette_route", None)
            or getattr(route, "original_route", None)
            or route
        )

    def _route_match(self, route: object, scope: Scope) -> tuple[Match, Scope]:
        matches = getattr(route, "matches", None)
        if matches is None:
            return Match.NONE, {}
        try:
            match, child = matches(scope)
        except Exception:
            self._route_walk_failed = True
            if _sample_route_match_failure_line(route):
                self.logger.exception(
                    "%s.matches raised while resolving the route; the request is "
                    "treated as unresolved, so per-route decorator config is not "
                    "applied to it",
                    type(route).__qualname__,
                )
            return Match.NONE, {}
        return match, child

    def _sub_routes(self, route: object) -> Iterable[object]:
        # FastAPI's _IncludedRouter keeps sub-routes un-prefixed and only applies the
        # combined include prefix in effective_candidates(); descending into
        # original_router.routes instead resolves nothing past one nesting level.
        candidates = getattr(route, "effective_candidates", None)
        if callable(candidates):
            effective: Iterable[object] = candidates()
            return effective
        included = getattr(route, "original_router", None)
        mounted = getattr(route, "app", None)
        return (
            getattr(route, "routes", None)
            or getattr(included, "routes", None)
            or getattr(mounted, "routes", None)
            or []
        )

    def _record_route_template(
        self, guard_request: StarletteGuardRequest, template: object
    ) -> None:
        if isinstance(template, str):
            guard_request.state.guard_route_template = template

    def _populate_guard_state(
        self, guard_request: StarletteGuardRequest, request: Request
    ) -> None:
        app_obj = request.scope.get("app")
        if app_obj and hasattr(app_obj, "state"):
            app_decorator = getattr(app_obj.state, "guard_decorator", None)
            if app_decorator:
                guard_request.state.guard_decorator = app_decorator

        self._routing_app = app_obj
        self._route_walk_failed = False
        route, path_params, template, owned = self._resolve_route_match(request.scope)
        if self._route_walk_failed:
            guard_request.state.guard_route_unresolved = True
        if not route:
            guard_request.state.guard_route_unresolved = True
            return

        self._record_route_template(guard_request, template)
        self._record_endpoint_identity(guard_request, route, owned, path_params)

    def _record_endpoint_identity(
        self,
        guard_request: StarletteGuardRequest,
        route: object,
        owned: bool,
        path_params: Mapping[str, object],
    ) -> None:
        ep = getattr(route, "endpoint", None)
        if ep is None:
            return

        route_id = _route_id_of(ep, owned)
        if route_id is not None:
            guard_request.state.guard_route_id = route_id
        try:
            endpoint_id = f"{ep.__module__}.{ep.__qualname__}"
        except AttributeError:
            pass
        else:
            guard_request.state.guard_endpoint_id = endpoint_id
        if getattr(self.security_pipeline, "needs_route_identity", False):
            guard_request.state.guard_route_identity = (ep, _path_params(path_params))

    def _path_scope(self, path: str) -> Scope:
        return {
            "type": "http",
            "path": path,
            "root_path": "",
            "method": "GET",
            "headers": [(b"host", route_gate_host().encode("latin-1"))],
            "app": self._routing_app,
        }

    async def _static_file_exists(self, path: str) -> bool:
        scope = self._path_scope(path)
        route, _, matched_scope = next(
            self._matching_routes_in_scope(scope, _FULL), (None, {}, {})
        )
        static_files = getattr(route, "_base_app", getattr(route, "app", None))
        if not isinstance(route, Mount) or not isinstance(static_files, StaticFiles):
            return False
        return await asyncio.to_thread(
            _static_file_is_served, static_files, matched_scope
        )

    def _resolve_route_identities(
        self, path: str
    ) -> tuple[tuple[object, tuple[tuple[str, str], ...]], ...]:
        identities = {
            (endpoint, _path_params(params)): None
            for route, params in self._matching_routes(
                self._path_scope(path), _FULL_OR_PARTIAL
            )
            if (endpoint := getattr(route, "endpoint", None)) is not None
        }
        return tuple(identities)

    def _allowed_methods(self, path: str) -> tuple[str, ...]:
        return tuple(
            sorted(
                {
                    method
                    for route, _ in self._matching_routes(
                        self._path_scope(path), _FULL_OR_PARTIAL
                    )
                    for method in getattr(route, "methods", None) or ()
                }
            )
        )

    def _static_route_prefixes(self) -> tuple[str, ...]:
        routes = getattr(self._routing_app, "routes", None)
        if routes is None:
            return ("/",)
        return tuple(_router_route_prefixes(routes, ""))

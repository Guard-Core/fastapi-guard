from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from guard_core.core.routing import RouteConfigResolver
from guard_core.decorators.base import RouteConfig
from guard_core.protocols.request_protocol import GuardRequest

if TYPE_CHECKING:
    from guard_core.decorators.base import BaseSecurityDecorator

    from guard.middleware import SecurityMiddleware


@dataclass(slots=True)
class GuardStart:
    """What the start of a guard left behind. A started request reads none of it."""

    started: bool = False
    redis_at_start: bool = False
    decorator: BaseSecurityDecorator | None = None
    # The first started decorator's counter. Another one would count anew.
    first_tracker: Any = None


class GuardAsBuilt:
    """What the checks ask: the guard as it is now, with the given decorator.

    Not a copy of the guard: copying reads its attribute dictionary, and Python 3.11
    and later then read every attribute of that guard more slowly.
    """

    def __init__(
        self, guard: SecurityMiddleware, decorator: BaseSecurityDecorator | None
    ) -> None:
        self.config = guard.config
        self.logger = guard.logger
        self.last_cloud_ip_refresh = guard.last_cloud_ip_refresh
        self.suspicious_request_counts = guard.suspicious_request_counts
        self.event_bus = guard.event_bus
        self.route_resolver = guard.route_resolver
        self.response_factory = guard.response_factory
        self.rate_limit_handler = guard.rate_limit_handler
        self.agent_handler = guard.agent_handler
        self.geo_ip_handler = guard.geo_ip_handler
        self.guard_response_factory = guard.guard_response_factory
        self.create_error_response = guard.create_error_response
        self.refresh_cloud_ip_ranges = guard.refresh_cloud_ip_ranges
        self.guard_decorator = decorator


class BothDecoratorsResolver(RouteConfigResolver):
    """A page's rules from the request state's decorator, else from the given one."""

    def get_route_config(self, request: GuardRequest) -> RouteConfig | None:
        on_state = getattr(request.state, "guard_decorator", None)
        route_id = getattr(request.state, "guard_route_id", None)
        if on_state is not None and route_id:
            route_config: RouteConfig | None = on_state.get_route_config(route_id)
            if route_config is not None:
                return route_config
        return super().get_route_config(request)


def resolve_app_state_decorator(app: Any) -> Any:
    state = getattr(app, "state", None)
    return getattr(state, "guard_decorator", None)


def adopt_app_state_decorator(guard_decorator: Any, request: Any) -> Any:
    if guard_decorator is not None or request is None:
        return guard_decorator
    scope = getattr(request, "scope", None)
    if not isinstance(scope, dict):
        return guard_decorator
    return resolve_app_state_decorator(scope.get("app"))

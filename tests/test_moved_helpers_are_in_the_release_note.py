import importlib
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_MOVED_TO_ROUTE_RESOLUTION = [
    "_FULL",
    "_FULL_OR_PARTIAL",
    "_MOUNT_TEMPLATE",
    "_ROUTE_TEMPLATE",
    "_OWNED_ROUTES",
    "_ROUTE_MATCH_CACHE_SIZE",
    "_ROUTE_MATCH_KEY_MAX_LENGTH",
    "_RouteMatch",
    "_bounded_key_part",
    "_path_params",
    "_route_id_of",
    "_router_route_prefixes",
    "_static_file_is_served",
    "_sample_route_match_failure_line",
    "_route_match_failure_lock",
    "_route_match_failure_samples",
]


def _unreleased(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    return text.split("Unreleased\n----------\n", 1)[1].split("\n___\n", 1)[0]


@pytest.mark.parametrize("name", _MOVED_TO_ROUTE_RESOLUTION)
def test_a_helper_that_left_the_middleware_module_is_named_in_both_release_notes(
    name: str,
) -> None:
    middleware = importlib.import_module("guard.middleware")
    moved_to = importlib.import_module("guard._route_resolution")

    assert hasattr(moved_to, name)
    assert not hasattr(middleware, name)
    for notes in ("CHANGELOG.md", "docs/release-notes.md"):
        assert f"`{name}`" in _unreleased(_ROOT / notes), notes


# Every public or private name the middleware module held before the split (the
# release's base), so the diff against its namespace now covers all of them, not a
# hand-kept list of the helpers.
_BASE_MODULE_NAMES = frozenset(
    {
        "ASGIApp",
        "AgentHandlerProtocol",
        "Awaitable",
        "BaseHTTPMiddleware",
        "BaseSecurityDecorator",
        "BehavioralContext",
        "BehavioralProcessor",
        "BypassContext",
        "BypassHandler",
        "Callable",
        "CorsHandler",
        "ErrorResponseFactory",
        "GuardRedisError",
        "GuardRequest",
        "GuardResponse",
        "HandlerInitializer",
        "Host",
        "Iterable",
        "Iterator",
        "JsonValue",
        "Mapping",
        "Match",
        "MetricsCollector",
        "Mount",
        "OrderedDict",
        "RateLimitManager",
        "Receive",
        "Request",
        "RequestValidator",
        "Response",
        "ResponseContext",
        "RouteConfig",
        "RouteConfigResolver",
        "RoutingContext",
        "Scope",
        "SecurityCheckPipeline",
        "SecurityConfig",
        "SecurityEventBus",
        "SecurityMiddleware",
        "Send",
        "StarletteGuardRequest",
        "StarletteResponse",
        "StarletteResponseFactory",
        "StaticFiles",
        "TYPE_CHECKING",
        "ValidationContext",
        "_FULL",
        "_FULL_OR_PARTIAL",
        "_INIT_OUTAGE_SAMPLE_KEY",
        "_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS",
        "_MOUNT_TEMPLATE",
        "_OWNED_ROUTES",
        "_PIPELINE_NOT_INITIALIZED",
        "_ROUTE_MATCH_CACHE_SIZE",
        "_ROUTE_MATCH_FAILURE_SAMPLE_WINDOW_SECONDS",
        "_ROUTE_MATCH_KEY_MAX_LENGTH",
        "_ROUTE_TEMPLATE",
        "_RouteMatch",
        "_bounded_key_part",
        "_init_outage_lock",
        "_init_outage_samples",
        "_load_agent_handler_class",
        "_path_params",
        "_route_id_of",
        "_route_match_failure_lock",
        "_route_match_failure_samples",
        "_router_route_prefixes",
        "_sample_init_outage_line",
        "_sample_route_match_failure_line",
        "_static_file_is_served",
        "apply_cors_to_response",
        "apply_security_headers_settings",
        "asyncio",
        "check_declared_path_params_on_request",
        "cloud_handler_for",
        "extract_client_ip",
        "get_route_path",
        "hold_app_scope",
        "hold_route_gate_host",
        "initialize_agent_handler",
        "is_preflight",
        "jsonable_encoder",
        "observe_sampled_key",
        "owns_its_routes",
        "release_app_scope",
        "release_route_gate_host",
        "report_declared_path_params",
        "route_gate_host",
        "route_table_revision",
        "security_headers_manager",
        "setup_custom_logging",
        "stat",
        "template_route_prefix",
        "threading",
        "time",
        "unwrap_response",
        "warm_before_startup_complete",
        "weakref",
        "wrap_call_next",
    }
)
# Annotation-only typing imports are not helpers a caller patches: the release notes
# exclude them by this rule, and the rule only holds while each one really is gone.
_TYPING_RE_EXPORTS = frozenset({"Iterable", "Iterator"})


def _lost_names() -> set[str]:
    middleware = importlib.import_module("guard.middleware")
    return {name for name in _BASE_MODULE_NAMES if not hasattr(middleware, name)}


def test_every_name_the_middleware_module_lost_is_named_or_a_typing_re_export() -> None:
    lost = _lost_names() - _TYPING_RE_EXPORTS
    assert lost
    for notes in ("CHANGELOG.md", "docs/release-notes.md"):
        text = _unreleased(_ROOT / notes)
        missing = sorted(name for name in lost if f"`{name}`" not in text)
        assert not missing, (notes, missing)


def test_the_typing_exclusion_names_only_names_the_module_really_lost() -> None:
    assert _TYPING_RE_EXPORTS <= _lost_names()
    for notes in ("CHANGELOG.md", "docs/release-notes.md"):
        assert "typing re-export" in _unreleased(_ROOT / notes)

"""No log call of the guard package prints request data unless guard-core's
``log_privacy`` helpers wrap it: the client address, the URL with its query, a
header or the headers, a body, a match.

Rule: a log argument, or an argument of a wrapper such as ``str(...)``, that reads a
name for request data, or a name a local assignment filled from one, is refused
unless a helper call wraps it; ``len`` and the like are clean. A sink is every
``.debug``, ``.info``, ``.warning``, ``.error``, ``.exception``, ``.critical`` or
``.log`` call on any receiver and ``warnings.warn``; the values of ``extra=``
count. Limit: a value that reaches the call through an attribute, a container, a
helper method or another function's parameter is not followed. The listed arguments
below are every non-literal log argument of the package today: the guard-core
engine does the logging of requests, and the adapter logs only start-up and
shutdown facts."""

import ast
import re
from pathlib import Path

import pytest

_PACKAGE = Path(__file__).resolve().parent.parent / "guard"

_LOG_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
)
_HELPERS = frozenset(
    {
        "log_ip",
        "log_ip_text",
        "log_request_url",
        "log_headers",
        "log_header_value",
        "log_match",
    }
)
_CLEAN_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "id", "type"})
_REQUEST_DATA = re.compile(
    r"(^|_)(ip|client_ip|client_host|remote_addr|remote_ip|ip_address|addr|peer|"
    r"client|forwarded_for|url|full_url|uri|query|query_string|query_params|"
    r"request_line|base_url|headers|header|user_agent|referer|referrer|cookies|"
    r"authorization|body|form|payload|json_body|match|matched|trigger)($|_)",
    re.I,
)

# Every non-literal log argument of the package: the file, the enclosing function and
# the argument as written, with what it holds. A new one fails the test until
# someone reads it and adds it here.
_TODAYS_ARGUMENTS = {
    (
        '_declared_path_params.py|report_declared_path_params|"; ".join(problems)'
    ): "configuration problems that guard-core worded",
    (
        '_initialization.py|build_security_pipeline|f"Sec'
        "urity pipeline initialized with {len(pipeline)} "
        'checks: " f"{pipeline.get_check_names()} " f"({l'
        "en(DEFAULT_CHECK_CLASSES) - len(pipeline)} skipp"
        'ed)"'
    ): "the number and the names of the checks",
    (
        "_route_resolution.py|_route_match|type(route).__qualname__"
    ): "the class name of a route object",
    ("asgi.py|_call_downstream|time.time() - start_time"): "a duration in seconds",
    (
        "asgi.py|_screen|e"
    ): "the exception of a Redis or agent start-up or shutdown step",
    (
        "lifespan.py|_warm_middleware_or_adopt|e"
    ): "the exception of a Redis or agent start-up or shutdown step",
    (
        "lifespan.py|stop_agent_within_its_deadline|overrun.seconds"
    ): "a duration in seconds",
    (
        "middleware.py|dispatch|e"
    ): "the exception of a Redis or agent start-up or shutdown step",
    (
        "websocket.py|_initialize_redis_like_http|exc"
    ): "the exception of a Redis or agent start-up or shutdown step",
}


def _is_log_method(func: ast.expr) -> bool:
    if not isinstance(func, ast.Attribute) or func.attr not in _LOG_METHODS:
        return False
    if func.attr == "warn":
        return isinstance(func.value, ast.Name) and func.value.id == "warnings"
    return True


def _arguments(call: ast.Call) -> list[ast.expr]:
    func = call.func
    chosen = isinstance(func, ast.IfExp) and (
        _is_log_method(func.body) and _is_log_method(func.orelse)
    )
    if not (_is_log_method(func) or chosen):
        return []
    return [*call.args, *(k.value for k in call.keywords if k.arg in ("msg", "extra"))]


def _own_nodes(function: ast.AST) -> list[ast.AST]:
    found: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(function))
    while stack:
        node = stack.pop()
        found.append(node)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(node))
    return found


def _reads(node: ast.AST, fed: set[str]) -> list[str]:
    if isinstance(node, ast.Call):
        callee = node.func
        if isinstance(callee, ast.Name) and callee.id in (_HELPERS | _CLEAN_CALLS):
            return []
        parts = [*node.args, *(k.value for k in node.keywords)]
        if isinstance(callee, ast.Attribute):
            parts.append(callee.value)
        return [name for part in parts for name in _reads(part, fed)]
    if isinstance(node, ast.Name):
        wanted = node.id in fed or bool(_REQUEST_DATA.search(node.id))
        return [node.id] if wanted and not node.id.isupper() else []
    own = []
    if isinstance(node, ast.Attribute) and _REQUEST_DATA.search(node.attr):
        own = [node.attr]
    return own + [n for c in ast.iter_child_nodes(node) for n in _reads(c, fed)]


def _fed_names(function: ast.AST) -> set[str]:
    fed: set[str] = set()
    for _ in range(3):
        for node in _own_nodes(function):
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
                targets, value = [node.target], node.value
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                targets, value = [node.target], node.iter
            elif isinstance(node, ast.NamedExpr):
                targets, value = [node.target], node.value
            if value is not None and _reads(value, fed):
                fed.update(
                    n.id
                    for t in targets
                    for n in ast.walk(t)
                    if isinstance(n, ast.Name)
                )
    return fed


def _shown(source: str, node: ast.expr) -> str:
    return " ".join((ast.get_source_segment(source, node) or ast.unparse(node)).split())


def _log_arguments(source: str) -> list[tuple[str, int, ast.expr, set[str]]]:
    """(enclosing function, line, argument, names fed by request data)."""
    tree = ast.parse(source)
    found = []
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fed = _fed_names(function)
        for node in _own_nodes(function):
            if isinstance(node, ast.Call):
                found += [
                    (function.name, node.lineno, a, fed) for a in _arguments(node)
                ]
    return found


def request_data_sites(source: str, relative: str) -> list[str]:
    """Each log argument that reads request data outside a helper call."""
    return [
        f"{relative}:{line} {function} '{_shown(source, argument)}'"
        for function, line, argument, fed in _log_arguments(source)
        if _reads(argument, fed)
    ]


def _package_sources() -> dict[str, str]:
    return {
        str(path.relative_to(_PACKAGE)): path.read_text()
        for path in sorted(_PACKAGE.rglob("*.py"))
    }


def test_no_log_call_of_the_adapter_prints_request_data_outside_a_helper() -> None:
    found = [
        site
        for relative, source in _package_sources().items()
        for site in request_data_sites(source, relative)
    ]
    assert not found, (
        "log calls that print a client address, a URL, headers, a body or a match "
        "without log_ip, log_ip_text, log_request_url, log_headers, "
        "log_header_value or log_match:\n" + "\n".join(found)
    )


def test_every_log_argument_of_the_adapter_is_one_of_todays() -> None:
    keys = {
        f"{relative}|{function}|{_shown(source, argument)}"
        for relative, source in _package_sources().items()
        for function, _, argument, _ in _log_arguments(source)
        if not isinstance(argument, ast.Constant)
        and not (
            isinstance(argument, ast.JoinedStr)
            and not any(isinstance(v, ast.FormattedValue) for v in argument.values)
        )
    }
    assert sorted(keys - set(_TODAYS_ARGUMENTS)) == []
    assert sorted(set(_TODAYS_ARGUMENTS) - keys) == []


_PLANTS = {
    "a client address": (
        "def f(request):\n"
        "    ip = request.client.host\n"
        '    logger.warning(f"from {ip}")\n'
    ),
    "a URL with its query": (
        'def f(request):\n    logger.info("GET %s", request.url)\n'
    ),
    "the headers": (
        "def f(request):\n"
        "    seen = dict(request.headers)\n"
        '    self.logger.error("headers %s", seen)\n'
    ),
    "a body": (
        'def f(body):\n    _present(self.logger, "logger").warning(f"body {body!r}")\n'
    ),
    "a value in extra": (
        'def f(request):\n    logger.info("x", extra={"peer": request.remote_addr})\n'
    ),
    "a value chosen between two log methods": (
        "def f(client_ip, public):\n"
        '    (logger.warning if public else logger.debug)("from %s", client_ip)\n'
    ),
}


@pytest.mark.parametrize("plant", sorted(_PLANTS))
def test_the_scan_is_red_on_a_planted_site(plant: str) -> None:
    assert request_data_sites(_PLANTS[plant], "planted.py")


def test_the_scan_is_green_on_the_same_data_routed_through_helpers() -> None:
    routed = (
        "def f(request, body):\n"
        "    ip = request.client.host\n"
        '    logger.warning(f"from {log_ip(ip)}")\n'
        '    logger.info("GET %s", log_request_url(request.url))\n'
        '    self.logger.error("headers %s", log_headers(request.headers))\n'
        '    logger.info("size %d", len(body))\n'
    )
    assert request_data_sites(routed, "routed.py") == []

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
# the data leaves of the argument (see ``_leaves``), with what it holds. A new one
# fails the test until someone reads it and adds it here.
_TODAYS_ARGUMENTS = {
    (
        "_declared_path_params.py|report_declared_path_pa"
        "rams|'; '.join; '; '.join(problems); app; declar"
        "ed_path_param_problems; declared_path_param_prob"
        "lems(app, guard_decorator); guard_decorator"
    ): "configuration problems that guard-core worded",
    (
        "_initialization.py|build_security_pipeline|BinOp"
        "(len(DEFAULT_CHECK_CLASSES), Sub(), len(pipeline"
        ")); DEFAULT_CHECK_CLASSES; Sub(); build_default_"
        "pipeline; build_default_pipeline(middleware); le"
        "n; len(DEFAULT_CHECK_CLASSES); len(pipeline); pi"
        "peline; pipeline.get_check_names; pipeline.get_c"
        "heck_names()"
    ): "the number and the names of the checks",
    (
        "_route_resolution.py|_route_match|route; type; t"
        "ype(route); type(route).__qualname__"
    ): "the class name of a route object",
    (
        "asgi.py|_call_downstream|BinOp(time.time(), Sub("
        "), start_time); Sub(); start_time; time; time.ti"
        "me; time.time()"
    ): "a duration in seconds",
    (
        "asgi.py|_screen|engine._ensure_initialized; engi"
        "ne._ensure_initialized(request); request; self._"
        "engine"
    ): "the exception of a Redis or agent start-up or shutdown step",
    (
        "asgi.py|_screen|engine._ensure_initialized; engi"
        "ne._ensure_initialized(request); request; self._"
        "engine #2"
    ): "the exception of a Redis or agent start-up or shutdown step",
    (
        "lifespan.py|_warm_middleware_or_adopt|app; middl"
        "eware.initialize; middleware.initialize()"
    ): "the exception of a Redis or agent start-up or shutdown step",
    (
        "lifespan.py|stop_agent_within_its_deadline|Await"
        "(BoolOp(Or(), initializer, middleware.handler_in"
        "itializer).shutdown_agent_integrations(report_ov"
        "erruns=False, fallback_seconds=BoolOp(Or(), midd"
        "leware.config.agent_stop_timeout, _DEFAULT_AGENT"
        "_STOP_SECONDS))); BoolOp(Or(), initializer, midd"
        "leware.handler_initializer); BoolOp(Or(), initia"
        "lizer, middleware.handler_initializer).shutdown_"
        "agent_integrations; BoolOp(Or(), initializer, mi"
        "ddleware.handler_initializer).shutdown_agent_int"
        "egrations(report_overruns=False, fallback_second"
        "s=BoolOp(Or(), middleware.config.agent_stop_time"
        "out, _DEFAULT_AGENT_STOP_SECONDS)); BoolOp(Or(),"
        " middleware.config.agent_stop_timeout, _DEFAULT_"
        "AGENT_STOP_SECONDS); Or(); _DEFAULT_AGENT_STOP_S"
        "ECONDS; initializer; keyword(BoolOp(Or(), middle"
        "ware.config.agent_stop_timeout, _DEFAULT_AGENT_S"
        "TOP_SECONDS)); keyword(False); middleware; middl"
        "eware.config; middleware.config.agent_stop_timeo"
        "ut; middleware.handler_initializer; overrun.seco"
        "nds"
    ): "a duration in seconds",
    (
        "middleware.py|dispatch|request; self._ensure_ini"
        "tialized; self._ensure_initialized(request)"
    ): "the exception of a Redis or agent start-up or shutdown step",
    (
        "middleware.py|dispatch|request; self._ensure_ini"
        "tialized; self._ensure_initialized(request) #2"
    ): "the exception of a Redis or agent start-up or shutdown step",
    (
        "websocket.py|_initialize_redis_like_http|app; co"
        "nfig; initialize_like_http_if_cold; initialize_l"
        "ike_http_if_cold(app, config)"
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
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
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
        for targets, value in (*_match_pairs(function), *_lambda_bindings(function)):
            if _reads(value, fed):
                fed.update(
                    n.id
                    for t in targets
                    for n in ast.walk(t)
                    if isinstance(n, ast.Name)
                )
    return fed


def _render(node: ast.AST) -> str:
    """One node as text, the same on every interpreter (``ast.unparse`` is not)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant):
        return repr(node.value)
    if isinstance(node, ast.Attribute):
        return f"{_render(node.value)}.{node.attr}"
    if isinstance(node, ast.Subscript):
        return f"{_render(node.value)}[{_render(node.slice)}]"
    if isinstance(node, ast.Call):
        given = [_render(a) for a in node.args]
        given += [f"{k.arg}={_render(k.value)}" for k in node.keywords]
        return f"{_render(node.func)}({', '.join(given)})"
    if isinstance(node, ast.JoinedStr):
        parts = (
            _render(v.value) for v in node.values if isinstance(v, ast.FormattedValue)
        )
        return f"f({', '.join(parts)})"
    children = (
        _render(c)
        for c in ast.iter_child_nodes(node)
        if not isinstance(c, ast.expr_context)
    )
    return f"{type(node).__name__}({', '.join(children)})"


_ADDING_METHODS = frozenset(
    {"append", "extend", "add", "insert", "update", "appendleft", "setdefault"}
)


def _name(identifier: str) -> ast.expr:
    return ast.Name(id=identifier, ctx=ast.Store())


def _positional_parameters(arguments: ast.arguments) -> list[str]:
    return [a.arg for a in (*arguments.posonlyargs, *arguments.args)]


def _every_parameter(arguments: ast.arguments) -> list[str]:
    """posonlyargs, args, vararg, kwonlyargs and kwarg."""
    named = [*_positional_parameters(arguments), *(a.arg for a in arguments.kwonlyargs)]
    return [*named, *(a.arg for a in (arguments.vararg, arguments.kwarg) if a)]


def _default_bindings(arguments: ast.arguments) -> list[tuple[str, ast.expr]]:
    """``lambda m=request.headers['x']`` and ``def f(*, m=...)``: a default is an
    expression that carries data into its parameter."""
    positional = _positional_parameters(arguments)
    pairs = list(
        zip(
            positional[len(positional) - len(arguments.defaults) :],
            arguments.defaults,
            strict=True,
        )
    )
    for keyword_only, keyword_default in zip(
        arguments.kwonlyargs, arguments.kw_defaults, strict=True
    ):
        if keyword_default is not None:
            pairs.append((keyword_only.arg, keyword_default))
    return pairs


def _match_pairs(function: ast.AST) -> list[tuple[list[ast.expr], ast.expr]]:
    """``case v:``, ``case [*rest]``, ``case {**rest}`` and ``case X() as v`` bind
    a name to (a part of) the subject."""
    pairs: list[tuple[list[ast.expr], ast.expr]] = []
    for node in _own_nodes(function):
        if isinstance(node, ast.Match):
            for case in node.cases:
                for pattern in ast.walk(case.pattern):
                    bound = getattr(pattern, "name", None) or getattr(
                        pattern, "rest", None
                    )
                    if isinstance(bound, str):
                        pairs.append(([_name(bound)], node.subject))
    return pairs


def _call_bindings(
    callee: ast.Lambda, call: ast.Call
) -> list[tuple[list[ast.expr], ast.expr]]:
    """The arguments of a call that reach the parameters of a lambda: by position,
    by keyword, a starred argument and a ``**mapping`` to every parameter, and the
    rest to ``*args`` and ``**kwargs``."""
    arguments = callee.args
    every = _every_parameter(arguments)
    pairs: list[tuple[list[ast.expr], ast.expr]] = [
        ([_name(parameter)], argument)
        for parameter, argument in zip(
            _positional_parameters(arguments), call.args, strict=False
        )
    ]
    for argument in call.args:
        if isinstance(argument, ast.Starred):
            pairs += [([_name(parameter)], argument.value) for parameter in every]
        elif arguments.vararg:
            pairs.append(([_name(arguments.vararg.arg)], argument))
    for keyword in call.keywords:
        if keyword.arg is None:
            pairs += [([_name(parameter)], keyword.value) for parameter in every]
        elif keyword.arg in every:
            pairs.append(([_name(keyword.arg)], keyword.value))
        elif arguments.kwarg:
            pairs.append(([_name(arguments.kwarg.arg)], keyword.value))
    return pairs


def _lambda_bindings(function: ast.AST) -> list[tuple[list[ast.expr], ast.expr]]:
    """What reaches a lambda's parameters: its defaults, the arguments of an
    immediate call, of a call to the name it was assigned to, and, when it is itself
    an argument of a call (``map``, ``sorted(key=)``), every other argument of that
    call."""
    named: dict[str, ast.Lambda] = {}
    calls = []
    pairs: list[tuple[list[ast.expr], ast.expr]] = []
    for node in _own_nodes(function):
        if isinstance(node, ast.Lambda):
            pairs += [
                ([_name(parameter)], default)
                for parameter, default in _default_bindings(node.args)
            ]
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    named[target.id] = node.value
        elif isinstance(node, ast.Call):
            calls.append(node)
    for call in calls:
        callee = call.func
        if isinstance(callee, ast.Name):
            callee = named.get(callee.id, callee)
        given = [*call.args, *(k.value for k in call.keywords)]
        if isinstance(callee, ast.Lambda):
            pairs += _call_bindings(callee, call)
        for lambda_argument in (g for g in given if isinstance(g, ast.Lambda)):
            for parameter in _every_parameter(lambda_argument.args):
                pairs += [
                    ([_name(parameter)], other)
                    for other in given
                    if other is not lambda_argument
                ]
    return pairs


def _local_values(
    function: ast.AST, outer: dict[str, list[ast.expr]] | None = None
) -> dict[str, list[ast.expr]]:
    """What each local name is filled from: assignments (also ``+=``, a loop
    target, a walrus), a value put into a local container (``parts.append(x)``),
    ``with ... as name``, ``except ... as name`` (the calls of the try body) and,
    for a nested function, the names of the functions around it."""
    values: dict[str, list[ast.expr]] = {k: list(v) for k, v in (outer or {}).items()}
    if outer is not None and isinstance(
        function, (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        # A nested def's default carries data into its parameter; the defaults of a
        # top-level function stay a limit (they would re-key every public function).
        for parameter, default in _default_bindings(function.args):
            values.setdefault(parameter, []).append(default)
    for node in _own_nodes(function):
        pairs: list[tuple[list[ast.expr], ast.expr]] = []
        if isinstance(node, ast.Assign):
            pairs = [(node.targets, node.value)]
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value:
            pairs = [([node.target], node.value)]
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            pairs = [([node.target], node.iter)]
        elif isinstance(node, ast.NamedExpr):
            pairs = [([node.target], node.value)]
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            pairs = [
                ([item.optional_vars], item.context_expr)
                for item in node.items
                if item.optional_vars is not None
            ]
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _ADDING_METHODS
            and isinstance(node.func.value, ast.Name)
        ):
            given = [*node.args, *(k.value for k in node.keywords)]
            values.setdefault(node.func.value.id, []).extend(given)
        elif isinstance(node, ast.Try):
            calls = [
                n
                for statement in node.body
                for n in ast.walk(statement)
                if isinstance(n, ast.Call)
            ]
            for handler in node.handlers:
                if handler.name:
                    values.setdefault(handler.name, []).extend(calls)
        for targets, value in pairs:
            for target in targets:
                for name in ast.walk(target):
                    if isinstance(name, ast.Name):
                        values.setdefault(name.id, []).append(value)
    for targets, value in (*_match_pairs(function), *_lambda_bindings(function)):
        for target in targets:
            for name in ast.walk(target):
                if isinstance(name, ast.Name):
                    values.setdefault(name.id, []).append(value)
    return values


def _values_by_function(tree: ast.AST) -> dict[int, dict[str, list[ast.expr]]]:
    """``_local_values`` of every function, a nested one seeing its parents'."""
    found: dict[int, dict[str, list[ast.expr]]] = {}

    def visit(node: ast.AST, outer: dict[str, list[ast.expr]] | None) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found[id(child)] = _local_values(child, outer)
                visit(child, found[id(child)])
            else:
                visit(child, outer)

    visit(tree, None)
    return found


def _leaves(
    node: ast.AST, values: dict[str, list[ast.expr]], resolving: frozenset[str]
) -> set[str]:
    """The data an argument is built from: the names (resolved through the local
    assignments of the function, transitively), attributes, calls and subscripts it
    holds; the literal parts of a message are dropped."""
    if isinstance(node, ast.Constant):
        return set()
    if isinstance(node, ast.Name):
        if node.id in values and node.id not in resolving:
            return {
                leaf
                for value in values[node.id]
                for leaf in _leaves(value, values, resolving | {node.id})
            }
        return set() if node.id in {"self", "cls"} else {node.id}
    own = (
        set()
        if isinstance(node, (ast.JoinedStr, ast.FormattedValue))
        else {_render(node)}
    )
    return own.union(
        *(
            _leaves(child, values, resolving)
            for child in ast.iter_child_nodes(node)
            if not isinstance(child, ast.expr_context)
        )
    )


def _is_constant_text(node: ast.expr) -> bool:
    if isinstance(node, ast.JoinedStr):
        return not any(isinstance(v, ast.FormattedValue) for v in node.values)
    return isinstance(node, ast.Constant)


def argument_keys(source: str, relative: str) -> set[str]:
    """``file|function|data leaves`` of every non-literal log argument; a second
    call with the same data in one function gets ``#2`` (and so on)."""
    tree = ast.parse(source)
    values_of = _values_by_function(tree)
    seen: dict[str, int] = {}
    keys = set()
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in _own_nodes(function):
            if not isinstance(node, ast.Call):
                continue
            for argument in _arguments(node):
                if _is_constant_text(argument):
                    continue
                leaves = "; ".join(
                    sorted(_leaves(argument, values_of[id(function)], frozenset()))
                )
                key = f"{relative}|{function.name}|{leaves or '<constant>'}"
                seen[key] = seen.get(key, 0) + 1
                keys.add(key if seen[key] == 1 else f"{key} #{seen[key]}")
    return keys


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
        key
        for relative, source in _package_sources().items()
        for key in argument_keys(source, relative)
    }
    assert sorted(keys - set(_TODAYS_ARGUMENTS)) == []
    assert sorted(set(_TODAYS_ARGUMENTS) - keys) == []


def test_rewording_a_message_keeps_its_key_and_a_new_data_source_changes_it() -> None:
    shape = "def f(x, request):\n    message = f'{}'\n    logger.warning(message)\n"
    before = shape.format("bad {x}")
    reworded = shape.format("a different {x} text")
    wider = shape.format('bad {x} {request.headers["x-secret"]}')

    assert argument_keys(before, "m.py") == argument_keys(reworded, "m.py")
    assert argument_keys(before, "m.py") != argument_keys(wider, "m.py")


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


_BYPASS_SHAPES = {
    "a value appended to a list that is joined": (
        "def f(request):\n    parts = []\n"
        "    parts.append(request.headers['x'])\n"
        "    logger.warning(', '.join(parts))\n"
    ),
    "a value in a with-as name": (
        "def f(request):\n    with ctx(request.headers['x']) as m:\n"
        "        logger.warning('%s', m)\n"
    ),
    "an except-as name": (
        "def f(request):\n    try:\n        use(request.headers['x'])\n"
        "    except Exception as e:\n        logger.warning('%s', e)\n"
    ),
    "a closure variable": (
        "def f(request):\n    note = request.headers['x']\n"
        "    def inner():\n        logger.warning('%s', note)\n    inner()\n"
    ),
    "a log call in a lambda": (
        "def f(request):\n"
        "    cb = lambda: logger.warning('%s', request.headers['x'])\n    cb()\n"
    ),
    "a lambda called where it is written": (
        "def f(request):\n"
        "    (lambda m: logger.warning('%s', m))(request.headers['x'])\n"
    ),
    "a lambda called through its name": (
        "def f(request):\n    cb = lambda m: logger.warning('%s', m)\n"
        "    cb(request.headers['x'])\n"
    ),
    "a lambda handed to map": (
        "def f(request):\n"
        "    list(map(lambda m: logger.warning('%s', m), [request.headers['x']]))\n"
    ),
    "a name captured by match": (
        "def f(request):\n    match request.headers['x']:\n        case v:\n"
        "            logger.warning('%s', v)\n"
    ),
    "a star name captured by match": (
        "def f(request):\n    match request.headers['x']:\n"
        "        case [*rest]:\n            logger.warning('%s', rest)\n"
    ),
    "a lambda default": (
        "def f(request):\n"
        "    cb = lambda m=request.headers['x']: logger.warning('%s', m)\n    cb()\n"
    ),
    "a lambda keyword-only default": (
        "def f(request):\n"
        "    cb = lambda *, m=request.headers['x']: logger.warning('%s', m)\n    cb()\n"
    ),
    "a nested def default": (
        "def f(request):\n    def inner(m=request.headers['x']):\n"
        "        logger.warning('%s', m)\n    inner()\n"
    ),
    "a lambda *args": (
        "def f(request):\n"
        "    (lambda *a: logger.warning('%s', a))(request.headers['x'])\n"
    ),
    "a lambda **kwargs": (
        "def f(request):\n"
        "    (lambda **k: logger.warning('%s', k))(m=request.headers['x'])\n"
    ),
    "a lambda called with **mapping": (
        "def f(request):\n    kw = {'m': request.headers['x']}\n"
        "    (lambda m: logger.warning('%s', m))(**kw)\n"
    ),
    "a value added with +=": (
        "def f(request):\n    text = 'a'\n    text += request.headers['x']\n"
        "    logger.warning(text)\n"
    ),
}


@pytest.mark.parametrize("shape", sorted(_BYPASS_SHAPES))
def test_a_data_source_reached_by_a_bypass_shape_is_a_new_key(shape: str) -> None:
    with_data = _BYPASS_SHAPES[shape]
    plain = with_data.replace("request.headers['x']", "'literal'")

    assert argument_keys(plain, "m.py") != argument_keys(with_data, "m.py")
    assert any("request.headers" in k for k in argument_keys(with_data, "m.py"))


def test_two_log_calls_with_the_same_data_are_two_keys() -> None:
    twice = "def f(x):\n    logger.warning('%s', x)\n    logger.error('%s', x)\n"
    assert len(argument_keys(twice, "m.py")) == 2


_NAMED_LIMITS = {
    "a helper that fills an out parameter": (
        "def f(request):\n    out = []\n    fill(out, request.headers['x'])\n"
        "    logger.warning('%s', out)\n"
    ),
    "setattr on an object that is logged": (
        "def f(request, o):\n    setattr(o, 'm', request.headers['x'])\n"
        "    logger.warning('%s', o.m)\n"
    ),
}


@pytest.mark.parametrize("limit", sorted(_NAMED_LIMITS))
def test_a_named_limit_of_the_key_walk_is_still_a_limit(limit: str) -> None:
    """The docs name these as what the key walk does not follow. A fix makes the
    sentence stale, so this pin goes red and the sentence is then edited."""
    with_data = _NAMED_LIMITS[limit]
    plain = with_data.replace("request.headers['x']", "'literal'")

    assert argument_keys(plain, "m.py") == argument_keys(with_data, "m.py")

import ast
import functools
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

TESTS = next(p for p in Path(__file__).resolve().parents if p.name == "tests")

# Joins that are best effort by design, as "tests-relative path:line": each is a
# teardown or a head start that must not fail the test it belongs to (reason beside
# it). A join that is neither checked nor listed here fails the pin.
BEST_EFFORT: dict[str, str] = {}

_LEAVES_THE_BLOCK = (ast.Return, ast.Raise, ast.Break, ast.Continue)
_NOT_A_TIMEOUT = (
    ast.List,
    ast.Tuple,
    ast.Set,
    ast.Dict,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.Starred,
    ast.JoinedStr,
)
_STRING_BUILDERS = frozenset(
    {"map", "sorted", "list", "tuple", "set", "reversed", "filter", "str", "zip"}
)


class _Join:
    def __init__(
        self, call: ast.expr, receiver: str, in_lambda: bool, provable: bool = True
    ) -> None:
        self.call = call
        self.receiver = receiver
        self.in_lambda = in_lambda
        self.provable = provable
        self.collection: str | None = None


def _is_a_thread_or_process_join(node: ast.AST, discarded: bool = True) -> bool:
    """``thread.join(...)``, ``process.join(...)`` or a bare ``queue.join()``; never
    ``", ".join(parts)`` or ``os.pathsep.join(...)``. A join bounded by a name or an
    expression counts as bounded, whatever the name is, when its value is dropped
    (a thread's join returns None); ``sep.join(parts)`` whose value is used is a
    string."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
        return False
    if not _names_a_joinable(node.func):
        return False
    if any(k.arg == "timeout" for k in node.keywords):
        return True
    if not node.args and not node.keywords:
        return True
    if len(node.args) != 1 or node.keywords:
        return False
    argument = node.args[0]
    if isinstance(argument, ast.Constant):
        return isinstance(argument.value, (int, float))
    if not discarded:
        return False
    if isinstance(argument, ast.Call) and isinstance(argument.func, ast.Name):
        return argument.func.id not in _STRING_BUILDERS
    return not isinstance(argument, _NOT_A_TIMEOUT)


def _names_a_joinable(attribute: ast.Attribute) -> bool:
    """``<receiver>.join`` where the receiver can be a thread or a process: not a
    string literal and not an ``os`` path."""
    receiver = attribute.value
    return (
        attribute.attr == "join"
        and not isinstance(receiver, (ast.Constant, ast.JoinedStr))
        and not ast.unparse(receiver).startswith("os.")
    )


def _is_a_join_no_statement_can_check(node: ast.Call, discarded: bool) -> bool:
    """A join written so that no check can be tied to what it joins: a call with
    more than one argument (``Thread.join(t, 5)``) or an unpacked one
    (``t.join(*a)``, ``t.join(**kw)``), ``getattr(t, "join")``, or a call as the
    receiver (``make().join(5)``, a different object from the one
    ``make().is_alive()`` asks about)."""
    if isinstance(node.func, ast.Name) and node.func.id == "getattr":
        return (
            len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and node.args[1].value == "join"
        )
    if not (isinstance(node.func, ast.Attribute) and _names_a_joinable(node.func)):
        return False
    if any(isinstance(a, ast.Starred) for a in node.args) or any(
        k.arg is None for k in node.keywords
    ):
        return True
    receiver = node.func.value
    if any(isinstance(inner, ast.Call) for inner in ast.walk(receiver)):
        return _is_a_thread_or_process_join(node, discarded) or len(node.args) > 1
    return len(node.args) > 1


def _is_unbounded(call: ast.Call) -> bool:
    return not call.args and not call.keywords


def _joins_in(
    node: ast.AST, in_lambda: bool = False, dropped: frozenset[int] = frozenset()
) -> Iterator[_Join]:
    """The joins of one statement's own expressions (not of the statements nested in
    it), each with whether a lambda holds it and, for a comprehension, the variable it
    iterates."""
    if isinstance(node, ast.Lambda):
        in_lambda = True
    comprehensions = (ast.ListComp, ast.SetComp, ast.GeneratorExp)
    if isinstance(node, comprehensions):
        generator = node.generators[0]
        for found in _joins_in(node.elt, in_lambda, dropped):
            if (
                isinstance(generator.target, ast.Name)
                and found.receiver == generator.target.id
            ):
                found.collection = ast.unparse(generator.iter)
            yield found
        for child in (generator.iter, *generator.ifs, *node.generators[1:]):
            yield from _joins_in(child, in_lambda, dropped)
        return
    if isinstance(node, ast.Call) and _is_a_join_no_statement_can_check(
        node, id(node) in dropped
    ):
        yield _Join(node, ast.unparse(node), in_lambda, provable=False)
    elif _is_a_thread_or_process_join(node, id(node) in dropped):
        assert isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        yield _Join(node, ast.unparse(node.func.value), in_lambda)
    elif (
        isinstance(node, ast.Attribute)
        and isinstance(node.ctx, ast.Load)
        and _names_a_joinable(node)
    ):
        yield _Join(node, ast.unparse(node.value), in_lambda, provable=False)
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case)):
            continue
        if isinstance(node, ast.Call) and child is node.func:
            if isinstance(child, ast.Attribute) and _names_a_joinable(child):
                child = child.value
        yield from _joins_in(child, in_lambda, dropped)


def _blocks(tree: ast.AST) -> Iterator[tuple[ast.AST, list[ast.stmt]]]:
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(node, field, None)
            if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
                yield node, block


def _leftmost(receiver: str) -> str:
    node = ast.parse(receiver, mode="eval").body
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return ast.unparse(node)


def _is_alive_of(node: ast.AST) -> ast.expr | None:
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "is_alive"
        and not node.args
    ):
        return node.func.value
    return None


def _checks_one(test: ast.expr) -> str | None:
    """The receiver a test proves ended: exactly ``not r.is_alive()``,
    ``r.is_alive() is False`` or ``r.exitcode is not None``; anything else (a bare
    call, the opposite polarity, an ``or``) proves nothing."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        alive = _is_alive_of(test.operand)
        return ast.unparse(alive) if alive is not None else None
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        left, op, right = test.left, test.ops[0], test.comparators[0]
        if (
            isinstance(op, ast.Is)
            and isinstance(right, ast.Constant)
            and right.value is False
            and _is_alive_of(left) is not None
        ):
            return ast.unparse(_is_alive_of(left) or left)
        if (
            isinstance(op, ast.IsNot)
            and isinstance(right, ast.Constant)
            and right.value is None
            and isinstance(left, ast.Attribute)
            and left.attr == "exitcode"
        ):
            return ast.unparse(left.value)
    return None


def _checks_a_collection(test: ast.expr) -> str | None:
    """The iterable of ``not any(m.is_alive() for m in it)`` or
    ``all(not m.is_alive() for m in it)``; None for anything else."""
    call, negated = test, False
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        call, negated = test.operand, True
    if not (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and len(call.args) == 1
        and isinstance(call.args[0], ast.GeneratorExp)
    ):
        return None
    generator = call.args[0]
    if len(generator.generators) != 1 or generator.generators[0].ifs:
        return None
    member = generator.generators[0].target
    if not isinstance(member, ast.Name):
        return None
    element = generator.elt
    if call.func.id == "any" and negated:
        alive = _is_alive_of(element)
    elif (
        call.func.id == "all"
        and not negated
        and isinstance(element, ast.UnaryOp)
        and isinstance(element.op, ast.Not)
    ):
        alive = _is_alive_of(element.operand)
    else:
        return None
    if alive is None or ast.unparse(alive) != member.id:
        return None
    return ast.unparse(generator.generators[0].iter)


def _is_a_check(statement: ast.stmt, receiver: str, collection: str | None) -> bool:
    if isinstance(statement, ast.Assert):
        if _checks_one(statement.test) == receiver:
            return True
        return collection is not None and _checks_a_collection(statement.test) == (
            collection
        )
    if (
        collection is not None
        and isinstance(statement, ast.For)
        and ast.unparse(statement.iter) == collection
        and isinstance(statement.target, ast.Name)
    ):
        return any(
            isinstance(inner, ast.Assert)
            and _checks_one(inner.test) == statement.target.id
            for inner in statement.body
        )
    return False


def _disturbs(statement: ast.stmt, names: set[str]) -> bool:
    """A statement between a join and its check that can leave the block (the check
    is then not reached) or rebinds what was joined or the collection it came
    from."""
    for node in ast.walk(statement):
        if isinstance(node, _LEAVES_THE_BLOCK):
            return True
        if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            if ast.unparse(node) in names:
                return True
    return False


def _checked_after(
    block: list[ast.stmt], index: int, receiver: str, collection: str | None
) -> bool:
    names = {receiver, _leftmost(receiver)}
    if collection is not None:
        names |= {
            n.id
            for n in ast.walk(ast.parse(collection, mode="eval"))
            if isinstance(n, ast.Name)
        } | {collection}
    for statement in block[index + 1 :]:
        if _is_a_check(statement, receiver, collection):
            return True
        if _disturbs(statement, names):
            return False
    return False


def _block_holding(parent: ast.AST, child: ast.stmt) -> list[ast.stmt]:
    for field in ("body", "orelse", "finalbody"):
        block = getattr(parent, field, None)
        if isinstance(block, list) and child in block:
            return block
    raise LookupError(ast.unparse(child))


def _dropped_values(
    statement: ast.stmt, names_read: Callable[[], set[str]]
) -> frozenset[int]:
    """The expressions whose value is thrown away: the call of an expression
    statement, or the element of a comprehension used for its effect, or the call
    assigned to ``_`` or to a name nothing in the scope reads (a thread's join returns
    None; a string a program joins is read)."""
    if isinstance(statement, ast.Assign):
        target = statement.targets[0] if len(statement.targets) == 1 else None
        unread = (
            isinstance(target, ast.Name)
            and isinstance(statement.value, ast.Call)
            and (target.id == "_" or target.id not in names_read())
        )
        top: ast.expr | None = statement.value if unread else None
    elif isinstance(statement, ast.Expr):
        top = statement.value
    else:
        top = None
    if isinstance(top, ast.Await):
        top = top.value
    if top is None:
        return frozenset()
    dropped = {id(top)}
    if isinstance(top, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        dropped.add(id(top.elt))
    return frozenset(dropped)


def _joins_in_statement(
    statement: ast.stmt, names_read: Callable[[], set[str]]
) -> Iterator[_Join]:
    dropped = _dropped_values(statement, names_read)
    for child in ast.iter_child_nodes(statement):
        if not isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case)):
            yield from _joins_in(child, False, dropped)


def _names_read_in(owner: ast.AST, parents: dict[int, ast.AST]) -> set[str]:
    """Names loaded anywhere in the function (or module) that holds the block, where
    an assigned name is read or never used."""
    scope = owner
    while not isinstance(scope, ast.FunctionDef | ast.AsyncFunctionDef | ast.Module):
        scope = parents[id(scope)]
    return {
        node.id
        for node in ast.walk(scope)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
    }


def _worker_runners(tree: ast.AST) -> set[str]:
    """Names bound to a ``BoundedWorkers``: its ``join`` fails the test by name
    when a worker is still running, so a call of it is a checked join."""
    return {
        target.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and getattr(node.value.func, "id", "") == "BoundedWorkers"
        for target in node.targets
        if isinstance(target, ast.Name)
    }


def _unchecked_bounded_joins(source: str) -> list[int]:
    """Lines of a join with a timeout whose thread or process is not proven ended
    straight after it (``assert not t.is_alive()``, ``assert p.exitcode is not
    None``, one over the same collection for a loop or comprehension), and of every
    join with no timeout at all or inside a lambda, which no statement can check."""
    if "join" not in source:
        return []
    tree = ast.parse(source)
    parents = {
        id(child): node
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
    }
    lines: set[int] = set()
    runners = _worker_runners(tree)
    for owner, block in _blocks(tree):
        for index, statement in enumerate(block):
            for join in _joins_in_statement(
                statement, functools.partial(_names_read_in, owner, parents)
            ):
                if join.receiver in runners:
                    continue
                if (
                    join.in_lambda
                    or not join.provable
                    or (isinstance(join.call, ast.Call) and _is_unbounded(join.call))
                ):
                    lines.add(join.call.lineno)
                elif not _checked_after(block, index, join.receiver, join.collection):
                    lines.add(join.call.lineno)
                    if (
                        isinstance(owner, ast.For)
                        and block is owner.body
                        and ast.unparse(owner.target) == join.receiver
                        and _checked_after(
                            _block_holding(parents[id(owner)], owner),
                            _block_holding(parents[id(owner)], owner).index(owner),
                            join.receiver,
                            ast.unparse(owner.iter),
                        )
                    ):
                        lines.discard(join.call.lineno)
    return sorted(lines)


def _offenders() -> tuple[set[str], int]:
    files = sorted(p for p in TESTS.rglob("*.py") if "__pycache__" not in p.parts)
    found = {
        f"{path.relative_to(TESTS)}:{line}"
        for path in files
        for line in _unchecked_bounded_joins(path.read_text())
    }
    return found, len(files)


def test_every_bounded_join_is_followed_by_a_check_that_it_ended() -> None:
    found, count = _offenders()
    assert count > 10
    unlisted = sorted(found - BEST_EFFORT.keys())
    assert unlisted == [], (
        "a join with no timeout hangs the run on a stuck thread, and a join with one "
        "returns silently while it still runs; bound it and follow it with "
        "`assert not <thread>.is_alive(), <thread>.name` (or "
        "`assert <process>.exitcode is not None`), or list it in BEST_EFFORT with its "
        f"reason: {unlisted}"
    )


def test_every_best_effort_entry_still_names_an_unchecked_join() -> None:
    found, _ = _offenders()
    assert sorted(set(BEST_EFFORT) - found) == [], "stale BEST_EFFORT entries"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("def f(t):\n    t.join(timeout=5)\n", [2]),
        ("def f(t):\n    t.join(5)\n", [2]),
        ("def f(t, wait):\n    t.join(wait)\n", [2]),
        ("def f(t):\n    t.join()\n    assert not t.is_alive()\n", [2]),
        ("def f(t):\n    t.join(timeout=5)\n    assert not t.is_alive()\n", []),
        ("def f(t, w):\n    t.join(w)\n    assert not t.is_alive(), t.name\n", []),
        ("def f(p):\n    p.join(timeout=5)\n    assert p.exitcode is not None\n", []),
        ("def f(p):\n    p.join(timeout=5)\n    assert p.is_alive() is False\n", []),
        ("def f(s):\n    s.t.join(5)\n    assert not s.t.is_alive()\n", []),
        ("def f(ts):\n    ts[0].join(5)\n    assert not ts[0].is_alive()\n", []),
        ("def f(t):\n    t.join(timeout=5)\n    t.is_alive()\n", [2]),
        ("def f(t):\n    t.join(timeout=5)\n    assert t.is_alive()\n", [2]),
        (
            "def f(t):\n    t.join(timeout=5)\n    if False:\n"
            "        assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t):\n    t.join(timeout=5)\n    return\n"
            "    assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t):\n    t.join(timeout=5)\n    assert not t.is_alive() or True\n",
            [2],
        ),
        (
            "def f(t):\n    t.join(timeout=5)\n    try:\n        pass\n"
            "    except Exception:\n        assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t, other):\n    t.join(timeout=5)\n    t = other\n"
            "    assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t):\n    g = lambda: t.join(timeout=5)\n    g()\n"
            "    assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t, u):\n    t.join(timeout=5)\n    assert not u.is_alive()\n",
            [2],
        ),
        (
            "def f(ts):\n    for t in ts:\n        t.join(timeout=5)\n"
            "        assert not t.is_alive(), t.name\n",
            [],
        ),
        (
            "def f(ts):\n    for t in ts:\n        t.join(timeout=5)\n"
            "    assert not any(t.is_alive() for t in ts)\n",
            [],
        ),
        (
            "def f(ts):\n    for t in ts:\n        t.join(timeout=5)\n"
            "    assert all(not m.is_alive() for m in ts)\n",
            [],
        ),
        (
            "def f(ts, other):\n    for t in ts:\n        t.join(timeout=5)\n"
            "    assert not any(t.is_alive() for t in other)\n",
            [3],
        ),
        (
            "def f(ts):\n    [t.join(timeout=5) for t in ts]\n"
            "    assert not any(t.is_alive() for t in ts)\n",
            [],
        ),
        ("def f(ts):\n    [t.join(timeout=5) for t in ts]\n", [2]),
        (
            "def f(t):\n    try:\n        pass\n    finally:\n"
            "        t.join(timeout=5)\n        assert not t.is_alive()\n",
            [],
        ),
        ("def f(t):\n    j = t.join\n    j(5)\n    assert not t.is_alive()\n", [2]),
        (
            "def f(t):\n    threading.Thread.join(t, 5)\n    assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t):\n    getattr(t, 'join')(5)\n    assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t):\n    functools.partial(t.join, 5)()\n"
            "    assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t):\n    asyncio"
            ".to_thread(t.join, 5)\n"
            "    assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t):\n    to_thread(t.join, 5)\n    assert not t.is_alive()\n",
            [2],
        ),
        (
            "def f(t, loop):\n    loop.run_in_executor(None, t.join, 5)\n"
            "    assert not t.is_alive()\n",
            [2],
        ),
        ("def f(stack, server):\n    stack.callback(server.join)\n", [2]),
        (
            "def f(mk):\n    mk().join(5)\n    assert not mk().is_alive()\n",
            [2],
        ),
        (
            "def f(ts):\n    for t in ts:\n        t.join(timeout=5)\n"
            "    for t in ts:\n        break\n"
            "    assert not any(t.is_alive() for t in ts)\n",
            [3],
        ),
        (
            "def f(ts, other):\n    for t in ts:\n        t.join(timeout=5)\n"
            "    ts = other\n    assert not any(t.is_alive() for t in ts)\n",
            [3],
        ),
        (
            "def f(ts):\n    for t in ts:\n        t.join(timeout=5)\n"
            "    if ts:\n        return\n"
            "    assert not any(t.is_alive() for t in ts)\n",
            [3],
        ),
        (
            "def f(b, ts):\n    bounded = BoundedWorkers(b)\n    bounded.join(ts)\n",
            [],
        ),
        ("def f(b, ts):\n    b.join(ts)\n", [2]),
        ("def f(sep, parts):\n    x = sep.join(parts)\n    return x\n", []),
        ("def f(sep, parts):\n    return sep.join(parts)\n", []),
        ("def f(t, wait):\n    x = t.join(wait)\n", [2]),
        ("def f(t, wait):\n    _ = t.join(wait)\n", [2]),
        ("def f(t, wait):\n    x = t.join(wait)\n    assert not t.is_alive()\n", []),
        ("def f(t, wait):\n    _ = t.join(wait)\n    assert not t.is_alive()\n", []),
        (
            "def f(t, wait):\n    if wait:\n        x = t.join(wait)\n    return x\n",
            [],
        ),
        (
            "def f(t, wait):\n    if wait:\n        x = t.join(wait)\n    return 1\n",
            [3],
        ),
        ("def f(t):\n    _ = t.join(timeout=5)\n", [2]),
        ("def f(t):\n    _ = t.join(5)\n", [2]),
        ("def f(t):\n    t.join(2 * 3)\n", [2]),
        ("def f(t, s):\n    t.join(s.delay)\n", [2]),
        ("def f(t, a):\n    t.join(*a)\n    assert not t.is_alive()\n", [2]),
        ("def f(t, kw):\n    t.join(**kw)\n    assert not t.is_alive()\n", [2]),
        ("def f(parts):\n    return ','.join(parts)\n", []),
        ("def f():\n    return os.pathsep.join(sys.path)\n", []),
        ("def f(parts):\n    return ', '.join(str(p) for p in parts)\n", []),
    ],
)
def test_the_scan_flags_a_bounded_join_with_no_ended_check(
    source: str, expected: list[int]
) -> None:
    assert _unchecked_bounded_joins(source) == expected

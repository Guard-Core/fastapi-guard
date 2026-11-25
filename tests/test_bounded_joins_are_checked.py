import ast
from collections.abc import Iterator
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
    def __init__(self, call: ast.Call, receiver: str, in_lambda: bool) -> None:
        self.call = call
        self.receiver = receiver
        self.in_lambda = in_lambda
        self.collection: str | None = None


def _is_a_thread_or_process_join(node: ast.AST) -> bool:
    """``thread.join(...)``, ``process.join(...)`` or a bare ``queue.join()``; never
    ``", ".join(parts)`` or ``os.pathsep.join(...)``. A join bounded by a name or an
    expression counts as bounded, whatever the name is."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
        return False
    if node.func.attr != "join":
        return False
    receiver = node.func.value
    if isinstance(receiver, (ast.Constant, ast.JoinedStr)):
        return False
    if ast.unparse(receiver).startswith("os."):
        return False
    if any(k.arg == "timeout" for k in node.keywords):
        return True
    if not node.args and not node.keywords:
        return True
    if len(node.args) != 1 or node.keywords:
        return False
    argument = node.args[0]
    if isinstance(argument, ast.Call) and isinstance(argument.func, ast.Name):
        return argument.func.id not in _STRING_BUILDERS
    return not isinstance(argument, _NOT_A_TIMEOUT)


def _is_unbounded(call: ast.Call) -> bool:
    return not call.args and not call.keywords


def _joins_in(node: ast.AST, in_lambda: bool = False) -> Iterator[_Join]:
    """The joins of one statement's own expressions (not of the statements nested in
    it), each with whether a lambda holds it and, for a comprehension, the variable it
    iterates."""
    if isinstance(node, ast.Lambda):
        in_lambda = True
    comprehensions = (ast.ListComp, ast.SetComp, ast.GeneratorExp)
    if isinstance(node, comprehensions):
        generator = node.generators[0]
        for found in _joins_in(node.elt, in_lambda):
            if (
                isinstance(generator.target, ast.Name)
                and found.receiver == generator.target.id
            ):
                found.collection = ast.unparse(generator.iter)
            yield found
        for child in (generator.iter, *generator.ifs, *node.generators[1:]):
            yield from _joins_in(child, in_lambda)
        return
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and _is_a_thread_or_process_join(node)
    ):
        yield _Join(node, ast.unparse(node.func.value), in_lambda)
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case)):
            yield from _joins_in(child, in_lambda)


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


def _disturbs(statement: ast.stmt, receiver: str) -> bool:
    """A statement between a join and its check that can leave the block (the check
    is then not reached) or rebinds what was joined."""
    names = {receiver, _leftmost(receiver)}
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
    for statement in block[index + 1 :]:
        if _is_a_check(statement, receiver, collection):
            return True
        if _disturbs(statement, receiver):
            return False
    return False


def _block_holding(parent: ast.AST, child: ast.stmt) -> list[ast.stmt]:
    for field in ("body", "orelse", "finalbody"):
        block = getattr(parent, field, None)
        if isinstance(block, list) and child in block:
            return block
    raise LookupError(ast.unparse(child))


def _joins_in_statement(statement: ast.stmt) -> Iterator[_Join]:
    for child in ast.iter_child_nodes(statement):
        if not isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case)):
            yield from _joins_in(child)


def _unchecked_joins(source: str) -> list[int]:
    """Lines of a join with a timeout whose thread or process is not proven ended
    straight after it (``assert not t.is_alive()``, ``assert p.exitcode is not
    None``, one over the same collection for a loop or comprehension), and of every
    join with no timeout at all or inside a lambda, which no statement can check."""
    tree = ast.parse(source)
    parents = {
        id(child): node
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
    }
    lines: set[int] = set()
    for owner, block in _blocks(tree):
        for index, statement in enumerate(block):
            for join in _joins_in_statement(statement):
                if join.in_lambda or _is_unbounded(join.call):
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
        for line in _unchecked_joins(path.read_text())
    }
    return found, len(files)


def test_every_join_is_bounded_and_followed_by_a_check_that_it_ended() -> None:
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
        ("def f(parts):\n    return ','.join(parts)\n", []),
        ("def f():\n    return os.pathsep.join(sys.path)\n", []),
        ("def f(parts):\n    return ', '.join(str(p) for p in parts)\n", []),
    ],
)
def test_the_scan_flags_a_join_that_is_not_proven_ended(
    source: str, expected: list[int]
) -> None:
    assert _unchecked_joins(source) == expected

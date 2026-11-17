"""A documented log file path is relative: an unwritable absolute path does not raise,
the middleware only logs a warning at startup and keeps logging to the console.

Python blocks are checked by syntax tree for any absolute path that reaches
custom_log_file or setup_custom_logging (a string, Path(...), an f-string, a name
assigned earlier in the block, os.path.join or a / join). Other blocks (yaml, env,
shell, ini) are checked for CUSTOM_LOG_FILE set to an absolute path. A path passed
as a command line argument is no log file setting and stays allowed.
"""

import ast
import re

import pytest

from tests.test_markdown_python_blocks import MARKDOWN_FILES, ROOT, _python_blocks

_ANY_FENCE = re.compile(
    r"^([ \t]*)```([A-Za-z0-9_+-]*)[^\n]*\n(.*?)^\1```", re.DOTALL | re.MULTILINE
)
_SETTING = re.compile(r"(?i)custom_log_file[\"']?\s*[:=]\s*[\"']?\s*(/|[A-Za-z]:[\\/])")
_ABSOLUTE = re.compile(r"(/|[A-Za-z]:[\\/])")
_PATH_CLASSES = {"Path", "PurePath", "PosixPath", "PurePosixPath"}


def _call_name(node: ast.Call) -> str:
    function = node.func
    if isinstance(function, ast.Attribute):
        return function.attr
    return function.id if isinstance(function, ast.Name) else ""


def _is_absolute(node: ast.expr, names: dict[str, ast.expr], depth: int = 0) -> bool:
    if depth > 5:
        return False
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and bool(_ABSOLUTE.match(node.value))
    if isinstance(node, ast.JoinedStr):
        first = node.values[0] if node.values else None
        return first is not None and _is_absolute(first, names, depth + 1)
    if isinstance(node, ast.Name):
        known = names.get(node.id)
        return known is not None and _is_absolute(known, names, depth + 1)
    if isinstance(node, ast.BinOp):
        return _is_absolute(node.left, names, depth + 1)
    if isinstance(node, ast.Call) and node.args:
        if _call_name(node) in _PATH_CLASSES or _call_name(node) == "join":
            return _is_absolute(node.args[0], names, depth + 1)
    return False


def _absolute_log_paths(tree: ast.AST) -> list[int]:
    names = {
        target.id: node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    lines: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "custom_log_file":
            if _is_absolute(node.value, names):
                lines.append(node.value.lineno)
        if (
            isinstance(node, ast.Call)
            and _call_name(node) == "setup_custom_logging"
            and node.args
            and _is_absolute(node.args[0], names)
        ):
            lines.append(node.args[0].lineno)
    return lines


def _offenders_in_python_blocks() -> list[str]:
    found: list[str] = []
    for path in MARKDOWN_FILES:
        for first_line, body in _python_blocks(path):
            try:
                tree = ast.parse(body)
            except SyntaxError:
                tree = ast.parse(body + "\ndef _decorated(): ...\n")
            found.extend(
                f"{path.relative_to(ROOT).as_posix()}:{first_line + line - 1}"
                for line in _absolute_log_paths(tree)
            )
    return found


def _offenders_in_other_blocks() -> list[str]:
    found: list[str] = []
    for path in MARKDOWN_FILES:
        text = path.read_text(encoding="utf-8")
        for fence in _ANY_FENCE.finditer(text):
            if fence.group(2).lower() == "python":
                continue
            for number, line in enumerate(fence.group(3).split("\n")):
                if _SETTING.search(line):
                    start = text.count("\n", 0, fence.start()) + 2
                    found.append(
                        f"{path.relative_to(ROOT).as_posix()}:{start + number}"
                    )
    return found


def test_no_python_example_logs_to_an_absolute_path() -> None:
    offenders = _offenders_in_python_blocks()
    assert not offenders, (
        "An unwritable log path only logs a warning, so an example must use a "
        "relative path: " + ", ".join(offenders)
    )


def test_no_yaml_env_or_shell_example_sets_an_absolute_log_file() -> None:
    offenders = _offenders_in_other_blocks()
    assert not offenders, (
        "An unwritable log path only logs a warning, so an example must use a "
        "relative path: " + ", ".join(offenders)
    )


@pytest.mark.parametrize(
    "source",
    [
        'SecurityConfig(custom_log_file="/var/log/guard/security.log")',
        'SecurityConfig(custom_log_file=Path("/var/log/guard/security.log"))',
        'SecurityConfig(custom_log_file=f"/var/log/{name}/security.log")',
        'SecurityConfig(custom_log_file=os.path.join("/var/log", "security.log"))',
        'SecurityConfig(custom_log_file=Path("/var/log") / "security.log")',
        'LOG = "/var/log/security.log"\nSecurityConfig(custom_log_file=LOG)',
        'setup_custom_logging("/var/log/security.log")',
    ],
)
def test_the_scan_sees_every_way_to_write_an_absolute_log_path(source: str) -> None:
    assert _absolute_log_paths(ast.parse(source))


@pytest.mark.parametrize(
    "source",
    [
        'SecurityConfig(custom_log_file="security.log")',
        'SecurityConfig(custom_log_file=Path("logs") / "security.log")',
        'SecurityConfig(custom_log_file=f"{base}/security.log")',
        'setup_custom_logging("security.log")',
    ],
)
def test_the_scan_leaves_relative_log_paths_alone(source: str) -> None:
    assert not _absolute_log_paths(ast.parse(source))


@pytest.mark.parametrize(
    "line",
    [
        "  - GUARD_CUSTOM_LOG_FILE=/var/log/guard/security.log",
        "custom_log_file: /var/log/guard/security.log",
        "export CUSTOM_LOG_FILE='/var/log/guard.log'",
    ],
)
def test_the_scan_sees_an_absolute_log_file_in_a_non_python_block(line: str) -> None:
    assert _SETTING.search(line)

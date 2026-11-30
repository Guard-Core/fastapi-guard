"""A documented log file path is relative: an unwritable absolute path does not raise,
the middleware only logs a warning at startup and keeps logging to the console.

Python blocks are checked by syntax tree for any absolute path that reaches
custom_log_file or setup_custom_logging (a string, Path(...), an f-string, a name
assigned earlier in the block, os.path.join or a / join), a logging.FileHandler
call, a dict key that names a log file (a ** splat included), an attribute
assignment, a ~/ home path, a Windows drive letter or a UNC path, and
setup_custom_logging's log_file keyword. Other blocks (yaml, env, shell, ini,
toml, json) are checked for CUSTOM_LOG_FILE set to an absolute path in those
same shapes. A path passed as a command line argument is no log file setting
and stays allowed. An unfenced prose line that documents a quoted absolute log
path next to a setting name is caught the same way.
"""

import ast
import re

import pytest

from tests.test_markdown_python_blocks import MARKDOWN_FILES, ROOT, _python_blocks

_ANY_FENCE = re.compile(
    r"^([ \t]*)```([A-Za-z0-9_+-]*)[^\n]*\n(.*?)^\1```", re.DOTALL | re.MULTILINE
)
_SETTING = re.compile(
    r"""(?ix)
    custom_log_file["']?\s*[:=]\s*["']?\s*
    (?://|\\\\|[A-Za-z]:[\\/]|~/|/)
    """
)
_ABSOLUTE = re.compile(r"(//|\\\\|[A-Za-z]:[\\/]|~/|/)")
_PATH_CLASSES = {"Path", "PurePath", "PosixPath", "PurePosixPath"}
_LOG_SETTING_NAMES = {"custom_log_file", "log_file", "logfile"}
_PROSE = re.compile(
    r"""(?ix)
    (?<![-\w])
    (?:custom_?log_?file|log_?file|logfile|setup_custom_logging|filehandler|filename)
    .{0,80}?
    (?P<quote>["'`])
    (?P<path>
        (?://|\\\\)[^\s"'`]+
      | [A-Za-z]:[\\/][^\s"'`]+
      | ~/[^\s"'`]+
      | /(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]+
    )
    (?P=quote)
    """
)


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
        if isinstance(node, ast.keyword) and node.arg in _LOG_SETTING_NAMES:
            if _is_absolute(node.value, names):
                lines.append(node.value.lineno)
        if isinstance(node, ast.Call) and _call_name(node) == "setup_custom_logging":
            if node.args and _is_absolute(node.args[0], names):
                lines.append(node.args[0].lineno)
            for keyword in node.keywords:
                if keyword.arg in _LOG_SETTING_NAMES and _is_absolute(
                    keyword.value, names
                ):
                    lines.append(keyword.value.lineno)
        if (
            isinstance(node, ast.Call)
            and _call_name(node).endswith("FileHandler")
            and node.args
            and _is_absolute(node.args[0], names)
        ):
            lines.append(node.args[0].lineno)
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if (
                    isinstance(key, ast.Constant)
                    and isinstance(key.value, str)
                    and key.value.lower() in _LOG_SETTING_NAMES
                    and _is_absolute(value, names)
                ):
                    lines.append(value.lineno)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr in _LOG_SETTING_NAMES
                    and _is_absolute(node.value, names)
                ):
                    lines.append(node.value.lineno)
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


def _offenders_in_prose() -> list[str]:
    found: list[str] = []
    for path in MARKDOWN_FILES:
        text = path.read_text(encoding="utf-8")
        fenced: list[tuple[int, int]] = [
            (fence.start(), fence.end()) for fence in _ANY_FENCE.finditer(text)
        ]
        offset = 0
        for line in text.split("\n"):
            inside = any(start <= offset < end for start, end in fenced)
            if not inside and _PROSE.search(line):
                number = text.count("\n", 0, offset) + 1
                found.append(f"{path.relative_to(ROOT).as_posix()}:{number}")
            offset += len(line) + 1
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


def test_no_prose_line_documents_an_absolute_log_file() -> None:
    offenders = _offenders_in_prose()
    assert not offenders, (
        "An unwritable log path only logs a warning, so the prose must not "
        "document one: " + ", ".join(offenders)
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
        'logging.FileHandler("/var/log/guard/security.log")',
        r'FileHandler(r"\\server\share\guard.log")',
        'SecurityConfig(custom_log_file="~/guard.log")',
        'SecurityConfig(**{"custom_log_file": "/var/log/guard/security.log"})',
        'settings = {"log_file": "/var/log/security.log"}',
        'config.custom_log_file = "/var/log/guard/security.log"',
        'setup_custom_logging(log_file="/var/log/security.log")',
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
        'logging.FileHandler("logs/security.log")',
        'SecurityConfig(**{"custom_log_file": "logs/security.log"})',
        'settings = {"log_file": "logs/security.log"}',
        'config.custom_log_file = "logs/security.log"',
        'setup_custom_logging(log_file="logs/security.log")',
        "handler = logging.FileHandler(log_path)",
        'run("tail", "-f", "/var/log/app.log")',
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
        "custom_log_file = \\\\server\\share\\guard.log",
        "custom_log_file: ~/guard.log",
        "GUARD_CUSTOM_LOG_FILE=C:\\logs\\guard.log",
    ],
)
def test_the_scan_sees_an_absolute_log_file_in_a_non_python_block(line: str) -> None:
    assert _SETTING.search(line)


@pytest.mark.parametrize(
    "line",
    [
        'Set `custom_log_file` to `"/var/log/guard/security.log"` to move the log.',
        'The default is `logging.FileHandler("~/guard.log")` when unset.',
        r'The docs say to pass filename="\\server\share\guard.log" on Windows.',
    ],
)
def test_the_scan_sees_an_absolute_log_file_in_unfenced_prose(line: str) -> None:
    assert _PROSE.search(line)


@pytest.mark.parametrize(
    "line",
    [
        "Run `tail -f /var/log/app.log` to follow the log the server writes.",
        'The CLI accepts `--logfile "/var/log/app.log"` as an argument.',
        "Set `custom_log_file` to `logs/guard.log` to move the log.",
    ],
)
def test_the_scan_leaves_prose_without_a_quoted_absolute_log_path_alone(
    line: str,
) -> None:
    assert not _PROSE.search(line)

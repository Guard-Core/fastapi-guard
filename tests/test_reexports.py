import subprocess
import sys

import pytest


def test_all_exports_importable() -> None:
    import guard

    for name in guard.__all__:
        assert hasattr(guard, name), f"{name} not found in guard module"


def test_star_import_gives_every_documented_name() -> None:
    check = """
import guard_core
from guard import *
import guard

own = {
    "__version__",
    "PureASGISecurityMiddleware",
    "SecurityMiddleware",
    "guard_websocket",
    "make_guard_websocket",
    "WebSocketCloseReason",
    "WS_CLOSE_REASONS",
    "WS_CLOSE_IP_BANNED",
    "WS_CLOSE_IP_NOT_ALLOWED",
    "WS_CLOSE_RATE_LIMIT_EXCEEDED",
    "WS_CLOSE_CLIENT_ADDRESS_UNKNOWN",
    "WS_CLOSE_SECURITY_CHECK_FAILED",
    "WS_CLOSE_SUSPICIOUS_ACTIVITY",
}
assert len(guard.__all__) == len(set(guard.__all__))
assert own <= set(guard.__all__)
# The 4.x surface. The version number can't tell: an engine on PYTHONPATH still
# reports the installed one, and unreleased 5.0.0 is still numbered 4.x.
if "SyncSecurityConfig" not in guard_core.__all__:
    assert set(guard.__all__) == own | set(guard_core.__all__)
"""
    result = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", check], capture_output=True, text=True
    )

    assert result.returncode == 0, result.stderr


def test_security_middleware_importable() -> None:
    from guard.middleware import SecurityMiddleware

    assert SecurityMiddleware is not None


def test_adapters_importable() -> None:
    from guard.adapters import (
        StarletteGuardRequest,
        StarletteGuardResponse,
        StarletteResponseFactory,
    )

    assert StarletteGuardRequest is not None
    assert StarletteGuardResponse is not None
    assert StarletteResponseFactory is not None


def test_version_exported_matches_package_metadata() -> None:
    from importlib.metadata import version

    from guard import __version__

    assert __version__ == version("fastapi-guard")
    assert __version__ != "0.0.0+unknown"


def test_version_falls_back_when_package_metadata_missing(
    monkeypatch: "pytest.MonkeyPatch",
) -> None:
    import importlib
    from importlib.metadata import PackageNotFoundError

    import guard

    def _raise(name: str) -> str:
        raise PackageNotFoundError(name)

    monkeypatch.setattr("importlib.metadata.version", _raise)
    reloaded = importlib.reload(guard)
    try:
        assert reloaded.__version__ == "0.0.0+unknown"
    finally:
        importlib.reload(guard)

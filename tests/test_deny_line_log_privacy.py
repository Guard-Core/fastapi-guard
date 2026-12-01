"""The line that logs a refused HTTP request follows ``log_client_ip``, with and
without the fallbacks of guard-core's log helpers: the engine passes the config to
the helper, so the line does not depend on a scope or on the other configs alive.
The middleware holds the app scope on its request path, and so does the engine's
check pipeline, so a second pin drops both (the adapter's ``hold_app_scope`` made a
no-op in both of its modules and the pipeline made to keep the scope it finds, the
fallbacks off) and a third pins that the adapter does hold the scope at the deny
line (the pipeline's own hold made to keep what the adapter set)."""

import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from guard_core._utils.app_scope import _current_app_scope
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.models import SecurityConfig
from guard_core.testing import offline_data_settings

from guard.middleware import SecurityMiddleware

CLIENT = "203.0.113.77"
SECRET = "deny-line-secret-for-the-hash-mode"


class _SeesTheScope(logging.Filter):
    """Records whether an app scope is in force when a record is emitted."""

    def __init__(self) -> None:
        super().__init__()
        self.held: list[bool] = []

    def filter(self, record: logging.LogRecord) -> bool:
        if "Suspicious activity" in record.getMessage():
            self.held.append(_current_app_scope.get() is not None)
        return True


@pytest.fixture
def pipeline_keeps_the_scope_it_finds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        SecurityCheckPipeline, "_scope_in_force", lambda self: _current_app_scope.get()
    )


def _refuse(
    caplog: pytest.LogCaptureFixture, mode: str
) -> tuple[int, list[str], list[bool]]:
    config = SecurityConfig.model_validate(
        {
            "enable_redis": False,
            "enable_penetration_detection": False,
            "enable_rate_limiting": False,
            "enable_ip_banning": False,
            "exclude_paths": [],
            "fail_on_misconfiguration": False,
            "blocked_user_agents": ["badbot"],
            **offline_data_settings(),
            "log_client_ip": mode,
            "log_ip_hash_secret": SECRET if mode == "hash" else None,
        }
    )
    app = FastAPI()
    app.add_middleware(SecurityMiddleware, config=config)

    @app.get("/")
    async def index() -> dict[str, str]:
        return {"ok": "yes"}

    sees = _SeesTheScope()
    caplog.handler.addFilter(sees)
    caplog.clear()
    try:
        with caplog.at_level(logging.DEBUG):
            response = TestClient(app, client=(CLIENT, 5000)).get(
                "/", headers={"User-Agent": "badbot"}
            )
    finally:
        caplog.handler.removeFilter(sees)
    deny = [
        r.getMessage() for r in caplog.records if "Suspicious activity" in r.message
    ]
    return response.status_code, deny, sees.held


@pytest.mark.usefixtures("both_fallback_states")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
def test_the_deny_line_of_a_refused_request_shows_no_full_address(
    caplog: pytest.LogCaptureFixture, mode: str
) -> None:
    status, deny, _ = _refuse(caplog, mode)

    assert status == 403
    assert deny, "the deny line was not logged"
    assert [line for line in deny if CLIENT in line] == []


@pytest.mark.usefixtures("fallbacks_disabled", "pipeline_keeps_the_scope_it_finds")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
def test_the_deny_line_follows_the_config_with_the_scope_dropped(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    monkeypatch.setattr("guard.middleware.hold_app_scope", lambda config: None)
    monkeypatch.setattr("guard.asgi.hold_app_scope", lambda config: None)
    status, deny, held = _refuse(caplog, mode)

    assert status == 403
    assert deny, "the deny line was not logged"
    assert held == [False] * len(deny), "the scope was not dropped"
    assert [line for line in deny if CLIENT in line] == []


@pytest.mark.usefixtures("pipeline_keeps_the_scope_it_finds")
def test_the_adapter_holds_the_app_scope_at_its_deny_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    status, deny, held = _refuse(caplog, "truncate")

    assert status == 403
    assert deny, "the deny line was not logged"
    assert held == [True] * len(deny)

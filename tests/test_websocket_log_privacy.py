"""A WebSocket handshake holds no app scope, so the engine's log lines follow
``log_client_ip`` through the config the handshake passes and the helpers' fallback
on the live configs: no full client, chain or NAT64-embedded address reaches a log
record under ``truncate`` or ``hash``."""

import logging
from collections import OrderedDict
from collections.abc import Generator
from typing import Any

import pytest
from fastapi import Depends, FastAPI, WebSocket
from fastapi.testclient import TestClient
from guard_core._utils import ip_extraction, nat64
from guard_core.models import SecurityConfig
from guard_core.testing import offline_data_settings

from guard.middleware import SecurityMiddleware
from guard.websocket import guard_websocket

PROXY = "203.0.113.77"
NAT64_CLIENT = "64:ff9b::a00:1"
CHAIN = ("198.51.100.23", "192.0.2.44")
SECRET = "websocket-secret-for-the-hash-mode"

_ONCE_FLAGS = (
    "_forwarded_header_chain_too_short_warned",
    "_forwarded_header_selected_entry_trusted_proxy_warned",
    "_forwarded_header_depth_overcounts_hops_warned",
    "_forwarded_header_preemption_warned",
)

# (name, config fields, the connecting peer, the X-Forwarded-For header, the line
# the case must see logged: the positive control)
_CASES: list[tuple[str, dict[str, Any], str, str | None, str]] = [
    ("nat64", {}, NAT64_CLIENT, None, "A NAT64 address embeds the non-global"),
    (
        "chain too short",
        {"trusted_proxies": [PROXY], "trusted_proxy_depth": 3},
        PROXY,
        CHAIN[0],
        "The X-Forwarded-For chain has only",
    ),
    (
        "selected entry",
        {"trusted_proxies": [PROXY, CHAIN[1]], "trusted_proxy_depth": 1},
        PROXY,
        ", ".join(CHAIN),
        "that address is itself listed in trusted_proxies",
    ),
]
_ADDRESSES = (*CHAIN, "10.0.0.1", NAT64_CLIENT, PROXY)


@pytest.fixture(autouse=True)
def _once_a_window_tables_cleared(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[None, None, None]:
    for flag in _ONCE_FLAGS:
        monkeypatch.setattr(ip_extraction, flag, False)
    monkeypatch.setattr(nat64.DEFAULT_NAT64_TABLE.warned, "entries", OrderedDict())
    ip_extraction._canonical_ip_text_and_nat64_warning.cache_clear()
    yield


def _config(mode: str, **fields: Any) -> SecurityConfig:
    privacy: dict[str, Any] = {"log_client_ip": mode}
    if mode == "hash":
        privacy["log_ip_hash_secret"] = SECRET
    return SecurityConfig.model_validate(
        {
            "enable_redis": False,
            "enable_penetration_detection": False,
            "exclude_paths": [],
            "fail_on_misconfiguration": False,
            **offline_data_settings(),
            **privacy,
            **fields,
        }
    )


def _handshake_log(
    caplog: pytest.LogCaptureFixture,
    config: SecurityConfig,
    peer: str,
    chain: str | None,
    agent: str = "probe",
) -> str:
    app = FastAPI()
    app.add_middleware(SecurityMiddleware, config=config)

    @app.websocket("/ws")
    async def ws(websocket: WebSocket, _: None = Depends(guard_websocket)) -> None:
        await websocket.accept()
        await websocket.close()

    headers = {"User-Agent": agent}
    if chain:
        headers["X-Forwarded-For"] = chain
    caplog.clear()
    # no ``with``: the lifespan is not run, which is how the handshake reaches the
    # checks before the app has bound a scope (the critic's reproduction)
    client = TestClient(app, client=(peer, 5000))
    with caplog.at_level(logging.DEBUG):
        try:
            with client.websocket_connect("/ws", headers=headers):
                pass
        except Exception as error:
            assert type(error).__name__ in {"WebSocketDisconnect"}
    return "\n".join(r.getMessage() + " " + repr(r.__dict__) for r in caplog.records)


@pytest.mark.usefixtures("both_fallback_states")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
@pytest.mark.parametrize(("name", "fields", "peer", "chain", "phrase"), _CASES)
def test_a_websocket_handshake_logs_no_full_address_under_truncate_or_hash(
    caplog: pytest.LogCaptureFixture,
    mode: str,
    name: str,
    fields: dict[str, Any],
    peer: str,
    chain: str | None,
    phrase: str,
) -> None:
    said = _handshake_log(caplog, _config(mode, **fields), peer, chain)

    assert phrase in said, f"{name}: the warning itself was not logged"
    assert [address for address in _ADDRESSES if address in said] == []


def test_the_handshake_shows_the_embedded_address_in_full_at_the_defaults(
    caplog: pytest.LogCaptureFixture,
) -> None:
    said = _handshake_log(caplog, _config("full"), NAT64_CLIENT, None)

    assert "embeds the non-global IPv4 address 10.0.0.1" in said


@pytest.mark.usefixtures("both_fallback_states")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
@pytest.mark.parametrize("peer", ["203.0.113.77", "2001:db8:1:2:3:4:5:6"])
def test_the_deny_line_of_a_refused_handshake_shows_no_full_address(
    caplog: pytest.LogCaptureFixture, mode: str, peer: str
) -> None:
    config = _config(mode, blacklist=[peer])
    said = _handshake_log(caplog, config, peer, None)

    assert "Suspicious activity detected from" in said, "the deny line was not logged"
    assert peer not in said

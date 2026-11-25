"""Every User-Agent field line reaches the engine, combined (LEDGER 6.1247).

Starlette's ``Headers.get`` returns the first of two lines while the ASGI scope keeps
both, so the adapter joins every line itself, with ", " (two octets), whichever
server delivered them. Both middleware classes are pinned, each through httpx's ASGI
transport and through uvicorn on loopback driven by a raw-socket client that sends
two User-Agent lines. The 512-octet boundary counts that two-octet separator.
"""

import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import NamedTuple
from unittest import mock

import httpx
import pytest
from fastapi import FastAPI
from guard_core.core.checks.implementations.user_agent import UserAgentCheck
from guard_core.models import SecurityConfig
from guard_core.protocols.request_protocol import GuardRequest
from guard_core.protocols.response_protocol import GuardResponse

from guard.asgi import PureASGISecurityMiddleware
from guard.middleware import SecurityMiddleware

SINK_ENV = "GUARD_UA_LINES_SINK"
MIDDLEWARE_ENV = "GUARD_UA_LINES_MIDDLEWARE"
MIDDLEWARES = ("classic", "pure-asgi")
BLOCKED = "evilbot"
OVER_LENGTH_OCTETS = 512
SEPARATOR = ", "
ROOT = Path(__file__).resolve().parent.parent


def _recording_check(
    append: Callable[[str], None],
) -> Callable[[UserAgentCheck, GuardRequest], Awaitable[GuardResponse | None]]:
    check = UserAgentCheck.check

    async def recording(
        self: UserAgentCheck, request: GuardRequest
    ) -> GuardResponse | None:
        append(request.headers.get("User-Agent", ""))
        return await check(self, request)

    return recording


def _app(middleware: str) -> FastAPI:
    app = FastAPI()

    @app.get("/")
    async def index() -> dict[str, str]:
        return {"ok": "ok"}

    config = SecurityConfig(
        enable_redis=False,
        enable_rate_limiting=False,
        enable_ip_banning=False,
        blocked_user_agents=[BLOCKED],
    )
    if middleware == "classic":
        app.add_middleware(SecurityMiddleware, config=config)
    else:
        app.add_middleware(PureASGISecurityMiddleware, config=config)
    return app


def create_app() -> FastAPI:
    sink = os.environ.get(SINK_ENV)
    if sink:

        def append(value: str) -> None:
            with open(sink, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(value) + "\n")

        mock.patch.object(UserAgentCheck, "check", _recording_check(append)).start()
    return _app(os.environ[MIDDLEWARE_ENV])


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
    return port


class _Reply(NamedTuple):
    status: int
    engine_received: list[str]


class _Server:
    def __init__(self, middleware: str, directory: Path) -> None:
        self.sink = directory / f"{middleware}-engine-user-agents.jsonl"
        self.sink.touch()
        self.port = _free_port()
        self._log = (directory / f"{middleware}.log").open("wb")
        self._read = 0
        self._process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "--factory",
                "tests.test_user_agent_header_lines:create_app",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--log-level",
                "warning",
            ],
            cwd=ROOT,
            env={**os.environ, SINK_ENV: str(self.sink), MIDDLEWARE_ENV: middleware},
            stdout=self._log,
            stderr=subprocess.STDOUT,
        )

    def wait_until_listening(self) -> None:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            assert self._process.poll() is None, "the server exited at start"
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.1)
        raise AssertionError("the server never listened")

    def stop(self) -> None:
        self._process.terminate()
        self._process.wait(timeout=20)
        self._log.close()

    def _engine_received_since_the_last_call(self) -> list[str]:
        lines = self.sink.read_text().splitlines()
        new = [json.loads(line) for line in lines[self._read :]]
        self._read = len(lines)
        return new

    def send_lines(self, *lines: str) -> _Reply:
        head = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        head += "".join(f"User-Agent: {line}\r\n" for line in lines)
        with socket.create_connection(("127.0.0.1", self.port), timeout=20) as client:
            client.sendall((head + "Connection: close\r\n\r\n").encode("ascii"))
            reply = b""
            while chunk := client.recv(65536):
                reply += chunk
        return _Reply(
            int(reply.split(b" ", 2)[1]), self._engine_received_since_the_last_call()
        )


@pytest.fixture(scope="module", params=MIDDLEWARES)
def server(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[_Server]:
    running = _Server(request.param, tmp_path_factory.mktemp("ua-lines"))
    try:
        running.wait_until_listening()
        yield running
    finally:
        running.stop()


def test_uvicorn_a_second_line_naming_a_blocked_agent_is_blocked(
    server: _Server,
) -> None:
    reply = server.send_lines("Mozilla/5.0", BLOCKED)

    assert reply.engine_received == [f"Mozilla/5.0{SEPARATOR}{BLOCKED}"]
    assert reply.status == 403


def test_uvicorn_two_300_octet_lines_are_blocked_as_over_length(
    server: _Server,
) -> None:
    first, second = "a" * 300, "b" * 300

    reply = server.send_lines(first, second)

    assert reply.engine_received == [first + SEPARATOR + second]
    assert len(reply.engine_received[0]) == 602 > OVER_LENGTH_OCTETS
    assert reply.status == 403


def test_uvicorn_one_300_octet_line_passes(server: _Server) -> None:
    line = "a" * 300

    reply = server.send_lines(line)

    assert reply.engine_received == [line]
    assert reply.status == 200


@pytest.mark.parametrize(
    ("combined", "expected_status"), [(511, 200), (512, 200), (513, 403)]
)
def test_uvicorn_the_block_starts_above_512_combined_octets(
    server: _Server, combined: int, expected_status: int
) -> None:
    first = "a" * 300
    second = "b" * (combined - 300 - len(SEPARATOR))

    reply = server.send_lines(first, second)

    assert [len(value) for value in reply.engine_received] == [combined]
    assert reply.status == expected_status


@pytest.fixture
def engine_received(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    received: list[str] = []
    monkeypatch.setattr(UserAgentCheck, "check", _recording_check(received.append))
    return received


async def _status(middleware: str, *lines: str) -> int:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(middleware)),
        base_url="http://testserver",
    ) as client:
        response = await client.get(
            "/", headers=[("User-Agent", line) for line in lines]
        )
    return response.status_code


@pytest.fixture(params=MIDDLEWARES)
def middleware(request: pytest.FixtureRequest) -> str:
    return str(request.param)


async def test_asgi_a_second_line_naming_a_blocked_agent_is_blocked(
    middleware: str, engine_received: list[str]
) -> None:
    status = await _status(middleware, "Mozilla/5.0", BLOCKED)

    assert engine_received == [f"Mozilla/5.0{SEPARATOR}{BLOCKED}"]
    assert status == 403


async def test_asgi_two_300_octet_lines_are_blocked_as_over_length(
    middleware: str, engine_received: list[str]
) -> None:
    first, second = "a" * 300, "b" * 300

    status = await _status(middleware, first, second)

    assert engine_received == [first + SEPARATOR + second]
    assert len(engine_received[0]) == 602 > OVER_LENGTH_OCTETS
    assert status == 403


async def test_asgi_one_300_octet_line_passes(
    middleware: str, engine_received: list[str]
) -> None:
    line = "a" * 300

    status = await _status(middleware, line)

    assert engine_received == [line]
    assert status == 200


@pytest.mark.parametrize(
    ("combined", "expected_status"), [(511, 200), (512, 200), (513, 403)]
)
async def test_asgi_the_block_starts_above_512_combined_octets(
    middleware: str,
    engine_received: list[str],
    combined: int,
    expected_status: int,
) -> None:
    first = "a" * 300
    second = "b" * (combined - 300 - len(SEPARATOR))

    status = await _status(middleware, first, second)

    assert [len(value) for value in engine_received] == [combined]
    assert status == expected_status

import os
import socket
import subprocess
import sys
from collections.abc import Generator
from pathlib import Path

import pytest
import redis

from tests.conftest import REDIS_PREFIX, REDIS_URL

OUTSIDE_KEY = "wp35a:outside:sentinel"
INSIDE_KEY = f"{REDIS_PREFIX}wp35a:inside:leftover"


@pytest.fixture(scope="module")
def keys_written_before_every_test_in_this_module() -> Generator[None, None, None]:
    client = redis.Redis.from_url(REDIS_URL)
    client.set(OUTSIDE_KEY, "1")
    client.set(INSIDE_KEY, "1")
    yield
    client.delete(OUTSIDE_KEY, INSIDE_KEY)
    client.close()


@pytest.mark.usefixtures("keys_written_before_every_test_in_this_module")
def test_cleanup_removes_a_key_the_suite_wrote_under_its_prefix() -> None:
    client = redis.Redis.from_url(REDIS_URL)
    try:
        assert client.exists(INSIDE_KEY) == 0
    finally:
        client.close()


@pytest.mark.usefixtures("keys_written_before_every_test_in_this_module")
def test_a_key_outside_the_suite_prefix_survives_the_cleanup() -> None:
    client = redis.Redis.from_url(REDIS_URL)
    try:
        assert client.exists(OUTSIDE_KEY) == 1
    finally:
        client.close()


def test_a_connection_to_port_6379_is_refused_and_recorded(
    refused_redis_connections: list[tuple[object, ...]],
) -> None:
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection(("localhost", 6379), timeout=1)
    assert refused_redis_connections
    refused_redis_connections.clear()


def _run_in_a_fresh_interpreter(
    redis_url: str | None, snippet: str
) -> subprocess.CompletedProcess[str]:
    environment = {k: v for k, v in os.environ.items() if k != "REDIS_URL"}
    if redis_url is not None:
        environment["REDIS_URL"] = redis_url
    return subprocess.run(
        [sys.executable, "-B", "-c", snippet],
        cwd=Path(__file__).resolve().parents[1],
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_with_redis_url_unset_the_suite_targets_port_6538() -> None:
    done = _run_in_a_fresh_interpreter(
        None, "from tests.redis_isolation import REDIS_URL; print(REDIS_URL)"
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "redis://localhost:6538"


def test_a_redis_url_on_port_6379_refuses_before_any_connection() -> None:
    snippet = (
        "import socket, pytest\n"
        "reached = []\n"
        "def fake_connect(self, address):\n"
        "    reached.append(address)\n"
        "    raise OSError('the guard let it through')\n"
        "socket.socket.connect = fake_connect\n"
        "from tests import redis_isolation\n"
        "with pytest.MonkeyPatch.context() as mp:\n"
        "    redis_isolation.refuse_connections_to_the_default_redis_port(mp)\n"
        "    try:\n"
        "        socket.create_connection(('127.0.0.1', 6379), timeout=1)\n"
        "    except ConnectionRefusedError:\n"
        "        print('refused')\n"
        "    except OSError:\n"
        "        print('let through')\n"
        "print(len(reached), len(redis_isolation.refused_connections))\n"
    )
    done = _run_in_a_fresh_interpreter("redis://localhost:6379", snippet)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["refused", "0", "1"]

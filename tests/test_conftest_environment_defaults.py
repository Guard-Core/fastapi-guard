import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = (
    "import os, tests.conftest;"
    "print(os.environ.get('IPINFO_TOKEN'), os.environ.get('REDIS_PREFIX'), os.getpid())"
)


def _environment_after_importing_the_conftest(**named: str) -> list[str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("IPINFO_TOKEN", "REDIS_PREFIX")
    } | named
    done = subprocess.run(
        [sys.executable, "-B", "-c", REPORT],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return done.stdout.split()[-3:]


def test_a_bare_run_gets_a_test_token_and_a_prefix_of_its_own() -> None:
    token, prefix, pid = _environment_after_importing_the_conftest()

    assert token == "test_token"
    assert "test" in prefix
    assert pid in prefix


def test_a_token_and_a_prefix_in_the_environment_win() -> None:
    token, prefix, _ = _environment_after_importing_the_conftest(
        IPINFO_TOKEN="real-token", REDIS_PREFIX="mine:"
    )

    assert (token, prefix) == ("real-token", "mine:")

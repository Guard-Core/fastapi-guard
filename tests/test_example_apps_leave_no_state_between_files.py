import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUNS_ON_THE_ENGINE = "tests/test_example_apps_run_on_the_engine.py"
ADMIN_ROUTES = "tests/test_example_admin_routes.py"


def _pytest_on_the_advanced_app(*files: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            *files,
            "-k",
            "advanced_app",
            "-q",
            "--no-cov",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:randomly",
        ],
        cwd=ROOT,
        env=os.environ,
        capture_output=True,
        text=True,
        timeout=240,
    )


@pytest.mark.parametrize(
    "files",
    [(RUNS_ON_THE_ENGINE, ADMIN_ROUTES), (ADMIN_ROUTES, RUNS_ON_THE_ENGINE)],
    ids=["engine_run_first", "admin_routes_first"],
)
def test_the_advanced_app_tests_pass_in_either_file_order(
    files: tuple[str, ...],
) -> None:
    done = _pytest_on_the_advanced_app(*files)

    assert done.returncode == 0, done.stdout[-3000:]

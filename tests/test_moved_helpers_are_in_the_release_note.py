import importlib
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_MOVED_TO_ROUTE_RESOLUTION = [
    "_FULL",
    "_FULL_OR_PARTIAL",
    "_MOUNT_TEMPLATE",
    "_ROUTE_TEMPLATE",
    "_OWNED_ROUTES",
    "_ROUTE_MATCH_CACHE_SIZE",
    "_ROUTE_MATCH_KEY_MAX_LENGTH",
    "_RouteMatch",
    "_bounded_key_part",
    "_path_params",
    "_route_id_of",
    "_router_route_prefixes",
    "_static_file_is_served",
    "_sample_route_match_failure_line",
    "_route_match_failure_lock",
    "_route_match_failure_samples",
]


def _unreleased(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    return text.split("Unreleased\n----------\n", 1)[1].split("\n___\n", 1)[0]


@pytest.mark.parametrize("name", _MOVED_TO_ROUTE_RESOLUTION)
def test_a_helper_that_left_the_middleware_module_is_named_in_both_release_notes(
    name: str,
) -> None:
    middleware = importlib.import_module("guard.middleware")
    moved_to = importlib.import_module("guard._route_resolution")

    assert hasattr(moved_to, name)
    assert not hasattr(middleware, name)
    for notes in ("CHANGELOG.md", "docs/release-notes.md"):
        assert f"`{name}`" in _unreleased(_ROOT / notes), notes

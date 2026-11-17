from fastapi import FastAPI
from fastapi.testclient import TestClient
from guard_core.handlers.cloud_handler import cloud_handler_for
from guard_core.models import SecurityConfig
from guard_core.testing import OfflineCloudIpStore

from guard.middleware import SecurityMiddleware

INSIDE = "203.0.113.7"
OUTSIDE = "198.51.100.9"


async def _load_the_ranges_of_the_inside_client(config: SecurityConfig) -> None:
    config.cloud_ip_store = OfflineCloudIpStore([f"{INSIDE}/32"])
    await cloud_handler_for(config, bind=True).refresh_async()


def _status_for_client(address: str) -> int:
    app = FastAPI()
    config = SecurityConfig(
        enable_penetration_detection=False,
        block_cloud_providers=frozenset({"AWS", "GCP", "Azure"}),
    )
    app.add_middleware(SecurityMiddleware, config=config)

    @app.get("/")
    async def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with TestClient(app, client=(address, 1234)) as client:
        portal = client.portal
        assert portal is not None
        portal.call(_load_the_ranges_of_the_inside_client, config)
        return client.get("/").status_code


def test_a_client_inside_the_cloud_ranges_is_blocked_unpatched() -> None:
    assert _status_for_client(INSIDE) == 403


def test_a_client_outside_the_cloud_ranges_is_allowed() -> None:
    assert _status_for_client(OUTSIDE) == 200

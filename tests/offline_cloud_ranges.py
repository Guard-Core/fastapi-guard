from fastapi.testclient import TestClient
from guard_core.handlers.cloud_handler import rebind_cloud_handler
from guard_core.models import SecurityConfig
from guard_core.testing import offline_data_settings


async def load_offline_cloud_ranges_async(config: SecurityConfig) -> None:
    """Without Redis the cloud ranges load on demand, in the background of the first
    request, and that request is inside the first-fetch grace only. A test that must
    not depend on the grace moves the app onto the offline store and reads its
    snapshot of every provider once: a route can block a provider the config does
    not. Setting config.cloud_ip_store alone moves nothing, so the download would
    run (and fail offline)."""
    store = offline_data_settings()["cloud_ip_store"]
    config.cloud_ip_store = store
    await rebind_cloud_handler(config, store).refresh_async()


def load_offline_cloud_ranges(client: TestClient, config: SecurityConfig) -> None:
    portal = client.portal
    assert portal is not None
    portal.call(load_offline_cloud_ranges_async, config)

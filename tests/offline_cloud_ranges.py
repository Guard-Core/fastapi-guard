from collections.abc import Collection

from fastapi.testclient import TestClient
from guard_core.handlers.cloud_handler import rebind_cloud_handler
from guard_core.models import SecurityConfig
from guard_core.testing import OfflineCloudIpStore, offline_data_settings


async def load_offline_cloud_ranges_async(
    config: SecurityConfig, ranges: Collection[str] | None = None
) -> None:
    """Without Redis the cloud ranges load on demand, in the background of the first
    request, and that request is inside the first-fetch grace only. A test that must
    not depend on the grace moves the app onto an offline store and reads its
    snapshot once. The snapshot is every provider's ranges: pass ``ranges`` (networks,
    e.g. "54.240.0.0/16") when the test's claim is that a client is inside or outside
    them. On an app that has not started (no lifespan, no request yet) setting
    config.cloud_ip_store alone moves nothing and the download would run, so this
    rebinds; on a started app both work (probe_cloud_store_started_vs_not.py)."""
    store = (
        OfflineCloudIpStore(ranges)
        if ranges
        else offline_data_settings()["cloud_ip_store"]
    )
    config.cloud_ip_store = store
    await rebind_cloud_handler(config, store).refresh_async()


def load_offline_cloud_ranges(client: TestClient, config: SecurityConfig) -> None:
    portal = client.portal
    assert portal is not None
    portal.call(load_offline_cloud_ranges_async, config)

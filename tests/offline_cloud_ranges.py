from fastapi.testclient import TestClient
from guard_core.handlers.cloud_handler import cloud_handler_for
from guard_core.models import SecurityConfig
from guard_core.testing import offline_data_settings


def load_offline_cloud_ranges(client: TestClient, config: SecurityConfig) -> None:
    """Without Redis the cloud ranges load on demand, in the background of the first
    request, and that request is inside the first-fetch grace only. A test that must
    not depend on the grace reads the offline snapshot of every provider once, after
    the app started: a route can block a provider the config does not."""
    if config.cloud_ip_store is None:
        config.cloud_ip_store = offline_data_settings()["cloud_ip_store"]
    portal = client.portal
    assert portal is not None
    portal.call(cloud_handler_for(config).refresh_async)

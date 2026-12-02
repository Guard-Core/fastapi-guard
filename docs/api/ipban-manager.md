---

title: IPBanManager API - FastAPI Guard
description: API reference for FastAPI Guard's IP banning system, including automatic and manual IP management
keywords: ip ban api, ban management, ip blocking api, security api
---

IPBanManager
============

The `IPBanManager` class handles temporary IP bans in your FastAPI application.

___

Overview
--------

```python
from guard import IPBanManager

ip_ban_manager = IPBanManager()
```

The `IPBanManager` uses an in-memory cache to track banned IPs and their ban durations.

___

Distributed Banning
-------------------

When Redis is enabled:

- Bans are shared across instances
- Ban expiration is handled automatically
- Supports atomic ban operations

```python
# Cluster-wide ban
await ip_ban_manager.ban_ip("192.168.1.1", 3600)

# Check ban status across cluster
is_banned = await ip_ban_manager.is_ip_banned("192.168.1.1")
```

___

Methods
-------

ban_ip
------

Ban an IP address for a specified duration.

```python
async def ban_ip(ip: str, duration: int, reason: str = "threshold_exceeded") -> None
```

**Parameters**:

- `ip`: The IP address to ban
- `duration`: Ban duration in seconds
- `reason`: Ban reason used as the `SecurityEvent` reason when an agent handler is configured (defaults to `"threshold_exceeded"`)

**Example**:

```python
await ip_ban_manager.ban_ip("192.168.1.1", 3600)  # Ban for 1 hour
```

is_ip_banned
------------

Check if an IP address is currently banned.

```python
async def is_ip_banned(ip: str) -> bool
```

**Parameters**:

- `ip`: The IP address to check

**Returns**:

- `bool`: True if the IP is banned, False otherwise

**Example**:

```python
is_banned = await ip_ban_manager.is_ip_banned("192.168.1.1")
```

reset
-----

Reset all banned IPs.

```python
async def reset() -> None
```

**Example**:

```python
await ip_ban_manager.reset()
```

___

Ban Events
----------

When telemetry is enabled (the Guard agent through `enable_agent`, or `enable_otel` / `enable_logfire`), `ban_ip` emits an `ip_banned` `SecurityEvent` for a single IP and `unban_ip` emits an `ip_unbanned` one. The ban event carries the IP in `ip_address`, the `reason` argument in `reason` (default `threshold_exceeded`) and `metadata={"duration": <seconds>}`. The unban event always carries the reason `dynamic_rule_whitelist` and `metadata={"action": "unban"}`. CIDR bans and bans refused by the self-DoS guard (loopback and `trusted_proxies` addresses) emit no event.

Both events go through the composite telemetry handler, so they reach every enabled exporter and can be muted with `muted_event_types={"ip_banned"}`. Use the `reason` argument to distinguish manual bans from threshold-driven ones, and the `SecurityConfig.on_block` callback to react to every blocked request.

___

Usage with SecurityMiddleware
-----------------------------

The `IPBanManager` is automatically integrated when you use the `SecurityMiddleware`:

```python
from fastapi import FastAPI
from guard.middleware import SecurityMiddleware
from guard import SecurityConfig

app = FastAPI()

config = SecurityConfig(
    auto_ban_threshold=5,  # Ban after 5 suspicious requests
    auto_ban_duration=3600,  # Ban for 1 hour
)

app.add_middleware(SecurityMiddleware, config=config)
```

Suspicious requests are counted per IP and per detection category; failed authentication does not count toward the threshold. Set `enable_rate_limit_auto_ban=True` to count rate-limit violations toward the same threshold, and `threat_ban_config` to give individual categories their own `threshold`/`duration`. See [IP Banning](../tutorial/ip-management/banning.md) for the full behavior.

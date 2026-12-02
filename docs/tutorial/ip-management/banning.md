---

title: IP Banning - FastAPI Guard
description: Implement automatic and manual IP banning in FastAPI applications using FastAPI Guard's IPBanManager
keywords: ip banning, ip blocking, security middleware, fastapi security
---

IP Banning
==========

FastAPI Guard provides powerful IP banning capabilities through the `IPBanManager`.

___

Automatic IP Banning
---------------------

Configure automatic IP banning based on suspicious activity:

```python
config = SecurityConfig(
    auto_ban_threshold=5,  # Ban after 5 suspicious requests
    auto_ban_duration=3600,  # Ban duration in seconds (1 hour)
)
```

Auto-banning requires `enable_ip_banning=True` (the default) and is never applied in
`passive_mode=True`, which logs and reports detections without calling `ban_ip`.

___

What Counts Toward an Auto-Ban
------------------------------

The ban engine tracks a per-IP, per-category counter of suspicious events.
Penetration-detection categories (`sqli`, `xss`, `cmd_injection`, `ssrf`, and the
others listed under `enabled_detection_categories`) each increment their own entry.
Failed authentication is **not** counted: a rejected `@guard_deco.require_auth(...)`
credentials check does not increment any category and cannot trip an auto-ban on its
own.

Once an event is recorded, the count is evaluated in this order:

1. **Per-category ban** — if the IP's count for the triggering category has reached
   that category's threshold, the IP is banned for that category's duration. The audit
   log reason is `penetration_attempt:<category>`, for example `penetration_attempt:sqli`.
2. **Flat-threshold fallback** — if no per-category ban fired, the totals across all
   categories are summed, and the IP is banned for `auto_ban_duration` seconds once the
   sum reaches `auto_ban_threshold`. The audit log reason is `penetration_attempt`.

If neither threshold is met, the request is still rejected, but the IP is not banned.

Per-category thresholds and durations are set with `threat_ban_config`, keyed by
detection category; any category not listed falls through to the flat
`auto_ban_threshold` / `auto_ban_duration` policy. Unknown keys raise a validation error
at construction.

```python
config = SecurityConfig(
    auto_ban_threshold=10,
    auto_ban_duration=3600,
    threat_ban_config={
        "sqli": ThreatBanConfig(threshold=1, duration=604800),  # week-long on first hit
        "xss": ThreatBanConfig(threshold=3, duration=86400),  # one day on the third hit
    },
)
```

All auto-ban state lives in `suspicious_request_counts`, which is in-memory and
per-process. Without Redis, each worker keeps its own counts, so a threshold reached on
one worker is not shared with the others.

___

Counting Rate-Limit Violations Toward an Auto-Ban
-------------------------------------------------

By default, a rate-limit violation is rejected but does not contribute to an auto-ban.
Set `enable_rate_limit_auto_ban=True` (default `False`) to feed active-mode
(non-passive) rate-limit violations into the same ban engine used for penetration
detection. Each violation increments the `rate_limit` category of the counter and runs
the same threshold logic: `threat_ban_config["rate_limit"]` first if present, otherwise
the flat `auto_ban_threshold` / `auto_ban_duration` fallback. The ban is recorded with
reason `"rate_limit_exceeded"`, so it stays separable from penetration-driven bans in
telemetry and audit logs. `enable_ip_banning` must also be `True` for the ban to apply,
and passive mode never feeds the counter.

```python
config = SecurityConfig(
    # Requires enable_ip_banning=True (default)
    enable_rate_limit_auto_ban=True,
    auto_ban_threshold=10,
    auto_ban_duration=3600,
    threat_ban_config={
        "rate_limit": ThreatBanConfig(threshold=5, duration=1800),
    },
)
```

Per-path rate limits are configured with `endpoint_rate_limits`; see
[Rate Limiting](rate-limiter.md#per-endpoint-rate-limits) for the shape, and note that
every endpoint override still counts a violation as one `rate_limit` event.

___

Persisting and Observing Bans
-----------------------------

Bans are held in the `IPBanManager` and shared across instances when Redis is enabled,
so they survive a restart only when Redis is configured. To persist a ban in an external
store or alert on it, hook into the ban events the manager emits when an
`agent_handler` is configured. `IPBanManager.ban_ip` sends an `ip_banned` event carrying
the IP, the duration in `metadata`, and the reason; unbanning sends `ip_unbanned`. Both
flow through the same telemetry pipeline described in
[Telemetry](../configuration/telemetry.md) and can be muted with `muted_event_types`.

```python
config = SecurityConfig(
    enable_agent=True,
    agent_api_key="your-api-key",
)
```

For a callback fired on every block decision (including ban-enforcement blocks), set
`on_block`. It receives the request and a payload dict with `check_name`, `reason`,
`trigger_info`, `client_ip`, `path`, `method`, and `status_code`, and is invoked once
per blocked request in active mode (in passive mode it fires at flag time with
`status_code=None`). It is not fired for `custom_request`/`custom_validators` checks or
the HTTPS redirect.

```python
async def on_block(request, payload):
    # payload["client_ip"], payload["reason"], payload["status_code"], ...
    ...


config = SecurityConfig(on_block=on_block)
```

`ban_ip` itself accepts a `reason` argument and reports it as the event reason, so
manual bans are distinguishable from threshold-driven ones:

```python
await ip_ban_manager.ban_ip("192.168.1.1", 3600, reason="manual_review")
```

___

Manual IP Banning
------------------

You can also manually ban IPs using the `IPBanManager`:

```python
from guard import ip_ban_manager


@app.post("/admin/ban/{ip}")
async def ban_ip(ip: str, duration: int = 3600):
    await ip_ban_manager.ban_ip(ip, duration)
    return {"message": f"IP {ip} banned for {duration} seconds"}
```

___

Checking Ban Status
-------------------

Check if an IP is currently banned:

```python
@app.get("/admin/check/{ip}")
async def check_ban(ip: str):
    is_banned = await ip_ban_manager.is_ip_banned(ip)
    return {"ip": ip, "banned": is_banned}
```

___

Reset All Bans
--------------

Clear all active IP bans:

```python
@app.post("/admin/reset")
async def reset_bans():
    await ip_ban_manager.reset()
    return {"message": "All IP bans cleared"}
```

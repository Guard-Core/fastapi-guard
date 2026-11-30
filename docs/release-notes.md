---

title: Release Notes - FastAPI Guard
description: Release notes for FastAPI Guard, detailing new features, improvements, and bug fixes
keywords: release notes, fastapi guard, security middleware, api security
---

Release Notes
=============

___

Unreleased
----------

- **Fixed** - **The agent stop is bounded by the engine, each handler by its own timeout, and a stop cut at its bound is not run again (release note, behavior change).** The middleware wrapped the engine's stop in its own copy of guard-agent's default timeout and, when that timeout ran out, cancelled the stop before the engine had marked the agent stopped, so the `lifespan.shutdown.complete` step stopped it a second time (about 12 seconds in all). The engine now bounds each handler's stop by its own `stop_timeout` (by `agent_stop_timeout` for a handler that carries none) plus one second, and marks the agent stopped before it waits, so the stop runs once and a handler that never returns does not hold up the one after it. The middleware still logs the overrun, once, from its own logger. `AGENT_STOP_MARGIN_SECONDS` stays and is the engine's margin. This needs the guard-core release that carries the bound.

- **Fixed** - **The telemetry page names the shutdown path that exists.** It said the middleware installs and tears down the telemetry pipeline automatically. It now says that `guard_lifespan` or `make_lifespan` stops the agent when the app's lifespan ends, that an app without one stops it at `lifespan.shutdown.complete`, and that a server run with the lifespan protocol off stops nothing. A test fails when the page names a shutdown method or function the package does not define.

- **Fixed** - **The agent is stopped by the last app that holds it, not by the last app of the config (release note, behavior change).** Apps on one config with different decorators each have their own warm state and agent, and only the last app to end stopped its own: the first app's agent was never stopped, so what it buffered was recovered after 30 seconds with Redis and lost without. Two apps on one config without `guard_lifespan` stopped the agent at the first app's `lifespan.shutdown.complete`, while the second still ran. Each app now holds the warm state it uses from its start to its stop, and the agent of a warm state is stopped when the last app holding it ends, never while another running app holds it or one that shares its agent handler. The count per config stays for the Redis connection and `release_app`.

- **Fixed** - **The guard agent is stopped when the app shuts down, so what it buffered is sent (release note, behavior change).** The middleware started the agent but never stopped it on an ASGI server: the events and metrics it still held at shutdown were never flushed, `agent_stop_timeout` never acted and the agent's liveness key was left in Redis until its TTL ran out (without Redis the buffered events were lost). With `guard_lifespan` or `make_lifespan`, the last app using a warm state now stops its agent first, before the Redis connection and the app are released, and a stop that raises still releases both. Without them, both middleware classes stop the agent when the app sends `lifespan.shutdown.complete`, unless another running app still holds the same warm state. The agent is stopped once, and the shutdown waits for `agent_stop_timeout` (5 seconds when unset) plus one second at most, then logs a warning and goes on. A server run with the lifespan protocol off (`uvicorn --lifespan off`) never tells the app it is stopping, so the agent is not stopped there: the events it held stay in Redis for the next start when Redis is enabled, and are lost otherwise.

- **Changed** - **The route walk and the initialization steps moved out of `guard/middleware.py` (release note, behavior change).** `SecurityMiddleware` keeps every public method and a request runs the same code. These private names are no longer attributes of `guard.middleware`, so code that patched or imported one of them there must use the new module: `_FULL`, `_FULL_OR_PARTIAL`, `_MOUNT_TEMPLATE`, `_ROUTE_TEMPLATE`, `_OWNED_ROUTES`, `_ROUTE_MATCH_CACHE_SIZE`, `_ROUTE_MATCH_KEY_MAX_LENGTH`, `_ROUTE_MATCH_FAILURE_SAMPLE_WINDOW_SECONDS`, `_RouteMatch`, `_bounded_key_part`, `_path_params`, `_route_id_of`, `_router_route_prefixes`, `_static_file_is_served`, `_sample_route_match_failure_line`, `_route_match_failure_lock` and `_route_match_failure_samples` now live in `guard/_route_resolution.py`. The route walk methods (`_resolve_route`, `_resolve_route_match`, `_walk_route_match`, `_match_router`, `_match_route`, `_matching_routes`, `_populate_guard_state` and the rest of that group) are defined there on a base class of `SecurityMiddleware`, so they are found on the class as before but a patch on the module's own namespace no longer reaches them. The steps that build the engine collaborators, the event contexts and the pipeline, adopt a warm state and register it are functions in `guard/_initialization.py` that the `SecurityMiddleware` methods of the same names call. The names the module imported only for that code (`BehavioralContext`, `BypassContext`, `ResponseContext`, `RoutingContext`, `SecurityCheckPipeline`, `ValidationContext`, `Match`, `Mount`, `Host`, `StaticFiles`, `get_route_path`, `owns_its_routes`, `route_gate_host`, `route_table_revision`, `template_route_prefix`, `weakref`, `stat`) are no longer attributes of it either. The sample-window constant `_ROUTE_MATCH_FAILURE_SAMPLE_WINDOW_SECONDS` sits with them in `guard/_route_resolution.py`. Typing re-exports the module carried only for annotations (`Iterable`, `Iterator` and their stdlib neighbours) are excluded from these names by a pinned rule: a typing re-export is not a helper a caller patches, and the moved-helpers test pins the exclusion against the full namespace diff of the release's base.

- **Fixed** - **Every websocket handshake runs through the engine's IP and rate limit checks (release note, behavior change).** An endpoint without a route rule kept the adapter's own ban, allow-list and rate-limit calls while one with a rule ran `IpSecurityCheck` and `RateLimitCheck`, so the two kinds of endpoint decided differently. Both now run the engine's checks, the ones the HTTP pipeline runs: a refused handshake calls `on_block` outside passive mode, a Redis outage is reported and answered by the engine's own rules (`redis_fail_open`, `passive_mode`, `fail_secure`), a Redis outage under `fail_secure` closes with 1013 "Security check failed", and an `endpoint_rate_limits` key for the websocket path now limits the handshake. An endpoint that declares no limit of its own still counts the global limit in the handshake's own bucket, apart from the HTTP requests of the same IP, and an endpoint that declares one counts every tier in the HTTP buckets. The handshake's checks are built once and reused, so the handshake costs fewer executed opcodes and C calls than before.

- **Fixed** - **A route list changed in place is noticed (release note, behavior change).** The route cache and the startup report of a `detection_exclusion(path_params=...)` name watched each route list's identity and length, so a swap of one route for another (`app.router.routes[i] = route`), a reorder (`sort`, `reverse`) or a slice assignment of the same length went unseen: the cache served the old match and a new problem was never reported. On the first walk of the table the guard now swaps the `routes` list of the app's router, of each mounted or hosted sub-app's router and of each included router for a `list` subclass that notes every in-place change (`__setitem__` including slices, `__delitem__`, `+=`, `append`, `insert`, `extend`, `pop`, `remove`, `clear`, `sort`, `reverse`); one integer is read per request, and a router mounted or included later is swapped when the change it brings is noticed. Assigning a new list to `routes` is still noticed by identity, `isinstance(routes, list)` still holds, and a list type of your own is left as it is. A reference you kept to the old list before the first request is not tracked, and the problems of an included router come from FastAPI's own cache, which an in-place swap does not refresh.

- **Fixed (docs)** - **The changelog and the release notes hold the same text, and a test keeps them so.** `docs/release-notes.md` carried the v8.0.1 section as its own while the changelog ran it into v8.0.2, one unreleased entry (the startup report of a `detection_exclusion(path_params=...)` name its route lacks) was missing from the release notes, and four older sections (v7.3.0, v7.1.0, v4.0.2 and v3.0.0) were worded differently in the two files. The sections now match, taking the changelog's wording, and `tests/test_release_notes_parity.py` fails when a version section differs or when a released section is marked unreleased. Ten release dates (v8.0.1, v7.7.0, v7.5.0, v6.0.0, v5.1.1, v4.4.0, v4.2.1, v3.0.2, v2.1.3 and v2.1.2) were the day before the release or earlier and now carry the day of the GitHub release.

- **Fixed** - **The websocket handshake applies the endpoint's own IP and rate limit rules (release note, behavior change).** A decorator on a `@app.websocket` endpoint was silently skipped for the ban, IP-list and rate-limit steps: `require_ip(whitelist=...)` and `require_ip(blacklist=...)` did not refuse or admit anyone, `block_countries` and `allow_countries` did not apply, `bypass(["ip"])` and `bypass(["rate_limit"])` did not bypass, and `rate_limit(...)` and `geo_rate_limit(...)` did not limit. An endpoint that declares IP rules now gets guard-core's `IpSecurityCheck`, the check the HTTP pipeline runs, so its lists and country rules apply with the global ones, and a banned client is still closed as banned whatever the endpoint declares. An endpoint that declares its own rate limit now gets `RateLimitCheck`, which counts the route's tier and the global one in the HTTP pipeline's buckets, where an endpoint without one keeps the isolated handshake bucket. `bypass(["rate_limit"])` skips the handshake limit. The user agent override of an endpoint already applied.

- **Fixed** - **A `client_ip` another middleware set on `request.state` no longer replaces the address the guard resolves (release note, behavior change).** The engine read `request.state.client_ip` first and trusted it, and Starlette's `request.state` is shared with every middleware, so a middleware in front of the guard that set `client_ip` (to a proxy-resolved address, or to anything) made the guard skip its own forwarded-header resolution and judge that address, for HTTP and for the WebSocket handshake. The engine now reads an object the guard owns: it holds only what the engine and the adapter set during the request, and each value is also set on `request.state`, so `request.state.client_ip` and the other documented attributes read as before. A value another middleware set under one of those names is never read as the guard's own, and the guard's own value replaces it on `request.state`.

- **Fixed** - **The lifespan, status and websocket helpers serve `PureASGISecurityMiddleware` apps as well as `SecurityMiddleware` apps (release note, behavior change).** They matched only `SecurityMiddleware`, so a pure-ASGI app skipped the Redis release and `release_app` at shutdown and `add_status_route` raised. They now find either class, and a lookup returns the instance the app built instead of constructing a second `SecurityMiddleware`. A constructor error in a middleware that is only found before the app starts is no longer swallowed: it is raised, as it would be when the app builds its stack.

- **Fixed** - **A route whose `matches()` raises is logged and the request is flagged unresolved (release note, behavior change).** The exception was swallowed, so the route's decorators silently stopped applying. The adapter now logs it with the traceback (once a minute per route class) and marks the request unresolved, so `route_resolution_strict=True` refuses it.

- **Changed** - **The per-request route match is cached, so a request no longer walks the whole route table.** The match is keyed on the method, path, root path and Host (text over 256 characters is keyed by its hash) in a 4096-entry LRU, and dropped as soon as the route table changes, including a route added later at the top level or under a `Mount`. On an app with 500 routes a request executes about 70,200 Python opcodes where it executed about 131,000, and calls `Route.matches` 504 times where it called it 1008 times.

- **Fixed** - **Guard's CORS headers replace the response's of the same name in all four places that add them (release note, behavior change).** The pure-ASGI middleware kept the application's own `Access-Control-*` header on a normal response and on a response it sent itself, while the classic middleware replaced it. One helper now applies the rule everywhere and merges `Vary` instead of replacing it.

- **Fixed** - **The websocket handshake runs the engine checks that apply to a socket (release note, behavior change).** It ran emergency mode, the ban, the IP rules, the user agent, the rate limit and detection. It now also runs HTTPS enforcement (`wss` counts as HTTPS), request logging, the cloud provider checks, the route rules of a decorated endpoint (required headers, authentication, referrer, custom validators, time window) and the custom request check, each refusing with its own close reason (`WS_CLOSE_REASONS` holds sixteen). `websocket.state.is_whitelisted` is now decided by membership of the whitelist: under `passive_mode` a client off the list used to be marked whitelisted and skip the rate limit and detection. `url_scheme` of the handshake request reads `http` and `https` where it read `ws` and `wss`.

- **Changed** - **The install hint for the agent is `pip install "fastapi-guard[agent]"` everywhere.** The README and the index page said `pip install guard-agent`.

- **Added** - **An "Upgrading to 5.0.0" page explains the route id error a test app raises with a `SecurityDecorator` of its own.** It quotes the `MisconfigurationError` message and the fix: build the test app the way production does, with the app's own decorator, and never switch `fail_on_misconfiguration` off for it.

- **Changed** - **The adapter imports guard-core internals only from `guard_core.adapter_support`.** It used to import the private `_misconfiguration`, `_misconfiguration_kinds`, `_utils` and `_config_capabilities` modules directly, so an engine refactor could break an installed adapter. The names are the same objects and nothing behaves differently; the module is part of guard-core's stable 5.x surface and a guard-core test pins its names.

- **Fixed** - **A decorator given to `set_decorator_handler` after construction now reaches the route resolver, the behavioral and response contexts, and the shared-state registration (release note, behavior change).** The setter stored the decorator on the middleware only, so the route resolver never saw it: with `add_middleware` and no `app.state.guard_decorator`, a route's `require_headers` was not enforced. Every way a decorator reaches the middleware (the setter, `app.state` on the first request, the lifespan warm) now goes through guard-core's `HandlerInitializer.adopt_decorator`, so a late decorator also gets the app's ban manager injected, its tracker connected to Redis on the next request, its geo handler built for route country rules, and its misconfigurations reported once. A raise in the adoption leaves the previous decorator bound everywhere. The lifespan warm no longer replaces a decorator set through the setter with an empty `app.state`.

- **Fixed** - **A mounted app whose guard middleware is a subclass of `SecurityMiddleware` or `PureASGISecurityMiddleware` is left to that middleware, and a wrapper chain that loops no longer hangs the owned-mount walk.**

- **Fixed** - **`guard.lifespan` asks guard-core whether Redis is connected on the running loop instead of reading a private client attribute.**

- **Fixed** - **A route decorated by a different `SecurityDecorator` is reported when the route table is walked, and a mounted app that runs its own guard middleware is left to it (release note, behavior change).** A route whose route id the middleware's decorator does not know was decorated by another `SecurityDecorator` instance, so none of its decorators applied, and the walk skipped it without a word. The lifespan warm and the walk on each route-table change now report it with guard-core's `route.unknown_to_decorator` kind: with `fail_on_misconfiguration=True` the boot stops and every request is refused with a fresh `MisconfigurationError` until the route uses the middleware's decorator, with it off one WARNING is logged per route. A decorator that was created and decorated nothing, and a route that uses the middleware's decorator, are not reported. A `Mount` or `Host` whose app runs its own guard middleware (added with `add_middleware`, given as the `Mount`'s middleware, or wrapped in `PureASGISecurityMiddleware`) is no longer walked, and the outer middleware no longer takes a route id from inside it, so the outer middleware neither warns about those routes nor refuses them (before, it logged a false warning and, with `fail_on_misconfiguration=True`, answered 500) and the inner middleware alone enforces them. A route limit inside such a mount answers its first 429 on the same request as before (the fourth, with `requests=3`). A `Mount` with no guard middleware of its own is still checked by the outer one.

- **Fixed** - **A route added after startup is checked when it is added, not when it is first requested (release note, behavior change).** The check of every `detection_exclusion(path_params=...)` declaration used to run at startup and at the first request, so a route added to the app, to an already included router, to a `Mount` or to a `Host` after that was only caught when someone requested it. The middleware now compares the route lists of the app and of every included router, mount and host with the ones it last checked, on each request, at the cost of the number of lists and not of routes, and walks the whole table again only when one changed. Without `fail_on_misconfiguration` each new problem is warned once; with it every request is refused with a fresh `MisconfigurationError` until the route is fixed, and one line is logged per change. The cache holds numbers and messages only, so a dropped app is still freed.

- **Added** - **A `detection_exclusion(path_params=...)` name its route does not have is reported at startup.** The warm on the lifespan startup walks `app.routes` (included routers and mounts with their prefixes) and reports each declared name that is missing from the route template, or has no literal segment before it, through guard-core's `report_misconfiguration`: a startup failure with `fail_on_misconfiguration=True`, a WARNING with it off. Under `--lifespan off` the first request logs the same problems once as WARNINGs and never raises.

- **Changed** - **`fail_on_misconfiguration` now governs the first-request report of a `detection_exclusion(path_params=...)` problem (release note, behavior change).** Without lifespan wiring the middleware used to log one WARNING at the first request whatever the flag said; with `fail_on_misconfiguration=True` the first request, and every request while the problem stands, now raises the engine's error (a `ValueError` listing every problem) and the request fails instead of being served with an exemption that exempts nothing or the whole path. With the flag off the first request logs one WARNING per problem, as before. Each problem carries a stable kind, `decorator.detection_exclusion.param_not_in_template` or `decorator.detection_exclusion.param_without_literal_segment`, from one guard-core helper that every adapter shares.

- **Added** - **The lifespan releases its app.** `guard_lifespan` and `make_lifespan` call guard-core's `release_app(config)` after the app's own shutdown, and drop the app's entry from the shared-state registry (`guard._middleware_state`). The module-level default managers go back to the next app at that moment, not whenever the cyclic garbage collector runs, so a process that builds and stops several apps (a test suite, a reload loop) no longer gets a binding that depends on collector timing, and 200 apps built, run through their lifespan and released leave no live `SecurityConfig` after a collect. `guard.release_app` is re-exported for a host that does not use these lifespans (`guard_startup`, a framework that owns the lifespan slot): call `release_app(config)` when that app stops. An app that is never released (a `TestClient` used without `with`, so the lifespan never runs, or a server started with `--lifespan off`) keeps the collector-timed handoff of guard-core 5.0.0: its managers are handed to the next app only once the collector frees it. Two running apps that share one `SecurityConfig` object are released together when either stops, so give each app its own config. A request that reaches a released app is still screened with the managers its pipeline captured at build time.

- **Changed** - **Both middleware classes initialize the engine on the ASGI lifespan startup.** `SecurityMiddleware` and `PureASGISecurityMiddleware` run the engine initialization when the app sends `lifespan.startup.complete`, after the app's own startup and before the server listens, so the Redis connection, the cloud-IP and geo fetches and the agent startup happen at boot instead of on the first request. There is no new field and no opt-out. A Redis error never fails startup (the log says what happens next: with `redis_fail_open=True` requests are served without Redis, with `redis_fail_open=False` they get 503), and a `fail_on_misconfiguration` error now stops the boot instead of failing the first request. An app that also wires `guard_lifespan`, `make_lifespan` or `guard_startup` initializes once. A server that sends no lifespan messages keeps the lazy first-request initialization.

- **Fixed** - **A failed startup warm no longer rebuilds the security pipeline on every later request.** With `redis_fail_open=False` and Redis down, each request retried `SecurityMiddleware.initialize()` and built the 15-check pipeline again before the engine answered 503. The pipeline is now built once across failed attempts; the retry still reaches Redis, so recovery is unchanged.

- **Fixed** - **The `guard-core` floor is `>=5.0.0,<6`.** This release's code uses engine names that guard-core 4.4.x does not have, so an environment that kept 4.4.x imported a broken package. Upgrading now installs guard-core 5.x and stops below the next major. An install that must stay on guard-core 4.x stays on the previous release of this package. The lock follows the floor once guard-core 5.0.0 is published.

- **Fixed** - **A copy of a config no longer carries the WebSocket detection middleware parked on the original.** `guard.websocket` registers its parked attribute with guard-core's `register_per_app_record`, so `model_copy`, `copy.copy`, `deepcopy`, pickle and `copy.replace` give a clone with no middleware, and the clone builds its own. This needs a guard-core that has `guard_core.adapter_support`.

- **Fixed** - **An app that is built and dropped no longer keeps its `SecurityConfig` and middleware state alive.** The shared-state registry in `guard._middleware_state` was one module-level dict keyed on `id(config)` and `id(decorator)`, and nothing but a test helper ever removed an entry, so every app built in a process left its config, pipeline and checks alive for the whole process (live `SecurityConfig` objects after 10, 50 and 200 apps: 10, 50, 200). A warm state now lives on the app that registered it, so it dies with the app (a lifespan shutdown still leaves it in place, as before); the middleware Starlette rebuilds, the lifespan path and the WebSocket path still find the same state. An entry also holds its config and decorator, so a freed object's id cannot be matched by a new one. The WebSocket handshake's per-config detection middleware, which a module dict keyed on `id(config)` kept for the life of the process, is now parked on its config, so it dies with the config and one config still reuses one. `get_state`, `register_state` and `clear_state_registry` keep their old calls and gain an optional `owner` argument; a call without one behaves as before. The same probe now reports 2, 2, 2: the two configs guard-core itself keeps, one in `SusPatternsManager` and one in `ip_ban_manager` (a third, in guard-core's ban-threshold report, shows up depending on what ran last).

- **Fixed** - **The recorded route template of a route inside a `Mount` is the whole declared path.** `route.path` of a mounted route is relative to the mount, so a `detection_exclusion(path_params=...)` on it never matched. The template now joins each matched Mount's own path template and the route's, and carries the FastAPI `include_router` prefix the route object itself lacks. It never uses `root_path`, which holds the end user's value and the proxy prefix.

- **Fixed** - **Every shipped dependency declares a lower bound with no known advisory.** The declared floors are now `fastapi>=0.133.0` (was `>=0.109.0`; the lowest FastAPI whose requirements admit an advisory-free Starlette), `starlette>=1.3.1` (was `>=0.35.0`; the first release with no advisory), `uvicorn>=0.30.0` and the `agent` extra's `guard-agent>=3.2.4` (none had a lower bound). This narrows the supported range on purpose: an install on FastAPI older than 0.133.0 or Starlette older than 1.3.1 carries open advisories and must move up. `test_resolve_route_matches_mount_inside_prefixed_included_router` now asserts that the route resolver agrees with FastAPI's own routing on every supported version (FastAPI 0.133.0 to 0.136.3 answer 404 for a mount inside a prefixed included router and the resolver finds no route, 0.137.0 answers 200 and the resolver finds the mount's route). The suite passes with every direct dependency at its floor (FastAPI 0.133.0, Starlette 1.3.1, anyio 4.14.2, the last release before 4.15.0 turns `anyio.abc.BlockingPortal` into a deprecated alias that Starlette's test client touches) on Python 3.10 and 3.11, and the CVE gate scans these floors with no open advisory.

- **Fixed** - **Dependency floors and lock moved past every known advisory.** The declared floors are now `starlette>=1.3.1` (was `>=0.35.0`) and `fastapi>=0.133.0` (was `>=0.109.0`), the first releases with no advisory against them; an app pinned below them must move up to install this version. The lock moves `certifi` to 2026.10.18, `joserfc` to 1.7.6 and `nltk` to 3.10.4. A new CVE gate (`cve-scan.yml`, run on every pull request, push, daily and before a release) fails on any open advisory in the lock, in the declared dependency floors and in the published image, and every workflow action and tool install is pinned to a commit or version.

- **Fixed** - **A scan that only waited for a regex worker answers 503 with `Retry-After`, not 400.** With 64 uploads in flight on Flask and Django, guard-core 5.0.0 refused 1 to 4 of 64 benign 1 MiB uploads: a scan that got no regex worker within `detection_compiler_timeout` answered `400 Request body could not be read`, and a started scan that waited for the GIL past that time was refused as `400 Suspicious activity detected` with a strike. guard-core now runs its six windowed built-in rows on the request thread, judges a started custom scan by its worker's CPU, and answers a scan that got no worker in time with `503` and `Retry-After` set to `ceil(detection_compiler_timeout)`, no strike, and its own log line and event naming the wait and the surface. `custom_error_responses[503]` replaces the message, a real body read failure keeps its `400`, and `fail_secure=False` and passive mode pass with the event. `fastapi-guard` carries a test that holds the regex pool busy and checks the `503`, the `Retry-After` header and the custom message.

- **Fixed** - **`api/security-middleware.md` states what the code measures instead of '< 200 LOC' and '2-3x faster feature additions (projected)'.** Of the 69 modules under `guard_core/core/`, 51 are 200 lines or shorter and 18 are longer (the largest is 798 lines), and the 18 checks written so far take 35 to 512 lines each. The page now names the command that counts the lines, and it no longer states a speed-up that no measurement backs.

- **Fixed** - **The detection engine pages state numbers measured on guard-core 5.0.0, each with the command that reproduces it.** The 'Latency Impact' and 'Memory Usage' sections of `architecture.md` and the benchmark section and checklist of `performance-tuning.md` carry CPU time per call (interleaved with an A/A arm) and Python heap and RSS per step in place of the old estimates (`< 1ms` preprocessing, `1-5ms` semantic analysis, `5-20ms` total detection, `~100KB`, `~1MB` and `~2-5MB`), measured with `python -m perf_gate.detection_components` from a guard-core checkout. The measurements corrected three remarks: capture groups cost nothing measurable on the example pattern, a higher `detection_semantic_threshold` does not make detection faster (the CPU is the same at 0.6, 0.7 and 0.8), and `detection_max_content_length=2000` cuts the CPU of a 10,000-character value by 23%. The checklist lists the pattern validation cache hit rate, which guard-core 5.0.0 reports through `get_cache_stats()`: 0.0 at the first boot and 1.0 at the second for 20 custom patterns.

- **Fixed** - **Every shipped Markdown example and stated default matches the 5.0.0 API, and a test keeps it true.** `tests/test_markdown_python_blocks.py` parses every Python block of the README, `docs/`, the examples and the packaged skill files, runs the blocks of each file one after another in a sandbox with no network, and checks every Guard import, call, keyword and attribute against the installed guard-core 5.0.0 objects. It also compares every default and range a table or bullet states with `SecurityConfig`, checks the documented signature listings, and checks the telemetry mute values against the engine. It failed on the old pages, and the pages now show what 5.0.0 accepts: `SecurityConfig` keywords that do not exist (`db_path`, `redis_host`, `redis_port`, `redis_db`, `redis_pool_size`, `redis_ttl`, `log_level`, `use_redis`), `@guard_deco.ip.whitelist` (the decorator is `require_ip`), `redis_handler.get` (the key is read with `get_key("patterns", "custom_list")`), and `SecurityMiddleware` shown as `...` where the example reads `agent_stats`; country decorators and return monitors shown without the geo source and the response body scanning 5.0.0 requires, `block_user_agents` patterns such as `.*bot.*` that the ReDoS validator refuses, custom patterns that `add_pattern` rejects, `blocked_countries` set together with `whitelist_countries`, `Cloudflare` as a cloud provider, custom GeoIP handler listings that left out members, `avg_execution_time` where the pages said `average_time`, the detection engine component pages (module paths, constructors, methods and result shapes), the check order (up to 18 checks), the telemetry mute values, and stale defaults (`rate_limit` 120, `enable_redis` off unless a Redis field is set, `redis_prefix` `guard_core:`, `Cross-Origin-Resource-Policy` `same-site`, no `Cross-Origin-Embedder-Policy`). The packaged skill file no longer says it is current for an older release, that `enable_redis` defaults to `True`, or that the default limit is 10 requests per 60 seconds.

- **Fixed** - **The packaged agent skill files show code that runs.** The skill file and its references called `@guard.rate_limit(max_requests=..., window_seconds=...)` (the arguments are `requests` and `window`), built `BehaviorRule(action=..., reason=...)` (the class has no `reason`, and `global_behavior_rules` takes plain mappings), set `whitelist_countries` and `blocked_countries` together (the second is ignored) and set country rules with no `geo_ip_handler` (the config refuses to build). Each example now runs, and the behavior rule reference lists the real fields. A new test runs every Python block of the packaged skill files, so a wrong API fails the suite.

- **Fixed** - **`make_lifespan` passes through the state the wrapped lifespan yields.** `async with existing_lifespan(app) as state: yield state`, so Starlette lifespan state reaches `request.state`. A lifespan that yields nothing still works.

- **Fixed** - **`guard_lifespan` and `make_lifespan` release the app's Redis hold on exit.** The engine closes the shared connection when the last app on that Redis URL releases it, never while another app still holds it.

- **Breaking changes** - **A country rule or geo rate limit with no geo source now raises when the route is declared.** `@block_countries`, `@allow_countries` and `@geo_rate_limit` raise `ValueError` at import when the decorator's config has neither `geo_ip_handler` nor `ipinfo_token`, or has `ipinfo_token` without the `maxminddb` package and `aiohttp`, as long as `fail_on_misconfiguration` is `True` (the 5.0.0 engine default). Before, the app imported fine and the first request (or the lifespan hook, when wired) raised. `fail_on_misconfiguration=False` keeps starting and logs the warning once at initialization. A decorator built from a config without a geo source and paired with a middleware config that has `ipinfo_token` now raises at import: give the decorator's config the token. Needs the guard-core release that carries the declaration check.

- **Fixed** - **Country rules need no global rule.** The middleware and the WebSocket handshake check keep `config.geo_ip_handler` whenever one is configured and read back the handler the engine built from `ipinfo_token` for a route-level `block_countries`, `allow_countries` or `geo_rate_limit`, so those rules work without a global country rule. The examples no longer carry a placeholder `blocked_countries`.

- **Breaking changes** - **The base install no longer carries `redis`, `maxminddb`, `aiohttp` or `requests`.** They follow guard-core 5.0.0, whose base install is `cachetools`, `pydantic` and `typing-extensions`. `fastapi-guard` gains three extras that forward to guard-core's: `fastapi-guard[redis]` (the Redis client, needed when Redis is on), `fastapi-guard[geo]` (`maxminddb` and the downloader of the built-in GeoIP manager, needed for country rules) and `fastapi-guard[cloud]` (`aiohttp` and `requests`, needed for cloud-provider blocking). A config that needs a package you did not install is refused when `SecurityConfig` is built, with a message that names the adapter's extra, and the Redis, cloud, geo and rate-limit names the package re-exports load lazily, so the import works without them. Add the extra your config uses, for example `pip install "fastapi-guard[redis,geo]"`.

- **Added** - **The route gate: the adapter records the matched route template and answers `static_file_exists`.** `_populate_guard_state` records the matched route's template (`route.path`) as `request.state.guard_route_template` next to `guard_route_unresolved`, which guard-core's route gate reads: a script path such as `/shop/cart.php` is clean only when the template literally contains its extension, and a catch-all such as `/files/{name:path}` does not. A `.ts` or `.map` path under a `Mount` whose app is `StaticFiles` is clean when `StaticFiles.lookup_path` finds a regular file for it (looked up in a worker thread and never cached); a missing file, a traversal and a null byte keep the path flagged as in 8.1.2. The adapter also lists its static route prefixes (`static_route_prefixes()`, Mounts included) so guard-core can warn once about an `exclude_paths` entry that matches no route.

- **Changed (behavior)** - **`endpoint_rate_limits` keys follow the Starlette router.** Each key is resolved through the app's own routes at startup and when a dynamic rule is applied, so a key counts the requests that reach the same handler with the same path parameters (a concrete-id key stays per resource), and a key that matches no route falls back to a normalized match (`//` collapsed, dot segments resolved, one trailing slash stripped, case kept). Two paths stacked on one handler share one budget (`@app.get("/login")` and `@app.get("/signin")` on one function count against one limit, so a stacked path cannot get a fresh budget), and a generic handler stacked on many paths shares one too, so give each limited path its own handler.

- **Added** - **Request bodies are read with an idle deadline.** `StarletteGuardRequest.read_body_prefix_until_idle(max_bytes, idle_timeout)` reads the ASGI messages like `read_body_prefix` and waits for each one for at most `body_read_timeout` seconds. A message that has not arrived stays in flight and is handed to the app's next `receive()`, so a stalled read loses no byte and the deadline restarts with every chunk. A client that sends headers and no body now gets `408` under `fail_secure` (a log line and a `suspicious_request` event, no strike), and a slow client that keeps sending is not cut off. `read_body_prefix` keeps its behavior.

- **Changed (behavior)** - **Throttle rules answer `429`, route and global, unrouted paths included.** The adapter called `process_usage_rules` as a bare statement and dropped the refusal it returned, so a usage `throttle` rule recorded its trips and never refused. It now answers the engine's `429 Too many requests` with `Retry-After` for route and global throttle rules on routed and unrouted paths, and passes itself to the behavioral processor so `correlate_with_detection` sees the detection hits. guard-core 5.0.0 also enforces the rules in its own pipeline and each request records its hit once, so the adapter's call and the engine's never count a request twice. If your clients began to receive `429` after the upgrade, a throttle rule you configured is now doing what it says: raise its threshold or window.

- **Changed (behavior)** - **`security_headers` settings are applied by guard-core's `apply_security_headers_settings`, and the startup call of the global manager no longer overrides other apps.** The adapter's own reader is gone: a partial block merges over the engine defaults (a block that leaves `xss_protection` out sends `X-XSS-Protection: 0`, where the adapter's reader sent `1; mode=block`), and `hsts: None` configures the manager instead of raising. The middleware's own call to the global `security_headers_manager.configure(...)` passes `override_apps=False`, so it fills the manager's own state as before and no longer sets the cross-app override to this app's config: two apps with different CSPs each keep their own. A call you make yourself with `override_apps=True` still reaches every guarded app, and one without it reaches none.

- **Fixed** - **`PureASGISecurityMiddleware` keeps every response header, merges `Vary` and runs the return and global rules.** The response headers are kept as a list of pairs, so two `Set-Cookie` or two `Link` headers both survive and nothing the app sent is reordered. A default security header is appended only when the app set no header of that name (any case), an operator-configured value replaces the app's when the engine reports it as forced, and appended names are lowercase. `Origin` is merged into the response's own `Vary` on both middlewares instead of replacing it. A `bypass(["all"])` response of the inline downstream carries the security headers, and route and global behavior return rules now run in `PureASGISecurityMiddleware`. The strict-mode `405` carries `Allow` (RFC 9110 section 15.5.6), built from the routes Starlette matches in full or in part, on the classic and the pure-ASGI middleware.

- **Changed (behavior)** - **The WebSocket handshake gets the same checks as HTTP.** `guard_websocket` and `make_guard_websocket` initialize Redis on the first handshake, run guard-core's `EmergencyModeCheck` (so `emergency_exempt_paths` and the `exclude_paths` coverage apply) and `UserAgentCheck`, honour `passive_mode` (each denial logs the `[PASSIVE MODE]` line, fires `on_block` and accepts), and use the Redis handler of the app's own config. 8.1.2 never applied emergency mode or `blocked_user_agents` to a handshake and never read `passive_mode`, so a blacklisted client was refused where HTTP only logs. With `whitelist_access_only` on (the 5.0.0 engine default) the WebSocket rate limit and detection apply to a whitelisted client, where 8.1.2 skipped them whenever a whitelist existed. Two close reasons are added: `1013` Service temporarily unavailable (a Redis outage the engine answered with `503`) and `1008` User agent not allowed. Under `passive_mode` a Redis outage at initialization admits the handshake and the WebSocket Redis wrapper logs and admits instead of closing `1013`.

- **Changed (behavior)** - **`passive_mode` admits a request when Redis is down at initialization.** A `GuardRedisError` from the first initialization answered `503`. Under `passive_mode` it now passes the request through unguarded with a sampled log line. Without `passive_mode` the answer stays `503` with `Retry-After`.

- **Fixed** - **The lifespan-warmed middleware knows its routing app.** `guard.lifespan` warms a middleware built from the app's `user_middleware` entry and the pipeline keeps that instance, whose routing app was never set, so under the lifespan `static_file_exists`, `allowed_methods`, `resolve_route` and `static_route_prefixes` found no routes: a `.map` file served from a static mount was flagged and a wrong method answered `405` with no `Allow`. The warmed middleware now gets its routing app, so the static bypass, the `405` `Allow` and the route-prefix lookups work with the lifespan wired.

- **Fixed** - **A ban made inside a view goes through its own app.** The adapter holds the app's scope across the route handler and releases it when the request ends, so a ban, an event or a Redis write made from a handler of one app goes through that app's own handlers, trusted proxies and Redis prefix when two apps share a process.

- **Fixed** - **`agent_stats` answers with the agent on.** Once the engine swapped in its `CompositeAgentHandler`, `agent_stats` raised `AttributeError` because the composite had no `get_stats`. The adapter now calls `get_stats` on the handler without a cast, and guard-core returns the stats of the handlers that have one.

- **Added** - **The response wrapper declares `body_is_materialized`.** A Starlette `Response` keeps its body on the instance and `FileResponse` and `StreamingResponse` do not, so the engine hands a body-reading `custom_response_modifier` the real response for the first and takes its bounded path for the others. A declared `Content-Length` within the cap is read to its end in the response tee, any other stream still stops at the first chunk, and every byte still reaches the client.

- **Changed** - **The adapter has no `cast` and no explicit `Any`, and `RedisHandlerBase` is re-exported lazily.** Response headers are typed as guard-core's `GuardResponseHeaders`, the middleware state slots and the route walk carry real types, the agent is built with the async `GuardAgentHandler`, and `mypy` runs with `disallow_any_explicit` on `guard.*` behind a ratchet (`tests/test_any_ratchet.py`). Code that read the old annotations under `mypy` sees the narrower types. `guard.RedisHandlerBase` loads lazily like the other guard-core names.

- **Added** - **Python 3.15 is supported.** `requires-python` is now `>=3.10,<3.16` and 3.15 joins the test matrix as a required version.

- **Fixed** - **`PureASGISecurityMiddleware` honours `passive_mode` when Redis is down at initialization.** It answered `503` with `Retry-After` while the classic middleware admits the request. Under `passive_mode` it now passes the request to the application unguarded with the same sampled log line, and without `passive_mode` the answer stays `503`.

- **Fixed** - **`PureASGISecurityMiddleware` no longer loses a body chunk after a stalled read.** With `fail_secure=False` a client that stalled past `body_read_timeout` made guard abandon its in-flight `receive()`; the chunk that arrived afterwards was dropped and the application failed with `ClientDisconnect`. The replay now waits for the abandoned read and hands its message to the application, as the classic middleware does.

- **Fixed** - **`PureASGISecurityMiddleware` applies the runtime CORS override.** A `configure(enable_cors=True, override_apps=True)` override reached the classic middleware's responses and not the Pure ASGI middleware's, which only added the app's own `Access-Control-Allow-Origin`. It now adds the CORS headers of the headers manager (the override and the app's own settings), and an `Access-Control-*` header the application set still wins.

- **Fixed** - **`PureASGISecurityMiddleware` serves a response start without `headers`.** ASGI makes `headers` optional on `http.response.start`; a status-only application raised `KeyError`. The guard and CORS headers are now added to an empty list.

- **Fixed** - **The Pure ASGI middleware gives the security headers manager the path without the root path.** It passed `request.url.path`, which carries the `root_path` prefix, where the classic middleware passes the route path; the "headers applied" agent event named the prefixed path. It now uses the route path.

- **Fixed** - **Routes under a Starlette `Host(...)` are visible to the route gate, and the Pure ASGI middleware holds the app scope for its preflight.** The helpers the engine asks about a path (`resolve_route`, `allowed_methods`, `static_file_exists`) matched against a request with no `Host`, so a `Host(...)` route was not found: its own `.map` and `.php` routes stayed flagged, a `405` had no `Allow`, endpoint identity was lost. They now match under the request's `Host`. The Pure ASGI middleware also runs the CORS preflight pipeline inside the app's scope, as the classic middleware does.

- **Fixed** - **A WebSocket handshake from a client with no IP address no longer lets a `ValueError` escape under `passive_mode`.** `guard_websocket` logged the refused IP and went on to the rate-limit check, which cannot key a host name such as `testclient`: `check_rate_limit_by_ip: invalid ip` escaped with no close reason. The rate-limit check is now skipped for an address that is not an IP; outside `passive_mode` the IP check still closes the handshake with `1008`.

- **Fixed** - **The advanced example's state-changing `/blocks` routes are restricted to localhost.** `POST /blocks/patterns` (adds and removes a detection pattern), `GET /blocks/behavior` and `GET /blocks/rate-limit` (write usage and rate-limit state against fixed shared addresses) were public, so a copied example inherited a public configuration mutator. They carry `@guard.require_ip(whitelist=["127.0.0.1"])` like the `/admin` routes.

- **Fixed** - **`PureASGISecurityMiddleware` applies `custom_response_modifier` on every route, as the classic middleware does.** The modifier ran only on bypassed routes; on the normal path it was ignored, and so were the response pass's other effects whenever a modifier was set. With a modifier the downstream response now goes through guard-core's response pass (security headers, CORS, metrics, behavior return rules and the modifier on a bounded view of the body) before it is sent, and a parity test pins the Pure and classic answers for the modifier, a usage throttle rule and a return-pattern rule.

- **Fixed** - **A WebSocket handshake from a client with no address at all is logged and admitted under `passive_mode`.** Under `fail_secure` it closed `1008` even in passive mode, where every other denial is only logged. It now goes through the same passive path as the other handshake denials (the log line and the `on_block` hook, then the handshake proceeds); outside `passive_mode` it still closes `1008`.

- **Fixed (docs)** - **The docs state how a dynamic rule combines with the config, and what `passive_mode` does for a client with no address.** A dynamic rule adds to your configuration and never wipes it: blocked countries, blocked cloud providers and blocked user agents are added to your static lists, `whitelist_countries` is replaced only when the rule's value is non-empty and valid, and `endpoint_rate_limits` merge per endpoint (the rule's value wins for the endpoints it names, your static limits stay for the rest). A request or WebSocket handshake from a client with no address is refused under `fail_secure` (the default) and logged and admitted under `passive_mode`; the pages that said it passes through or is refused regardless are corrected.

- **Fixed** - **A response a custom hook returns without a `Content-Type` is served as `text/plain; charset=utf-8`.** `unwrap_response` handed the framework default type (`text/html`, or a sniffed one) to a foreign `GuardResponse` that named none, so a `custom_request_check` response that echoes request text was a reflected XSS. The unwrapped response now carries `text/plain; charset=utf-8` when no header named `Content-Type` in any case is present; a `Content-Type` the hook sets, in any case, is kept as it is. Behavior change for a hook that returned HTML or JSON without naming the type: it now has to set `Content-Type` itself.

___

v8.1.2 (2026-10-17)
-------------------

The bypass streaming release: `PureASGISecurityMiddleware` streams `bypass(["all"])` routes instead of buffering them (v8.1.2)
-----------------------------------------------------------------------------------------------------------------------------

- **Security** - **`PureASGISecurityMiddleware` no longer holds the whole response of a `@bypass(["all"])` route in memory** (GHSA-xwr6-8f76-24g4, reported by @hsnyus-09). In 8.1.0 and 8.1.1 the pure-ASGI middleware collected every body chunk of a bypassed route before sending the first byte, copying the buffer on each chunk, so one request to a public bypassed route that streams a large or endless body (downloads, exports, server-sent events) could exhaust the worker's memory and CPU, and streamed responses never reached the client. Bypassed routes now stream chunk by chunk: without a `custom_response_modifier` the application's messages go straight to the client, and with one the modifier receives a streaming response, as it does under the classic `SecurityMiddleware`. The classic middleware was not affected.

- **Fixed** - On bypassed routes of the pure-ASGI middleware, repeated response headers (such as two `Set-Cookie`) are kept instead of collapsing to the last one, and a `FileResponse` keeps its body under servers that support the `http.response.pathsend` extension.

- **Note** - On a pure-ASGI bypassed route, `custom_response_modifier` now receives a streaming response, as under the classic middleware, so reading `response.body` there fails: guard-core logs the error and sends the response unmodified. Use `await response.read_body_prefix(n)` to look at the body; it works on both middlewares.

___

v8.1.1 (2026-10-15)
-------------------

The pure-ASGI metrics release: the pass-through path records request metrics like the classic middleware (v8.1.1)
-----------------------------------------------------------------------------------------------------------------

- **Fixed** - **`PureASGISecurityMiddleware` records request metrics on the pass-through path** (fastapi-guard #163, #164). The pure-ASGI middleware now records request metrics when the response starts, matching the classic middleware: `response_time` stops at the response start, and the body is still streamed, never buffered. Tests cover allowed, error and streaming responses.

- **Note** - The `guard-core` dependency floor rises from `>=4.1.0` to `>=4.4.0`, so upgrading fastapi-guard also brings the guard-core 4.4.0 detection and dynamic rule fixes (Cookie header scanned per pair, the per-request scan budget, the semantic-only header opt-out and dynamic rule versions applied over the base config).

- **Chore** - The sponsor button points at the maintainer's Sponsors page, the mkdocs `site_url` drops `/latest/` so canonical URLs resolve, the family Discord relay workflow was added, and the `upload-sarif` action was bumped (fastapi-guard #158, #159, #161, #162).

___

v8.1.0 (2026-10-10)
-------------------

The pure-ASGI release: the full screening pipeline without BaseHTTPMiddleware (v8.1.0)
----------------------------------------------------------------------------------------------------------------

Added
-----

- **`PureASGISecurityMiddleware`: the full screening pipeline on raw ASGI** (fastapi-guard #156). Runs initialization, CORS preflight, path exclusions, IP extraction, ban lists, rate limiting, user-agent blocking, penetration detection and behavioral usage rules without `BaseHTTPMiddleware` - no anyio task group wraps the downstream app, so client disconnects can never cancel in-flight database calls, and responses stream through unbuffered. Body reads go through a caching receive that replays to the application; security and CORS headers are injected directly on `http.response.start`; WebSocket and lifespan scopes pass through untouched. Built for frameworks that ban `BaseHTTPMiddleware` by policy (open-webui carries a written rationale in main.py) and for the RFC thread asking for exactly this shape.
- Scope note: decorator-driven response rules (return patterns) and `custom_response_modifier` need a materialized `Response` object and stay on the classic middleware; both classes ship side by side and the classic one is unchanged.

___

v8.0.3 (2026-10-08)
-------------------

Guard-Core org migration
------------------------

Metadata release: PyPI project URLs, the docs canonical domain, and all repository links moved to the Guard-Core org. No code changes.

___

v8.0.2 (2026-09-26)
-------------------

Community fixes and exempt_ips lockstep: trailing-slash route config, block response Content-Type, live-smoke exempt_ips scenario; guard-core 4.1.0 tracking (v8.0.2)
---------------------------------------------------------------------------------------------------------------------------------------------------------------------

- **Fixed** - Route decorator config now resolves through Starlette's trailing-slash redirect (#142): when the request path matches no route but toggling the trailing slash does, the middleware reads the config of the route Starlette would 307-redirect to, so a route override registered on `/path` now governs a request to `/path/` (and vice versa) instead of silently falling through to the global defaults. Each router decides with its own `redirect_slashes` (mounted apps for their paths, the including app for an included router's routes), the root path and directly matched requests are untouched.
- **Fixed** - Block responses now declare `Content-Type: text/plain` (#144): the Starlette response factory left Starlette's media type unset, so middleware-generated 403/429/400 pages went out without a content type and clients were left guessing. The factory now passes `media_type="text/plain"`, matching the engine's reference response factory.
- **Tests** - New live-smoke scenario `tests/live_smoke/scenarios/exempt_ips.py` (#145) covering the guard-core `exempt_ips` skip-list end to end through the live stack: an exempt IP exceeding `rate_limit` keeps getting 200 across the crossing while no rate-limit bucket is written for it at all (`smoke:rate_limit:rate:<ip>` stays absent in Redis, pinning that the exempt skip sits ahead of the limiter), a penetration-detection payload from the exempt IP still gets 400 (exemption is not immunity), the identical sequence without `exempt_ips` throttles at the crossing with 429 and leaves exactly the bucket the exempt run never wrote, and an IP that is both exempt and blacklisted gets 403 (blacklist beats exemption). The scenario merged red against PyPI guard-core (< 4.1.0) by design, the documented lockstep hold; with this release it runs green against the published 4.1.0 engine in CI.
- **Compatibility** - The `guard-core` floor rises from `>=4.0.0` to `>=4.1.0` and this release tracks the guard-core 4.1.0 engine (the exempt_ips skip-list, the recon leading-separator gate, the raw-view recon scan, the cross-engine interop harness). Both fixed behaviors are adapter-side; no guard-core API fastapi-guard uses changed shape.

___

v8.0.1 (2026-09-24)
-------------------

CI hardening, live smoke suite, agent docs; guard-core 4.0.4 tracking (v8.0.1)
------------------------------------------------------------------------------

- **CI** - Added a DockSec container scan with SARIF upload to the pipeline (#138) and removed the Slack notification steps from all workflows.
- **CI** - New live smoke suite (`tests/live_smoke/`): a Docker Compose stack (nginx, gunicorn, Redis) running the full example app is exercised against PRs, and a nightly upstream drift gate builds the suite against guard-core master so engine-side regressions surface before a release instead of after (#134).
- **Fixed (tests)** - `test_cloud_ip_blocking_with_logging` (`tests/test_middleware/test_security_middleware.py`) now awaits the scheduled background cloud-IP refresh before asserting instead of relying on a stale Redis handler left behind by another test to suspend the dispatch (#136).
- **Documentation** - Added `AGENTS.md`/`CLAUDE.md` agent guidance and extended the fastapi-guard package skill.
- **Compatibility** - No production code changed: the delta since 8.0.0 is CI, tests and docs only, hence the patch bump. The `guard-core>=4.0.0` floor is unchanged and this release tracks the guard-core 4.0.4 engine.

___

v8.0.0 (2026-09-04)
-------------------

Lockstep with guard-core 4.0.0: log_activity assertions, timestamp serialisation, unban wiring, throttle docs, hsts None guard (v8.0.0)
---------------------------------------------------------------------------------------------------------------------------------------

- **Compatibility (dependency floor, breaking for anyone pinned below 4.0.0)** - `guard-core` floor moves from `>=3.14.0` to `>=4.0.0` in `pyproject.toml`, no upper bound. guard-core 4.0.0 carries breaking changes of its own (grammar-based secret redaction, `require_headers()` now enforces an exact value match for any configured value other than `"required"`, `excluded_detection_headers` no longer fully silences a header) which do not require any change in this release's own code or tests, since fastapi-guard's `require_headers()` usage in its examples and tests only ever exercises the presence-only `"required"` value or sends a header value matching what is configured, and neither fastapi-guard's code nor its tests set `excluded_detection_headers`. See the guard-core 4.0.0 changelog for the full engine-side list.
- **Requires (lockstep)** - fastapi-guard 8.0.0 tracks guard-core 4.0.0. guard-core 4.0.0 is not yet published to PyPI as of this release commit; CI resolves `guard-core>=4.0.0` fresh from PyPI (`uv.lock` is gitignored) and will fail until it is. This release is held locally, matching the pattern set by earlier lockstep releases, until guard-core 4.0.0 ships.
- **Tests** - `test_cloud_ip_blocking_with_logging` and `test_passive_mode_penetration_detection` (`tests/test_middleware/test_security_middleware.py`) pinned the full `log_activity()` call via `assert_any_call`, which broke against guard-core >=3.16.0's added `on_block`/`sensitive_headers`/`sensitive_params`/`sensitive_body_fields` keyword arguments. Both now check only the kwargs each test cares about as a subset of the actual call (`assert_log_activity_called_with`), tolerating any further keyword arguments guard-core adds.
- **Fixed (examples)** - `http_exception_handler` and `general_exception_handler` (`examples/advanced_app/app/main.py`) dumped `ErrorResponse` with `model_dump()`, leaving `timestamp` as a raw `datetime` that `JSONResponse` cannot encode, turning every error response (for example `/behavior/return-monitor/404`) into an unhandled 500. Both now use `model_dump(mode="json")`.
- **Fixed (examples)** - `/admin/unban-ip` (`examples/advanced_app/app/routes/admin.py`) only logged the unban and never called guard-core's IP ban manager, so a banned IP stayed banned. The route now calls `ip_ban_manager.unban_ip(ip)`.
- **Documentation (examples)** - `action="throttle"` only logs the violation; guard-core never blocks or delays the request for it. Corrected the `/behavior/suspicious-frequency` and `/behavior/behavior-rules` route descriptions and dropped the fabricated `429` response entries that promised otherwise, and corrected the matching lines in `docs/tutorial/decorators/behavioral.md` and `docs/api/behavior-manager.md`.
- **Documentation (examples)** - `/behavior/usage-monitor`'s `responses` entry named a `"block"` action that does not exist in guard-core (the route uses `action="log"` and never returns 429); the entry is removed. `alert` was documented as sending a notification; it is a critical-level log call, same as any other action's telemetry event. Corrected in `examples/advanced_app/app/routes/behavioral.py` and `docs/api/behavior-manager.md`.
- **Fixed** - `SecurityMiddleware._configure_security_headers` (`guard/middleware.py`) called `headers_config.get("hsts", {}).get("max_age")`, which raised `AttributeError` on every request when `security_headers={"hsts": None, ...}` was passed explicitly, since `.get("hsts", {})` returns `None`, not `{}`, for a key present with an explicit `None` value. Now falls back to `{}` the same way guard-core's own `security_headers_handler` treats a missing `hsts` block. guard-core 4.0.0 separately fixes the same class of bug on its own singleton (a stale `hsts`/`csp`/`cors` configuration surviving a reconfigure), so this guard is defense in depth against both the old and the fixed guard-core behavior.
- **Security** - `guard_websocket` and `make_guard_websocket` (`guard/websocket.py`) ran only the IP-ban and rate-limit checks on a WebSocket handshake; an attack riding in the handshake's headers, cookies, query string or path was never detected and never logged. The handshake is now scanned the same way an HTTP request is scanned, through guard-core's own `SuspiciousActivityCheck`, honouring `enable_penetration_detection`, `passive_mode`, `exclude_paths` and the whitelist and auto-ban rules already in place; a detected attack in active mode closes the connection before `accept()` with the new `WS_CLOSE_SUSPICIOUS_ACTIVITY` close reason (code `1008`, collected in `WS_CLOSE_REASONS`), logs and emits the same event and `on_block` payload the HTTP pipeline emits, and redacts sensitive header, query and cookie values exactly as the HTTP pipeline does; passive mode logs and emits without closing the connection.

___

v7.8.2 (2026-08-27)
-------------------

Route-relative path resolution under root_path and mounts, Starlette and FastAPI floors (v7.8.2)
------------------------------------------------------------------------------------------------

- **Fixed** - `StarletteGuardRequest.url_path` and the WebSocket adapter's `_WebSocketGuardRequest.url_path` returned `request.url.path` / `websocket.url.path`, which under an ASGI `root_path` (`uvicorn --root-path`, or a mounted sub-app) includes the mount prefix. guard-core matches that value against `SecurityConfig.exclude_paths` and `endpoint_rate_limits` (an exact dict-key match) and passes it to `custom_request_check` hooks, so a key such as `/api/vault/login` never matched a request actually served at `/mounted/api/vault/login` and every path-keyed control silently stopped applying under a mount. Both adapters now return Starlette's own `get_route_path(scope)`, the same route-relative path Starlette's router already matches routes against.
- **Compatibility** - If `exclude_paths` or `endpoint_rate_limits` keys currently include your `root_path` mount prefix (a workaround for the bug above), remove the prefix after upgrading: those keys now match the route-relative path and a prefixed key silently stops matching. The same applies to `custom_request_check` hooks that branch on `url_path`.
- **Compatibility** - `starlette>=0.35.0` and `fastapi>=0.109.0` are now declared floors (no ceilings). Route-relative path resolution uses `starlette.routing.get_route_path`, which Starlette added in 0.35.0; 0.109.0 is the first FastAPI release that requires that Starlette. Older pairs fail at `import guard` with an `ImportError`.
- **Changed** - Detection input and the reason text of the `Suspicious activity detected` log line now use the route-relative path, while the `GET <url>` part of the same line still shows the full URL including the mount prefix (`url_full` is unchanged), so the two differ under a mount by design.

___

v7.8.1 (2026-08-27)
-------------------

Websocket guard follow-ups: whitelist parity, explicit-config factory, close-code contract, state.client_ip (v7.8.1)
----------------------------------------------------------------------------------------------------------------------

- **Added** - `make_guard_websocket(config: SecurityConfig, redis_handler: RedisManager | None = None)` returns a `Depends`-ready WebSocket dependency bound to an explicit `SecurityConfig`, for a route on an app that never calls `app.add_middleware(SecurityMiddleware, config=...)`; `guard_websocket` is unchanged and still resolves its config from the registered middleware, raising `RuntimeError` without one. Both entry points share one private check coroutine, so every rule applies to both.
- **Added** - `guard` exports module-level `(code, reason)` constants for the five WebSocket close outcomes `guard_websocket`/`make_guard_websocket` can emit (`WS_CLOSE_IP_BANNED`, `WS_CLOSE_IP_NOT_ALLOWED`, `WS_CLOSE_RATE_LIMIT_EXCEEDED`, `WS_CLOSE_CLIENT_ADDRESS_UNKNOWN`, `WS_CLOSE_SECURITY_CHECK_FAILED`, collected in `WS_CLOSE_REASONS`), documented as a stable contract in `docs/tutorial/websockets.md` that a close handler can key logging on.
- **Added** - `websocket.state.client_ip` is now set to the resolved client identity (including `"unknown"`) immediately after resolution, before any check runs, so a route handler can read it after `accept()`.
- **Fixed** - `guard_websocket` and `make_guard_websocket` now skip the rate-limit check for a client that passes a configured global `whitelist`, mirroring guard-core's HTTP rule (`RateLimitCheck.check` returns early once a request is resolved as whitelisted); previously a whitelisted WebSocket client could still be rate-limited.
- **Fixed** - The websocket rate-limit check no longer constructs a `RedisManager` itself. `RedisManager` is a process-wide singleton; constructing one with a different `SecurityConfig` rebinds its connection for every other caller in the process, so `guard_websocket` previously risked overwriting the HTTP pipeline's own Redis manager, and `make_guard_websocket` on an app without `SecurityMiddleware` could construct an uninitialized manager and raise `GuardRedisError` on every connect. `guard_websocket` now resolves the middleware's already-initialized manager instead of constructing one; `make_guard_websocket` takes an optional `redis_handler` parameter and falls back to the in-memory store (logging one warning at dependency creation) when `enable_redis=True` and none is given.

___

v7.8.0 (2026-08-26)
-------------------

Lockstep release tracking guard-core 3.14.0: missing-client rejection, forwarded-header joining, clean Redis-down responses, and WebSocket protection (v7.8.0)
------------------------------------------------------------------------------------------------------------------------------------------------------------

- **Compatibility (dependency floor, breaking for anyone pinned below 3.14.0)** - `guard-core` changes from an unconstrained dependency to `guard-core>=3.14.0` in `pyproject.toml`. `pip install --upgrade fastapi-guard` alone could previously leave an older guard-core in place; against guard-core 3.12.0 that is an `ImportError` at `import guard` time (`check_ip_access`/`check_rate_limit_by_ip`/`is_ip_allowed`, added in 3.13.0). No upper bound; the floor moves with each lockstep release (fg #120).
- **Security (GHSA-8xvm-856x-7hwp)** - `StarletteGuardRequest.headers` now joins repeated field lines (RFC 7230 5.2) before guard-core resolves the client from `X-Forwarded-For`; previously only the first line was visible, letting a client's own forged line hide the real proxy-appended one and rotate past rate limiting.
- **Compatibility (GHSA-634g-4wr8-xwxv)** - A request with no client address is now rejected by default (`fail_secure=True`) instead of skipping the entire security pipeline; this is guard-core 3.14.0's own fix, fastapi-guard's test suite and docs are brought in line with it here. New `"unix"` `trusted_proxies` token for Unix-socket and serverless deployments.
- **Fixed (#76)** - `SecurityMiddleware` no longer crashes with an unhandled 500 (or fails app startup) when Redis is unreachable at initialization. `dispatch` now catches `GuardRedisError` and returns a clean 503 with `Retry-After: 5`, retrying on the next request; the lifespan warmer logs and continues instead of crashing boot.
- **Security (GHSA-63qv-gh36-52qf)** - New `guard_websocket` dependency (`Depends(guard_websocket)`) for `@app.websocket` routes: `SecurityMiddleware` never runs for WebSocket scopes (`BaseHTTPMiddleware` skips non-HTTP), so a banned or blacklisted IP, or one over its rate limit, previously reached `accept()` unchecked. The example app's "WebSocket protection" claim is now true. A Redis failure during the handshake now follows `redis_fail_open` and `fail_secure` the same way the HTTP pipeline does, instead of leaking an unhandled `GuardRedisError`; a fail-secure refusal closes the connection with code 1013.
- **Added (guard-core #81 item 3)** - `add_status_route` now accepts `dependencies=[...]` (FastAPI apps only), so the opt-in `/_guard/status` route can be gated behind an existing auth dependency instead of relying solely on proxy-level restriction.
- **Compatibility (lockstep)** - fastapi-guard 7.8.0 tracks guard-core 3.14.0. guard-core 3.14.0 is not yet published to PyPI as of this release commit; CI resolves `guard-core>=3.14.0` fresh from PyPI (`uv.lock` is gitignored) and will fail until it is. This commit is held locally, matching the pattern set by earlier lockstep releases, until guard-core 3.14.0 ships. See guard-core 3.14.0's release notes for the full engine-side list: bounded in-memory rate-limit and behavior-tracker stores, float anomaly statistics, a per-request scan value cap, the AzureCloud tag fix, GeoIP last-known-good on refresh failure, telemetry secret redaction, ban-address canonicalization, and new SSRF detection forms.

___

v7.7.0 (2026-08-25)
-------------------

Lockstep release tracking guard-core 3.13.0: detection hardening and the breaking auth-verifier requirement (v7.7.0)
--------------------------------------------------------------------------------------------------------------------

- **Security (auth-verifier, breaking)** - `require_auth(type="bearer", verifier=None)` and `api_key_auth(header_name=..., verifier=None)` now require a resolvable verifier, supplied per route via `verifier=` or globally via `SecurityConfig.auth_verifier`; without one the request is rejected with 401 fail-closed. Previously a bare Bearer/Basic prefix or any API-key header value was accepted without validation. The old presence-only behavior is now the separate decorator `require_authorization_header(scheme="bearer")`, documented as NOT authentication and mutually exclusive with the two auth decorators. The verifier contract is `verifier(request, credential) -> Principal | None` (sync or async in ASGI, sync-only in WSGI), and the authenticated principal lands on `request.state.auth_principal`. See GHSA-x96c-fcg2-x2f9, CWE-287.
- **Compatibility (lockstep)** - fastapi-guard 7.7.0 tracks guard-core 3.13.0; guard-core remains an unconstrained dependency in `pyproject.toml` per project policy so fresh installs already resolve 3.13.0; this release is what makes that pairing whole. See guard-core 3.13.0's release notes (its CHANGELOG.md 3.13.0 section / release notes) for the full list, which covers the ReDoS validation backstop, the scan-window mechanism, a new deserialization category (CWE-502), all-category ingestion-bypass closures, and detection widenings.
- **Adapter** - fastapi-guard itself adds no new security logic: it re-exports guard-core's surface unchanged, and the auth methods ride on the already-re-exported `SecurityDecorator`, so there is no adapter-side code change beyond the version and dependency pairing.

___

v7.6.0 (2026-08-14)
-------------------

Bounded body reading: chunked requests are scanned again and response body rules work for the first time (v7.6.0)
-----------------------------------------------------------------------------------------------------------------

- **Added** - **`StarletteGuardRequest` implements guard-core 3.12.0's `BoundedBodyReader` capability.** A request without a usable `Content-Length`, which is every `Transfer-Encoding: chunked` request, previously reached penetration detection as an unreadable body and was waved through unscanned; with guard-core older than 3.12.0 the same request instead triggered the unbounded buffering that GHSA-c2r5-9jw9-m8q5 closed. `read_body_prefix` aggregates at most `max_bytes` (each chunk is sliced before it is collected, locked in by an allocation-tracing regression test); an oversized single ASGI message the server has already delivered is retained once, by reference, for replay, never duplicated. The replaying receive is installed before the first pull, so a timed-out read cannot lose captured data, and the downstream endpoint observes the byte-identical full body provided the middleware is the first reader of the request stream, which it is in every supported configuration (Starlette's request body is single-consumer; an outer ASGI middleware that partially consumes the stream first forfeits that prefix for everyone downstream, adapter or not). Both properties are locked in by end-to-end tests through a real FastAPI app: an attack in a chunked body is blocked with `400 Suspicious activity detected`, and a benign chunked body arrives at the endpoint whole.
- **Fixed** - **Body-based `return_pattern` rules have never worked in any shipped fastapi-guard; they work now, as an opt-in.** Starlette's `BaseHTTPMiddleware.call_next()` always returns a `_StreamingResponse`, whose constructor never sets `.body`; the adapter's `body` property raised `AttributeError`, guard-core's old `hasattr(response, "body")` gate swallowed the exception, and every body rule silently evaluated to no-match while `status:` rules kept working. Anyone who wrote a body rule got silence and a passing config, with no way to discover the rule was dead. `StarletteGuardResponse` now implements `BoundedResponseBodyReader` as a tee: it reads the first streamed chunk (a non-streaming response is scanned whole) up to `behavior_max_response_body_inspect_bytes`, never pulls a second chunk from an indefinite stream such as SSE, and replays everything captured so the client receives the response unchanged. End-to-end tests prove a matching body rule now escalates to a ban and a streaming response arrives intact while being scanned.
- **Behaviour (three cases, stated exactly)** - `behavior_scan_response_body` defaults to False, so nothing changes for anyone who does not opt in. A body-based `return_pattern` rule with the flag off now raises `ValueError` at config or decorator construction naming the offending pattern, instead of shipping a rule that can never match. Only a deliberate opt-in on an adapter without the protocol (any fastapi-guard before this release) skips the rule, with guard-core's throttled could-not-evaluate warning naming it.
- **Compatibility (lockstep, do not soften)** - Upgrading guard-core to 3.12.0 without upgrading fastapi-guard to 7.6.0 silently drops every `return_pattern` body rule even with `behavior_scan_response_body=True` explicitly set. Upgrading fastapi-guard first is safe in either order: with older guard-core the new adapter methods are simply never called. guard-core stays an unconstrained dependency in `pyproject.toml` per this project's policy, so fresh installs already resolve 3.12.0; this release is what makes that pairing whole.
- **Compatibility (guard-core 3.12.0 breaking changes surfaced here)** - Nine `SecurityConfig` collection fields are now immutable (`whitelist`, `blacklist`, `trusted_proxies` as tuples; `enabled_detection_categories`, `muted_event_types`, `muted_metric_types`, `muted_check_logs`, `block_cloud_providers` as frozensets; `threat_ban_config` as a read-only mapping), and `global_behavior_rules` is a tuple: in-place mutation raises, so reassign a whole new value instead; construction still accepts plain lists and sets. `block_cloud_providers` now raises `ValueError` on an unrecognized provider name instead of silently dropping it. fastapi-guard's own code, tests and examples were audited for both: nothing mutated these fields in place, and every reconfiguration already reassigns.
- **Fixed** - **Both example apps crashed at import under guard-core 3.12.0, and their `pattern="404"` rules had never fired.** `examples/simple_app` and `examples/advanced_app` used `return_monitor(pattern="404")` meaning HTTP status 404; under 3.12.0 that raises at decoration time, and as written the rule was also dead, a body substring match against a body that was never readable. Both now use `status:404`, which is what they always meant. The behavioral decorator tests opt into `behavior_scan_response_body=True`, which makes them the first end-to-end exercise of body matching this repository has ever run.
- **Internal** - **The geo_ip_handler inert-config warning test asserted a warning guard-core 3.12.0 removed.** The warning was undecidable at the `SecurityConfig` layer (route-level country lists, geo rate limits and dynamic rules all consume the handler without the global lists being set), so 3.12.0 removed it. The test file now asserts the warning's absence at both construction and middleware creation, renamed to `test_geo_ip_handler_no_inert_warning.py` to describe the behavior it locks in.
- **Documentation** - Field types updated for the immutable collections, the `exclude_paths` description corrected (detection and behavioral tracking are skipped on excluded paths; IP bans, blacklists, blocked countries, blocked cloud providers and rate limits are still enforced there), and every behavioral-rules example annotated with the flag and version requirement so no documented snippet raises under guard-core 3.12.0.

___

v7.5.1 (2026-08-09)
-------------------

Advanced example now initializes at startup, a lint gate that could not fail, and corrected agent buffer guidance (v7.5.1)
--------------------------------------------------------------------------------------------------------------------------

- **Fixed** - **The advanced example never initialized its middleware at startup.** `examples/advanced_app/app/main.py` wired a plain `lifespan` that only logged, so `SecurityMiddleware.initialize()` ran lazily on the first request instead of at startup. Its sibling `examples/simple_app/main.py` used `make_lifespan` correctly, so the two examples disagreed about the supported startup path and the advanced one modelled the pattern the tutorial steers readers away from. It now uses `make_lifespan` while keeping its own lifespan body intact.
- **Fixed** - **Both examples now show what the pipeline actually built.** The middleware's `Security pipeline initialized with N checks: [...] (M skipped)` startup line is surfaced in both example apps, so a reader can see the effect of guard-core 3.10.0's config-derived pipeline on their own configuration rather than inferring it.
- **Fixed** - **`make lint` could not fail.** The target chained its tools with `;` instead of `&&`, so only the last command determined the exit code. `ruff check` and `mypy` failures were discarded, which is how a real import-sorting violation reached CI while `make lint` reported success locally. The chain now uses `&&`. Separately `ruff format` ran without `--check`, so it rewrote files in place and returned 0 unconditionally; that step could never fail either. It now runs with `--check`, and the formatting drift this exposed across 46 Markdown files is applied in its own commit.
- **Fixed** - **`agent_buffer_size` guidance was wrong and contradicted the in-wheel skill.** The documentation recommended `5000` for production traffic and cited a batch limit of 10,000 events and 5,000 metrics. Read against guard-agent's source, the 256 KiB request body cap is real and enforced server side, no client side batch count limit exists anywhere in the agent, and the quoted figure has no basis in code. The skill already said to keep the default of 100. Every surface now agrees on 100 and explains the body size cap that motivates it.
- **Documentation** - **Accuracy sweep against 7.5.0.** Roughly 20 further corrections across the README, `docs/`, the in-wheel skill and the example apps, each verified against the code as shipped rather than against neighbouring documentation. This covers the logger namespace diagram, which omitted three loggers that genuinely fire, `SecurityConfig` default values quoted in prose, the `detection_exclusion` signature, and links to files that do not exist at the paths given. Every fenced Python example in the touched files was executed rather than eyeballed.

___

v7.5.0 (2026-08-09)
-------------------

Pipeline composition support and quality-gate repairs (v7.5.0)
----------------------------------------------------------------

- **Added** - **Route configuration is visible when the pipeline is built.** guard-core 3.10.0 derives the security pipeline from the effective configuration, skipping checks that configuration can never trigger. Six of those checks are driven purely by per-route decorators, and guard-core can only skip them when it can enumerate the registered route configuration. `SecurityMiddleware` now adopts `app.state.guard_decorator` before `initialize()` builds the pipeline, so an application that registers its decorator handler that way gets the smaller pipeline instead of the conservative full one. Applications that call `set_decorator_handler` were already covered. When no decorator handler can be found the route configuration is treated as unknown and every route-driven check is kept, so this path can only lose the optimization, never the protection. The pipeline log line now reports how many checks were skipped alongside the ones that ran.
- **Fixed** - **Requests carrying a non-mapping ASGI scope no longer corrupt pipeline construction.** The decorator adoption guards every attribute access and verifies the scope is a mapping, so a request-like object without a real `scope` leaves the decorator handler unset rather than propagating a bogus value into pipeline construction.
- **Internal** - **The dead-code gate was doing nothing.** Both `vulture` invocations in the `vulture` Makefile target were commented out, so `make quality` reported success without scanning anything. The target now runs, and the one real finding it surfaced is fixed.
- **Internal** - **A warning filter was masking 30 live deprecation warnings.** `pyproject.toml` carried a `filterwarnings` entry suppressing guard-core's `ipinfo_token is deprecated` warning, which 24 call sites in the middleware tests were triggering. The entry is removed and the call sites no longer pass the deprecated field. The suite runs warning-free with no filters configured at all.
- **Internal** - **Test suite warning cleanup.** Fixtures that wired a `geo_ip_handler` without any country rule tripped guard-core's validator warning on every use; the dead wiring is removed. The example application's seven Pydantic models migrated from class-based `Config` to `model_config = ConfigDict(...)`. `httpx2` is added to the dev dependencies, which is what starlette's test client now expects.
- **Internal** - **`test_rate_limiting_with_redis` was failing about half the time.** Each request stalled roughly 3.3 seconds on a live geo-IP lookup that could not initialize, and three such requests took about as long as the test's own 10 second rate-limit window, so whether the third request still fell inside the window was decided by network latency. The test no longer exercises the geo path it never asserted on, and now runs in well under a second.
- **Internal** - **`guard/middleware.py` maintainability.** The decorator adoption lives in `guard/_decorator_adoption.py` so the middleware module stays at rank A against the declared `mi_min = "A"`.
- **Compatibility (shared-state registry key)** - `guard._middleware_state.get_state` and `register_state` gained a `decorator` parameter, and the registry key changed from `id(config)` to `(id(config), id(guard_decorator))`. The module is underscore-private, so this is not public API, but anything reaching into it directly still breaks. The key changed because two `SecurityMiddleware` instances can share one `SecurityConfig` while decorating different routes now that the pipeline is derived from route configuration; keying on `id(config)` alone would let the second app adopt the first app's already-eliminated pipeline by reference and silently skip checks its own routes need.
- **Compatibility (guard-core dependency)** - `guard-core` stays an unconstrained dependency in `pyproject.toml` per this project's policy. Installed against guard-core 3.9.0, this release's adapter code only calls `build_default_pipeline()` and reads the `guard_decorator` attribute, both of which already existed there, so it degrades to the previous conservative full-pipeline behavior rather than crashing. The test suite does require guard-core 3.10.0, since `tests/test_middleware/test_pipeline_composition.py` asserts the smaller, decorator-driven pipeline by check name, so guard-core 3.10.0 must be published before this suite runs in CI; this is a CI ordering constraint, not a runtime crash risk for installed applications.
- **Compatibility (dev dependencies)** - `httpx2` is added to `[project.optional-dependencies].dev`, which is what starlette's `TestClient` now expects.

___

v7.4.1 (2026-08-03)
-------------------

Library-skills skill and internal gate debt cleanup (v7.4.1)
------------------------------------------------------------

- **Added** - **Library-skills skill** embedded at `guard/.agents/skills/fastapi-guard/SKILL.md` so `uvx library-skills --claude` discovers fastapi-guard from the installed wheel.
- **Fixed** - **Docs**: Corrected the NiceGUI startup example in `first-steps.md` and `security-middleware.md`. `app.on_startup` takes the handler as an argument (it is not a decorator), so `@app.on_startup` was wrong/misleading (it returns `None` and rebinds the function). The examples now call `app.on_startup(_warm_up_guard)` and note the hook runs once at app boot from NiceGUI's FastAPI lifespan (not per client; per client is `app.on_connect`), with `guard_startup`'s idempotency keeping the once-at-boot goal safe under reload/restart.
- **Internal** - Cleared pre-existing mypy gate debt in tests and examples and excluded scratch dirs from mypy. No behavior change.

___

v7.4.0 (2026-07-31)
-------------------

Initialization-status probe and a closed lifespan-discoverability trap (v7.4.0)
--------------------------------------------------------------------------------

- **Added** - `SecurityMiddleware.get_initialization_status()` reports cloud-provider and geo-IP warmup readiness. It delegates to guard-core's `HandlerInitializer.get_initialization_status()` and JSON-encodes the result, so `datetime` values serialize as ISO 8601 strings. `guard.status.add_status_route(app, path="/_guard/status")` is an opt-in helper that wires it as a `GET` route - nothing is registered unless you call it. Cheap enough to back a Kubernetes/ALB warmup probe. Requires `guard-core>=3.8.0`.
- **Added** - `guard.lifespan.guard_startup(app)`: a public, awaitable warm-up entry point for host frameworks - NiceGUI, Chainlit, Gradio, and similar - that own the ASGI `lifespan` slot internally and only expose their own startup-hook registration API (e.g. NiceGUI's `app.on_startup`). It performs exactly what `guard_lifespan` does on entry (locate the middleware, adopt or build warm state, initialize, mark initialized, register state) by reusing the same private helper rather than duplicating it, and shares its idempotency guarantee: the shared-state registry is keyed by `id(config)`, so a second call finds the state already registered and adopts it instead of re-initializing or re-fetching anything.
- **Fixed** - `SecurityMiddleware` now warns when it initializes lazily on the first request while `SecurityConfig.lazy_init=False` is set. That combination previously failed silently: `lazy_init` only governs guard-core's own Redis-gated background warmup, not whether `SecurityMiddleware.initialize()` itself runs at ASGI startup versus on the first request - that timing is controlled entirely by whether `guard_lifespan` / `make_lifespan` / `guard_startup` is wired in. A user who set `lazy_init=False` and wired none of them reasonably expected boot-time initialization and instead hit a confusing "uninitialized" state on their first request. The new warning names the mismatch explicitly; initialization behavior is unchanged.
- **Changed (example)** - `examples/simple_app/main.py` now wires `make_lifespan`, composed with the example's own startup/shutdown logging (previously registered via `@app.on_event`, which had gone silently inert now that Starlette no longer reads `on_startup`/`on_shutdown` once an explicit `lifespan` is set), and demonstrates `add_status_route`. The flagship example now shows the fully-correct eager-init-plus-readiness-probe setup instead of leaving it to be inferred from docs alone.
- **Docs** - The boot-time-initialization precondition - previously one sentence at the bottom of `first-steps.md` and never mentioned next to `lazy_init` itself, which wasn't documented in `security-config.md` at all - is now a prominent warning admonition, cross-linked from `lazy_init`'s (new) entry in the configuration reference. Both docs now present all three initialization-wiring tiers in order: `guard_lifespan` (you own the app), `make_lifespan` (you have a lifespan to compose with), `guard_startup` (the host framework owns the lifespan slot).
- **Compatibility** - Additive only. No change to middleware dispatch ordering or to what is blocked vs. allowed by any existing check - locked in by a new regression test covering a representative blocked and allowed request. `get_initialization_status` / `add_status_route` require `guard-core>=3.8.0` (unreleased at time of writing; tracked at rennf93/guard-core#50). `guard-core` remains an unconstrained dependency in `pyproject.toml` per this project's convention, so installing against an older guard-core only raises `AttributeError` when those two new entry points are actually called - not at import time, and not for any of this release's other changes.

___

v7.3.1 (2026-07-29)
-------------------

Per-route checks now resolve through unbounded mount and router nesting (v7.3.1)
--------------------------------------------------------------------------------

- **Security** - Fixes [GHSA-f2vm-w8gq-h378](https://github.com/rennf93/fastapi-guard/security/advisories/GHSA-f2vm-w8gq-h378) (CWE-287, per-route authentication bypass, CVSS 7.4). `SecurityMiddleware._match_route()` capped its recursive walk of the route tree at a hardcoded depth of 8 and silently gave up beyond it, so an endpoint mounted 9 or more `Mount` levels deep never resolved, `request.state.guard_route_id` was never set, and guard-core's route-config resolver returned `None` - which every per-route check reads as "no policy to enforce". An endpoint protected by `@require_auth` was served to any unauthenticated client, and by the same path so were `@rate_limit`, `@require_headers`, `@require_referrer`, `@custom_validation`, `@time_window`, per-route IP restrictions, and request size / content-type limits. The arbitrary depth cap is replaced by cycle detection over the descent chain - the condition it was approximating - so nesting is now unbounded while a self-nesting router still terminates.
- **Security** - The same bypass reached a second, more common topology: routers nested two or more levels deep via `include_router`, previously recorded in 7.2.2 as "deeply-nested prefixed routers remain a known limitation". FastAPI's `_IncludedRouter` keeps its sub-routes un-prefixed and applies the combined include prefix only in `effective_candidates()`, so descending into `original_router.routes` compared a request path like `/r0/r1/secret` against a route registered as `/r1/secret` and matched nothing. Resolution now descends through `effective_candidates()` where available - falling back to the previous attribute walk on FastAPI versions without it - and unwraps the `_EffectiveRouteContext` proxies it yields. Per-route decorators consequently fire at any include depth, and also on `Mount`s and plain Starlette `Route`s registered on an included router, which `include_router(router, prefix=...)` over `router.mount(...)` had likewise left unresolved.
- **Added** - `SecurityMiddleware` now reports a failed route match by setting `request.state.guard_route_unresolved`, which is the fail-open half of the advisory: `get_route_config()` returns `None` both when a route carries no per-route config and when resolution failed, and every per-route check collapses those two states into "nothing to enforce". Skipping checks on an undecorated route is correct and unchanged; skipping them because resolution failed is not. With guard-core >= 3.7.0 and `SecurityConfig.route_resolution_strict=True`, an unresolved request is logged, emits a `route_unresolved` event, and is blocked with `500` instead of running the pipeline with no per-route config. It defaults to `False` because a failed match is indistinguishable from a request the app does not route, so enabling it also turns unserved paths into `500`s rather than `404`s. Older guard-core ignores the new state attribute.
- **Performance** - Traversal is bounded by marking each route and sub-route collection as visited per request scope rather than by a fixed depth, so a graph reaching the same collection along many paths is walked once instead of exponentially often. An app with two overlapping sibling mounts per level resolves a non-matching 24-level path in 0.2 ms, against 99 s for a depth-capped walk without the marking. The one graph shape that still recurses without bound manufactures fresh sub-route objects on every access, which is not constructible through public FastAPI or Starlette APIs; it raises `RecursionError` and surfaces as `500` rather than as a silently unchecked route.
- **Fixed** - `SecurityConfig.global_behavior_rules` never ran. `_process_response()` passed `process_behavioral_rules` to guard-core's response factory but never `process_global_behavioral_rules`, and the factory only evaluates global rules when that callback is supplied, so the branch was unreachable on every request. A rule such as `return_pattern` with `threshold=2` and `action="ban"` served six matching requests without ever banning. The callback is now wired to `BehavioralProcessor.process_global_return_rules`. Global rules additionally need guard-core >= 3.7.0, which fixes the companion defect that left the behavioural tracker unresolved on decorator-only setups and made `usage_monitor` and `return_monitor` inert too.
- **Tests** - Route resolution and end-to-end `@require_auth` enforcement are now covered at 12 nested `Mount` levels and at 12 nested prefixed routers, plus a `Mount` inside a prefixed included router, alongside the existing self-nesting-router termination test. The global-rule callback is asserted at the call site; the end-to-end banning behaviour it enables is covered in guard-core, since it cannot fire until 3.7.0 ships.

___

v7.3.0 (2026-07-15)
-------------------

Security pipeline assembly delegated to guard-core's check factory (v7.3.0)
---------------------------------------------------------------------------------

- **Changed** - The security pipeline is now assembled by guard-core's `build_default_pipeline()`. New guard-core checks are picked up automatically; the middleware no longer hand-lists check classes.
- **Compatibility (behavior change from guard-core 3.5.0)** - Global IP whitelist/blacklist and country rules now apply on routes carrying per-route decorator config; previously any decorated route silently bypassed every global IP and country rule. A client outside a configured global `whitelist` now receives `403` on decorated routes that previously served it. A route-level `@ip_whitelist` now grants access only, not trust: the matched request is still rate-limited, user-agent-filtered, cloud-provider-checked, attack-scanned, and country-checked, while global `whitelist` membership still confers full trust. The IP and country aspects are evaluated independently - a route `@ip_whitelist` match does not bypass country rules; only a route `@whitelist_countries` match overrides the global country gate. See the guard-core 3.5.0 changelog for the full description and migration guidance.
- **Tests** - The decorator test suite now exercises the rate-limiting, user-agent, and suspicious-activity decorators through the enforced security pipeline using a non-whitelisted client, with explicit coverage for the new decorated-route `403` behavior and for a route `@ip_whitelist` client still being rate-limited. Previously these tests sent requests from a globally-whitelisted address, so the security pipeline short-circuited and the decorator logic was never exercised.
- **Requires** - `guard-core>=3.5.0` (declared as unconstrained `guard-core` in pyproject; documented here for upgrade guidance). The pipeline factory (`build_default_pipeline`) and the decorated-route IP/country enforcement this release relies on ship in guard-core 3.5.0; installing against an older guard-core fails at middleware initialization with an `ImportError`.

___

v7.2.2 (2026-07-01)
-------------------

include_router route resolution now descends the FastAPI wrapper (v7.2.2)
------------------------------------------------------------------------

- **Fixed** - Per-route decorator config now resolves on `include_router` routes under FastAPI >= 0.115. 7.2.1 resolved routes with `route.matches()` but stopped at FastAPI's `_IncludedRouter` wrapper: its `matches()` returns `Match.FULL` with an empty child-scope and the real routes nested inside. Older FastAPI flattened included routers onto the app (so `matches()` found the leaves directly and CI passed), but newer FastAPI keeps them inside the wrapper - so 7.2.1 resolved nothing there and every per-route decorator (`rate_limit`, `max_request_size`, `content_type_filter`, `custom_validation`, `detection_exclusion`, `suspicious_detection`, `usage_monitor`, `honeypot_detection`, behavioral rules) was still inert. Resolution now descends recursively into matched sub-routers/mounts (`.routes`, `original_router.routes`, `.app.routes`), so per-route config fires on `include_router` and path-parameter routes. Direct routes and single-level `include_router` (prefixed or not) are covered; deeply-nested prefixed routers remain a known limitation of the wrapper's child-scope handling. Supersedes the incomplete 7.2.1 fix.

___

v7.2.1 (2026-07-01)
-------------------

Per-route config resolves on parameterised and included routes (v7.2.1)
-----------------------------------------------------------------------

- **Fixed** - Per-route decorator config now resolves on routes with path parameters and routes added via `include_router`. `SecurityMiddleware` is a `BaseHTTPMiddleware`, so it runs before the router and `scope["route"]` is unset; it resolved the active route by exact-path string comparison (`r.path == request.url.path`), which never matches a templated path like `/items/{id}`. As a result every per-route decorator (`rate_limit`, `max_request_size`, `content_type_filter`, `custom_validation`, `detection_exclusion`, `suspicious_detection`, behavioral rules, …) silently did nothing on parameterised or router-included routes. Route resolution now replicates Starlette's own `route.matches(scope)` matching, so per-route config fires on those routes too. Static, non-parameterised routes are unaffected.

___

v7.2.0 (2026-06-23)
-------------------

Agent-setup clarity, single-source exports, and adoption docs (v7.2.0)
----------------------------------------------------------------------

- **Added** - Clear, actionable agent-setup errors + opt-in strict mode. When `enable_agent=True` but the `guard-agent` package is missing, the middleware now surfaces `pip install fastapi-guard[agent]` instead of the misleading "invalid config / check `agent_api_key`" path - it catches `AgentPackageNotInstalledError` from guard-core 3.2.0. Agent-init failures degrade gracefully by default (they log, set `agent_degraded` - exposed via `agent_stats` - and fire the `on_error(stage="agent_init")` hook), while the new `SecurityConfig.agent_strict=True` re-raises for fail-fast deployments.
- **Added** - `fastapi-guard[agent]` optional-dependency extra that installs `guard-agent`, so the agent is opt-in rather than a hidden requirement.
- **Changed** - `guard.__all__` is now single-sourced from `guard_core.__all__` plus fastapi-guard's two locals (`SecurityMiddleware`, `__version__`) instead of being hand-duplicated, so the two export lists can no longer silently drift; a test enforces it.
- **Docs** - New "Passive to Active" migration guide: a reversible observe → preview → verify → enforce → rollback path for turning enforcement on, including a read-only "would-block preview" to size the blast radius before flipping `passive_mode`.
- **Docs** - Behavioral decorators now document the required wiring step. The behavioral tutorial and the `simple_app` example include `app.state.guard_decorator = guard_deco` - the step that makes decorator rules actually fire - plus how to verify violations (`decorator_violation` event) and trial safely with `passive_mode`.
- **Compatibility** - Requires guard-core 3.2.0 or newer (the agent-setup clarity relies on `AgentPackageNotInstalledError`, introduced there). The test suite filters guard-core's new `ipinfo_*` `DeprecationWarning`.

___

v7.1.1 (2026-05-26)
-------------------

guard-core 3.1.0 compatibility: cloud-provider set typing + lazy-init test alignment (v7.1.1)
---------------------------------------------------------------------------------------------

- **Fixed** - `SecurityMiddleware.refresh_cloud_ip_ranges()` now normalizes `SecurityConfig.block_cloud_providers` to `set[str]` before forwarding it to guard-core's `cloud_handler.refresh_async()` / `refresh()`. guard-core 3.1.0 narrowed the field's type to `set[Literal["AWS", "GCP", "Azure"]]`; because `set` is invariant, forwarding it directly raised a mypy `arg-type` error against the handler's `set[str]` parameter. Runtime behavior is unchanged - the values were always those provider strings.
- **Fixed (tests)** - The Redis-initialization test that asserts eager cloud-IP and geo-IP handler wiring now sets `SecurityConfig(lazy_init=False)` explicitly. guard-core 3.1.0 changed the `lazy_init` default from `False` to `True`, which defers those `initialize_redis()` calls into a background task; the test exercises the eager path and so must opt into it.
- **Compatibility** - Patch-level; no public API change. v7.1.0 declared `guard-core>=3.1.0`, but its CI run completed minutes before guard-core 3.1.0 was published, so two 3.1.0-only changes - `block_cloud_providers` literal typing and the `lazy_init=True` default - went unexercised until now. v7.1.1 brings the adapter source and test suite into line with the guard-core 3.1.0 it already targets. Note: under guard-core's `lazy_init=True` default, cloud-IP and geo-IP caches warm in the background after startup rather than blocking initialization - wire `guard_lifespan` (v7.1.0) or set `SecurityConfig(lazy_init=False)` to restore eager warm-up.
- **Requires** - `guard-core>=3.1.0` (declared as unconstrained `guard-core` in pyproject; documented here for upgrade guidance).

___

v7.1.0 (2026-05-15)
-------------------

ASGI-lifespan-driven warm-up and Starlette body-typing fix (v7.1.0)
-------------------------------------------------------------------

- **Added** - `guard.lifespan.guard_lifespan` and `guard.lifespan.make_lifespan(existing_lifespan=None)` helpers. Wire `app = FastAPI(lifespan=guard_lifespan)` to fully initialize guard-core's security pipeline, agent integrations, OTEL/Logfire providers, Redis connection, and cloud-IP cache during ASGI lifespan startup. First request hits a pre-warmed middleware with zero re-initialization. Backed by a per-`SecurityConfig` shared-state registry (`guard._middleware_state`) - Starlette's middleware-stack architecture would normally create a separate `SecurityMiddleware` instance for the request path (causing duplicate `composite_handler.start()` calls and leaked agent/OTEL worker tasks), but the registry guarantees per-config init runs exactly once and the live request-handling instance adopts the spawned instance's pipeline/agent/event-bus by reference.
- **Added** - `SecurityMiddleware.mark_initialized()`: public method used by the lifespan helpers to record that initialization has completed, so external callers no longer have to reach into the underscore-prefixed `_initialized` attribute.
- **Changed** - `SecurityMiddleware` now backs its per-instance state (security pipeline, composite agent handler, event bus, metrics collector, response factory, validator, bypass handler, behavioral processor) via a module-level `guard._middleware_state` registry keyed by `id(config)`. Multiple `SecurityMiddleware` instances sharing the same `SecurityConfig` (e.g. a lifespan-spawned instance + Starlette's live request-handling instance, or a sub-app mounted middleware) now share state by reference instead of each rebuilding their own copy. Eliminates the `OTEL TracerProvider already set` warning that previously fired on first request when `enable_otel=True` or `enable_logfire=True` and `guard_lifespan` was wired in.
- **Documented** - `SecurityMiddleware.initialize()` is now formally part of the public API for advanced lifespan integration patterns. Without lifespan wiring, fastapi-guard still works correctly: initialization happens lazily on the first request via the existing fallback path.
- **Fixed** - `StarletteGuardResponse.body` now always returns `bytes` instead of leaking `bytes | memoryview` from the underlying Starlette `Response`, silencing a pre-existing mypy invariance error and ensuring downstream code that calls `len()` / slicing on the body sees consistent types.
- **Requires** - `guard-core>=3.1.0` (declared as unconstrained `guard-core` in pyproject; documented here for upgrade guidance). v3.1.0 brings NOSCRIPT-aware rate limiting, `lazy_init=True` as the default, the `cloud_ip_store` factory protocol, and country-code/cloud-provider normalization in decorators and dynamic rules.

___

v7.0.0 (2026-04-29)
-------------------

Fail-secure by default (upstream), agent-stats surface, version reporting (v7.0.0)
----------------------------------------------------------------------------------

- **Breaking (upstream)** - `SecurityConfig.fail_secure` now defaults to `True` (inherited from `guard-core >= 3.0.0`). When any security check raises an unhandled exception, the request is now blocked with HTTP 500 instead of logging and falling through. Bugs in checks that previously slipped past as silent fail-open responses now surface immediately. Restore the old behavior on deployments that depend on it via `SecurityConfig(fail_secure=False)`. Recommended migration: keep the new default, surface any check exceptions in your monitoring, and fix them - the previous default could mask serious bugs. The fastapi-guard major bump tracks this upstream change so deployments see a clear signal.
- **Added** - `SecurityMiddleware.agent_stats` read-only `@property` returning the agent's telemetry buffer state. Returns `{"enabled": False}` when no agent is wired; otherwise returns `{"enabled": True, **agent_handler.get_stats()}` exposing `events_dropped`, `metrics_dropped`, `circuit_breaker_state`, and other agent counters. No caching - fresh on each call. Lets app teams build health endpoints that surface agent-side drops and circuit-breaker trips without scraping the agent directly.
- **Added** - `from guard import __version__` - package version is now exported via `importlib.metadata.version("fastapi-guard")` with a `"0.0.0+unknown"` fallback if the package is not installed (development from source). Pairs with `guard-core >= 3.0.0`'s `SecurityConfig.agent_guard_version` so application code can wire the fastapi-guard version through to the agent for SaaS-side telemetry attribution: `SecurityConfig(agent_guard_version=__version__)`.
- **Compatibility** - `SecurityMiddleware.agent_stats` is purely additive; no existing API was changed. `__version__` was previously absent; reading it before this release returned `None` via missing-attribute fallback in some integrations.

___

v6.0.0 (2026-04-27)
--------------------

CORS routed through SecurityMiddleware via guard_core.cors_handler (v6.0.0)
----------------------------------------------------------------------------

- **Breaking** - Removed `SecurityMiddleware.configure_cors(app, config)`. CORS is now handled inside `SecurityMiddleware`; configure via `SecurityConfig.cors_*` fields and the middleware activates CORS automatically. The security pipeline now runs against `OPTIONS` preflight requests - previously the external Starlette `CORSMiddleware` short-circuited preflights ahead of `SecurityMiddleware`, allowing banned IPs and rate-limited clients to preflight freely.
- **Migration** - Before: `app.add_middleware(SecurityMiddleware, config=config)` + `SecurityMiddleware.configure_cors(app, config)`. After: `app.add_middleware(SecurityMiddleware, config=config)` only.
- **Fixed** - Cross-origin preflight requests to passthrough paths (e.g. `exclude_paths=["/health"]`) now receive a valid CORS response. Preflight handling runs ahead of the passthrough/bypass short-circuit so the browser permission check works for excluded paths.
- **Fixed** - Cross-origin GETs to passthrough/bypass paths now carry CORS headers on their responses, matching the previous outer-CORSMiddleware semantics that the `configure_cors` design provided.
- **Fixed** - `cloud_handler.refresh()` was being called without `await` - the coroutine was never awaited, meaning cloud-IP refreshes silently never completed in production. Surfaced and fixed at root after removing the `[[tool.mypy.overrides]] follow_imports = "skip"` block that had been hiding the type error.
- **Internal** - Removed all three `[[tool.mypy.overrides]]` suppression blocks (`pydantic.*`, `redis.*`, `guard_core.*`). All three packages ship `py.typed` in their current versions; the `follow_imports = "skip"` settings had been masking real type errors. Stripped `[tool.uv.sources] guard-core` local-path block from committed pyproject.toml. pyproject.toml dependency on guard-core remains unconstrained.
- **Requires** - `guard-core>=2.2.0` (declared as unconstrained `guard-core` in pyproject; documented here for upgrade guidance).

___

v5.2.0 (2026-04-25)
-------------------

guard-core 2.0.0 adoption (v5.2.0)
----------------------------------

- **Changed** - `SecurityMiddleware.suspicious_request_counts` is now typed `dict[str, dict[str, int]]` (per-IP, per-category nested counters) to match the guard-core 2.0.0 protocol shape. The middleware itself does not mutate this attribute directly - guard-core's `SuspiciousActivityCheck` owns the writes - so no behavior change is visible to user code that did not reach into this internal field.
- **Changed** - Test fixtures that previously mocked `guard_core.utils.detect_penetration_attempt` and `guard_core.core.checks.implementations.suspicious_activity.detect_penetration_patterns` with raw `(bool, str)` tuples now return `DetectionResult(is_threat=..., trigger_info=...)`, mirroring the new return type from guard-core's detection engine.
- **Compat** - Requires guard-core 2.0.0 or newer. The major-bump in guard-core changes `suspicious_request_counts` to a per-category nested dict, replaces `detect_penetration_attempt` / `detect_penetration_patterns` 2-tuple returns with `DetectionResult`, and migrates the cloud-IP cache namespace. fastapi-guard's middleware was updated to match the new protocol shape; user code that didn't reach into those internals continues to work unchanged.
- **User-visible impact** - None for users on the public API (`SecurityConfig`, `SecurityMiddleware`, `SecurityDecorator`, the 20+ per-route decorators). Users who imported guard-core internals directly (e.g. `detect_penetration_attempt`, `detect_penetration_patterns`, or the raw `suspicious_request_counts` shape) must adapt to the new return type / nested dict - see the guard-core 2.0.0 release notes for the migration guide.

___

v5.1.1 (2026-04-25)
-------------------

Integration fixes for OTel + enrichment pipeline (v5.1.1)
---------------------------------------------------------

- **Fixed** - `SecurityMiddleware.initialize()` is now invoked on the first request via a `_ensure_initialized()` asyncio-lock guard inside `dispatch()`. Previously the method existed but was never called, so `HandlerInitializer.initialize_agent_integrations()` never ran and the composite handler stayed `None`. Without this fix, no OTel span or Logfire log was ever emitted regardless of config.
- **Fixed** - After composite construction, `self.agent_handler` is rebound from the bare `guard-agent` client to the composite. Downstream callers that receive `middleware.agent_handler` (most notably `guard_core.utils.extract_client_ip → send_agent_event`) now route through the composite, so enrichment and OTel see every event instead of the ~13% that happened to go through the pipeline directly.
- **Fixed** - `BehavioralContext` now receives `handler_initializer.behavior_tracker`, matching the guard-core 1.2.1 wiring. This closes the last architectural gap so `guard.behavior.recent_event_count` populates end-to-end when `enable_enrichment=True`.
- **Added** - `tests/test_middleware/test_middleware_lifecycle.py` - regression tests that pin lazy initialization semantics (runs once on first dispatch, no-op when telemetry disabled, single-init under concurrent dispatch) and confirm `behavioral_processor.context.behavior_tracker` is the same object owned by `handler_initializer`.
- **Requires** - `guard-core>=1.2.1` for the matching OTLP endpoint normalization and `BehaviorTracker` wiring fixes. Install the latest with `uv add fastapi-guard` or `pip install -U fastapi-guard guard-core`.
- **User-visible impact** - Users with `enable_otel=True`, `enable_logfire=True`, or `enable_enrichment=True` previously saw silent drops: the middleware never ran `initialize()`, so the composite handler was never constructed and nothing reached OTel, Logfire, or the enricher. After this release the composite is built on the first request and all downstream agent callers receive it, so every event flows through telemetry and enrichment as configured. No `SecurityConfig` changes required.

___

v5.1.0 (2026-04-24)
-------------------

Telemetry pipeline wiring fix (v5.1.0)
--------------------------------------

Adopts guard-core 1.1.0 and fixes a middleware wiring bug that prevented OpenTelemetry, Logfire, and event/metric/check-log muting from seeing anything emitted by the request-path security pipeline.

- **Fixed** - `SecurityMiddleware` previously constructed `SecurityEventBus(agent_handler, ...)` and `MetricsCollector(agent_handler, ...)` directly inside `__init__`, using the bare `guard_agent` handler (or `None`). `HandlerInitializer.initialize_agent_integrations()` then built a `CompositeAgentHandler` that no code path ever reached, because the event bus / metrics collector were frozen on the bare handler from `__init__`. As a result, every event emitted through the request pipeline (`SecurityEventBus.send_middleware_event`) and every request metric bypassed OTel, Logfire, and the configured `muted_event_types` / `muted_metric_types` filter. This release rewires the middleware to call `HandlerInitializer.build_event_bus()` and `.build_metrics_collector()` after `initialize_agent_integrations()` completes, so the composite handler is on the hot path. The dependent contexts (`ResponseContext`, `ValidationContext`, `BypassContext`, `BehavioralContext`) are rebuilt at the same point so they bind to the post-init event bus.
- **Added** - `tests/test_middleware/test_middleware_wiring.py` - four regression tests that pin `middleware.event_bus.agent_handler` and `middleware.metrics_collector.agent_handler` to `CompositeAgentHandler` after `middleware.initialize()` when OTel or Logfire is enabled, and confirm all dependent contexts reference the post-init event bus.
- **Dependencies** - `guard-core>=1.1.0,<2.0.0` (was unpinned).
- **User-visible impact** - Users already setting `enable_otel=True` or `enable_logfire=True` on `SecurityConfig` were previously getting handler-path events only (ip_banned, rate_limited from `ip_ban_manager` / `rate_limit_handler`, etc.) - but never pipeline-path events (`penetration_attempt`, `authentication_failed`, `user_agent_blocked`, `https_enforced`, etc.) or request metrics (`guard.request.duration`, `guard.request.count`, `guard.error.count`). After this release, every event and every metric flows through the composite, which means OTel spans, Logfire logs, and all mute fields (`muted_event_types`, `muted_metric_types`, `muted_check_logs`) work as documented. No `SecurityConfig` changes required; existing configurations produce strictly more telemetry, not less.

___

v5.0.0 (2026-03-26)
-------------------

Major Release (v5.0.0)
------------

- **Guard-Core migration**: FastAPI Guard is now a thin adapter over [guard-core](https://github.com/rennf93/guard-core), the framework-agnostic security engine. All security logic (17 checks, 8 handlers, detection engine) lives in guard-core; this package provides only the FastAPI/Starlette integration layer.
- **Zero breaking changes to public API**: All existing imports (`from guard import SecurityConfig`, `from guard.middleware import SecurityMiddleware`, etc.) continue to work exactly as before.
- **Shared engine across frameworks**: The same security engine now powers [flaskapi-guard](https://github.com/rennf93/flaskapi-guard) and [djangoapi-guard](https://github.com/rennf93/djangoapi-guard), ensuring consistent security behavior across all three frameworks.

___

v4.4.1 (2026-03-16)
-------------------

Bug Fixes (v4.4.1)
------------

- **Per-endpoint rate limit check**: Fixed rate limit check to properly evaluate endpoint-specific rate limits. Previously, the rate limit check was only evaluating global rate limits.

___

v4.4.0 (2026-03-15)
-------------------

New Features (v4.4.0)
------------

- **Configurable cloud IP refresh interval**: New `cloud_ip_refresh_interval` config field (default: 3600s, valid range: 60-86400s) allows tuning how often cloud provider IP ranges are refreshed. The interval is propagated to Redis TTL for cache consistency.
- **Change detection logging for cloud IP refreshes**: When cloud IP ranges are refreshed, additions and removals are logged per provider (e.g., `+12 added, -3 removed`), providing visibility into IP range mutations.
- **Context-aware detection engine**: Suspicious pattern rules are now tagged with applicable input contexts (`query_param`, `url_path`, `header`, `request_body`). Patterns are only evaluated against relevant input sources, reducing false positives.
- **Structured JSON logging**: New `log_format="json"` config option outputs logs as structured JSON (`{"timestamp": "...", "level": "...", "logger": "...", "message": "..."}`), enabling integration with log aggregation systems (ELK, Datadog, CloudWatch).
- **Per-provider `last_updated` timestamps**: `CloudManager` now tracks when each provider's IP ranges were last refreshed via `cloud_handler.last_updated["AWS"]`, returning `datetime | None`.

___

v4.3.1 (2026-03-11)
-------------------

Bug Fixes (v4.3.1)
------------

- **Geographic rate limit check**: Fixed geo-based rate limiting by implementing the missing `_check_geo_rate_limit` method in `RateLimitCheck`. Previously, geo rate limits configured via the `@security.geo_rate_limit` decorator were stored but never enforced. The rate limit pipeline now correctly evaluates geo-based limits at priority 3 (after endpoint-specific and route-specific limits).
- **Geo rate limit decorator**: Fixed `RateLimitingMixin.geo_rate_limit` decorator to store limits on `route_config.geo_rate_limits` instead of incorrectly serializing them into `required_headers`.
- **IPInfo country whitelist fail-closed**: When `whitelist_countries` is configured and a client's country cannot be determined, `IPInfoManager.check_country_access` now correctly blocks the request (fail-closed) instead of allowing it through.

Enhancements (v4.3.1)
------------

- **Timezone-aware time windows**: Time window restrictions now support configurable timezones via the `timezone` field in `time_restrictions`. Uses `ZoneInfo` for proper timezone handling with a safe fallback to UTC for invalid timezone strings.
- **Geo rate limit RouteConfig support**: Added `geo_rate_limits` attribute to `RouteConfig` for proper type-safe storage of geographic rate limit configurations.

___

v4.3.0 (2026-03-10)
-------------------

Bug Fixes (v4.3.0)
------------

- **Whitelisted IP bypass**: Whitelisted IPs now correctly bypass rate limiting, cloud provider blocking, user agent filtering, and suspicious activity detection checks. Previously, the whitelist flag was only checked during IP security validation but not propagated to downstream security checks.

Enhancements (v4.3.0)
------------

- **Version bump helper**: Added `make bump-version VERSION=x.y.z` command and `.github/scripts/bump_version.py` script to automate version updates across all project files (pyproject.toml, .mike.yml, versions.json, docs/index.md, changelogs).

CI/CD (v4.3.0)
------------

- **Docker actions**: Bumped `docker/login-action` from 3 to 4 and `docker/setup-compose-action` from 1 to 2.
- **Pre-commit**: Simplified pre-commit checks in scheduled lint workflow and disabled semgrep in pre-commit configuration.

___

v4.2.2 (2025-12-02)
-------------------

Support/Compatibility (v4.2.2)
------------

- **Python 3.14**: Added support for Python 3.14.

___

v4.2.1 (2025-11-16)
-------------------

Bug Fixes (v4.2.1)
------------

- **IPInfo redirect URLs**: IPInfo API sometimes responds with 302 code, and by not handling the redirect, the database would not be downloaded. Now, `IPInfoManager` class follows redirects.

___

v4.2.0 (2025-10-16)
-------------------

Internal Refactoring (No Breaking Changes) (v4.2.0)
------------

**Major architectural transformation** completed (v4.2.0):

- **Middleware Refactoring**: Broke down `middleware.py` from monolithic file into modular architecture.
- **Maintainability Improvement**: Improved from MI 0.00 (Rank C - "unmaintainable") to MI 54.51 (Rank A)
- **Complexity Reduction**: Average complexity reduced from ~15 to 2.35 (84.3% improvement)
- **Code Reduction**: middleware.py reduced by 77.4% through modular extraction
- **Test Coverage**: Maintained at 100% throughout refactoring
- **Zero Breaking Changes**: All public APIs remain unchanged

New Internal Architecture (`guard/core/`) (v4.2.0)
------------

There are now 9 specialized modules (all achieving Rank A maintainability, MI 56-82):

1. **`checks/`** - Security check implementations using Chain of Responsibility pattern
   - `SecurityCheck` base class
   - `SecurityCheckPipeline` for orchestration
   - 17 check implementations in `implementations/`

2. **`events/`** - Event system for middleware actions
   - `SecurityEventBus` for centralized event dispatching
   - `MetricsCollector` for request metrics collection

3. **`initialization/`** - Handler initialization logic
   - `HandlerInitializer` for centralized Redis, Agent, and handler setup

4. **`responses/`** - Response handling
   - `ErrorResponseFactory` for response creation and processing
   - `ResponseContext` for dependency injection

5. **`routing/`** - Routing and decorator resolution
   - `RouteConfigResolver` for route configuration
   - `RoutingContext` for dependency injection

6. **`validation/`** - Request validation utilities
   - `RequestValidator` for HTTPS checks, proxy validation, time windows
   - `ValidationContext` for dependency injection

7. **`bypass/`** - Security bypass handling
   - `BypassHandler` for passthrough and bypass logic
   - `BypassContext` for dependency injection

8. **`behavioral/`** - Behavioral rule processing
   - `BehavioralProcessor` for usage and return rules
   - `BehavioralContext` for dependency injection

Benefits (v4.2.0)
------------

- **Faster Development**: Faster feature additions
- **Better Testability**: Each module independently testable
- **Improved Performance**: Better code organization and caching
- **Maintainable Codebase**: Single Responsibility Principle applied throughout

Migration Notes (v4.2.0)
------------

**For Users**: No migration needed - all existing code works unchanged
**For Contributors**: See `ARCHITECTURE_CHANGES.md` for detailed module breakdown

**Important**: The `guard/core/*` modules are internal implementation details. Always import from public API.

___

v4.1.2 (2025-09-12)
-------------------

Enhancements (v4.1.2)
------------

- Added dynamic rule updated event type.

___

v4.1.0 (2025-09-07)
-------------------

New Features (v4.1.0)
------------

- **Enhanced Security Headers**: Added 5 new default security headers following OWASP best practices:
  - `X-Permitted-Cross-Domain-Policies: none` - Restricts Adobe Flash cross-domain access
  - `X-Download-Options: noopen` - Prevents file download execution in Internet Explorer
  - `Cross-Origin-Embedder-Policy: require-corp` - Controls cross-origin resource embedding
  - `Cross-Origin-Opener-Policy: same-origin` - Controls cross-origin window interactions
  - `Cross-Origin-Resource-Policy: same-origin` - Controls cross-origin resource access
- **Security Validation Framework**: Comprehensive input validation for all header configurations
- **Advanced CORS Validation**: Runtime validation and logging for CORS misconfiguration attempts
- **Security Event Logging**: Enhanced logging for security violations and configuration warnings

Security Fixes (v4.1.0)
---------

- Fixed header injection vulnerability in SecurityHeadersManager - preventing injection attacks via newlines and control characters
- Enhanced CORS security - wildcard origins (`*`) now properly blocked when credentials are enabled to prevent security bypass
- Implemented thread-safe singleton pattern with double-checked locking to prevent race conditions in multi-threaded environments
- Secure cache key generation using SHA256 hashing to prevent cache poisoning attacks
- Added CSP unsafe directive validation - warnings for `'unsafe-inline'` and `'unsafe-eval'` directives
- HSTS preload validation - ensures preload requirements (max_age ≥ 31536000, includeSubDomains) are met
- Input validation for all header values - sanitization of control characters and length limits (8192 bytes)

Improvements (v4.1.0)
------------

- **Performance**: Optimized cache key generation using SHA256 with path normalization
- **Reliability**: Thread-safe singleton implementation prevents multiple instances in concurrent environments
- **Security**: All header values now validated against injection attacks, newlines, and excessive length
- **Monitoring**: Improved security event logging for better observability and debugging
- **Documentation**: Updated security headers documentation with new features and best practices

___

v4.0.3 (2025-08-09)
-------------------

Bug Fixes (v4.0.3)
---------

- **Logging Configuration Fix**: Fixed `custom_log_file` configuration being ignored - file logging now works correctly
- **Logging Behavior**: File logging is now truly optional - only enabled when `custom_log_file` is explicitly set
- **Namespace Consistency**: All FastAPI Guard components now use consistent `fastapi_guard.*` logger namespace hierarchy
  - Root logger: `fastapi_guard`
  - Handlers: `fastapi_guard.handlers.{component}`
  - Decorators: `fastapi_guard.decorators.{component}`
  - Detection Engine: `fastapi_guard.detection_engine`
- **Console Output**: Console logging is now always enabled for visibility, regardless of file logging configuration
- **Passive Mode Enhancement**: Fixed passive mode to properly log without blocking for all security checks including rate limiting, suspicious patterns, and decorator violations

Improvements (v4.0.3)
------------

- **Logger Isolation**: FastAPI Guard logs are now properly isolated from user application logs
- **Test Compatibility**: Logger propagation enabled for better test framework integration
- **Documentation**: Updated all logging documentation to reflect actual behavior
- **Passive Mode Consistency**: All security checks now properly respect passive mode - logging violations without blocking requests
- **Enhanced Logging Context**: Improved log messages with better context for passive mode operations, including trigger information for suspicious patterns

___

v4.0.2 (2025-08-07)
-------------------

New Features (v4.0.2)
------------

- **Sus Patterns Handler Overhaul**: Complete redesign of the suspicious patterns detection system with modular architecture
  - **Pattern Compiler**: Safe regex execution with configurable timeouts to prevent ReDoS attacks
  - **Content Preprocessor**: Heuristic content truncation that searches the trimmed bytes for known attack-pattern matches and preserves them in the retained slice
  - **Semantic Analyzer**: Heuristic-based detection using TF-IDF and n-gram analysis for obfuscated attacks
  - **Performance Monitor**: Tracks regex pattern execution times and warns when an individual pattern exceeds the configured slow-pattern threshold (slow-pattern monitoring, not request-anomaly detection)
  - **Enhanced Detection API**: Rich detection results with threat scores, detailed threat information, and performance metrics
  - **Lazy Component Initialization**: Detection components only load when explicitly configured
  - **Comprehensive Configuration**: New `detection_*` configuration options for fine-tuning all components

Improvements (v4.0.2)
------------

- **Pattern Matching Performance**: Timeout protection prevents slow patterns from blocking requests
- **Detection Accuracy**: Multi-layered approach combines regex patterns with semantic analysis
- **Memory Efficiency**: Configurable limits on content length and pattern tracking
- **Observability**: Detailed performance metrics and slow pattern identification
- **Backward Compatibility**: Legacy `detect_pattern_match` API maintained for smooth migration
- **Agent Integration**: Automatic telemetry for pattern detection events and performance metrics

___

v3.0.2 (2025-07-23)
-------------------

Security Fixes (v3.0.2)
------------

- **IMPORTANT**: Enhanced ReDoS prevention - Prevent regex bypass due to length limitations on pattern regex. (GHSA-rrf6-pxg8-684g)
- **CVE ID**: CVE-2025-54365
- Added timeout to avoid catastrophical backtracking and/or regex bypass by length limitation expression.
- Added new `regex_timeout` parameter to `SecurityConfig` to allow for custom timeout for regex pattern matching.

___

v3.0.1 (2025-07-07)
-------------------

Security Fixes (v3.0.1)
------------

- **IMPORTANT**: Prevented ReDoS (Regular Expression Denial of Service - CWE-1333) attacks by replacing unbounded regex quantifiers with bounded ones. (GHSA-j47q-rc62-w448)
- **CVE ID**: CVE-2025-53539

___

v3.0.0 (2025-06-21)
-------------------

New Features (v3.0.0)
------------

- **Security Decorators**: Added comprehensive route-level security decorator system
  - `SecurityDecorator` class combining all security capabilities
  - Access control decorators for IP filtering, geographic restrictions, and cloud provider blocking
  - Authentication decorators for HTTPS enforcement, auth requirements, and API key validation
  - Rate limiting decorators with custom limits and geographic rate limiting
  - Threshold-based behavior decorators: per-IP request counting, response-pattern matching, and suspicious-frequency triggers (deterministic threshold matching, not learning-based)
  - Content filtering decorators for content type validation, size limits, and user agent blocking
  - Advanced decorators for time windows, suspicious detection, and honeypot detection
  - Route-specific configuration that can override global middleware settings
  - Seamless integration with existing SecurityMiddleware
- **Behavior Manager**: Added threshold-based behavior tracking and monitoring
  - `BehaviorTracker` for tracking per-IP and per-endpoint request patterns
  - `BehaviorRule` for defining threshold-based behavior rules
  - Support for endpoint usage tracking, return pattern matching, and frequency-threshold detection
  - Multiple pattern formats including JSON paths, regex, and status codes
  - Automated actions (ban, alert, log, throttle) when configured thresholds are exceeded
  - Redis integration for distributed behavior-counter storage

___

v2.1.3 (2025-06-20)
-------------------

Bug Fixes (v2.1.3)
---------

- Fixed IPv6 address support throughout the project - PR [#51](https://github.com/rennf93/fastapi-guard/pull/51) - Issue [#50](https://github.com/rennf93/fastapi-guard/issues/50)

___

v2.1.2 (2025-05-27)
-------------------

Improvements (v2.1.2)
------------

- Switched from Poetry to uv for package management

___

v2.1.1 (2025-05-08)
-------------------

Bug Fixes (v2.1.1)
---------

- Fixed `custom_response_modifier` implementation.

___

v2.1.0 (2025-05-08)
-------------------

Improvements (v2.1.0)
------------

- **Rate Limiting**: Replaced fixed window rate limiting with true sliding window algorithm
- Added atomic Redis Lua script for distributed rate limiting
- Improved timestamp tracking for more accurate request counting
- Fixed edge cases in rate limiting that could cause unexpected 429 errors

___

v2.0.0 (2025-05-05)
-------------------

Security Fixes (v2.0.0)
--------------

- **IMPORTANT**: Fixed Remote Header Injection vulnerability via X-Forwarded-For manipulation (GHSA-77q8-qmj7-x7pp)
- **CVE ID**: CVE-2025-46814
- Added secure client IP extraction with trusted proxy validation
- Added new configuration parameters for proxy security:
  - `trusted_proxies`: List of trusted proxy IPs or CIDR ranges
  - `trusted_proxy_depth`: Configurable proxy chain depth
  - `trust_x_forwarded_proto`: Option to trust X-Forwarded-Proto header

New Features (v2.0.0)
------------

- IPInfo is now completely optional, you can implement your own `GeoIPHandler`
- Added protocol-based design for customizable geographical IP handling
- Introduced `GeoIPHandler` protocol allowing custom implementations
- Separated protocol definitions into dedicated modules

Improvements (v2.0.0)
------------

- Deprecated `ipinfo_token` and `ipinfo_db_path` in favor of `geo_ip_handler`
- Improved type safety and code readability
- Added runtime type checking for custom GeoIP handlers

___

v1.5.0 (2025-05-01)
-------------------

Improvements (v1.5.0)
------------

- IpInfo token is now only required when using country filtering or cloud blocking
- Performance: Selective loading of IP geolocation database and cloud IP ranges
- Only download/process IP geolocation data when country filtering is configured
- Only fetch cloud provider IP ranges when cloud blocking is enabled
- Reduced startup time and memory usage when not using all security features

___

v1.4.0 (2025-04-30)
-------------------

New Features (v1.4.0)
------------

- Added configurable logging levels for normal and suspicious requests
- Enhanced log_activity function to support all logging levels
- Added ability to completely disable request logging

Improvements (v1.4.0)
------------

- Improved performance by allowing complete disabling of normal request logging
- Better log level control for different environments (dev/prod)

___

v1.3.2 (2025-04-27)
-------------------

New Features (v1.3.2)
------------

- Created an interactive [FastAPI Guard Playground](https://playground.fastapi-guard.com)
- Added `passive_mode` option to log suspicious activity without blocking requests
- Enhanced `detect_penetration_attempt` function to return trigger information

___

v1.2.2 (2025-04-07)
-------------------

Improvements (v1.2.2)
------------

- Added an empty `py.typed`
- Fixed the `package_data` configuration in `setup.py`
- Added `mypy` configuration to `pyproject.toml`
- Added `MANIFEST.in`

___

v1.2.1 (2025-04-05)
-------------------

New Features (v1.2.1)
------------

- Added new pattern management methods to `SusPatternsManager`:
  - `get_default_patterns()` and `get_custom_patterns()` for separate pattern access
  - `get_default_compiled_patterns()` and `get_custom_compiled_patterns()` for separate compiled pattern access
- Enhanced `remove_pattern()` method to return success/failure status

Improvements (v1.2.1)
------------

- Fixed issue with default pattern removal in `SusPatternsManager`
- Improved pattern separation between default and custom patterns

___

v1.2.0 (2025-04-04)
-------------------

New Features (v1.2.0)
------------

- Added dedicated `RateLimitManager` for improved rate limiting functionality
- TTLCache-based in-memory rate limiting still available
- Extended Redis support for distributed rate limiting

Improvements (v1.2.0)
------------

- Fixed rate limiting logic to properly handle rate limiting
- Standardized Singleton pattern across all handlers
- Added new `keys`and `delete_pattern` methods to `RedisManager` for easy key/pattern retrieval/cleanup

___

v1.1.0 (2025-03-21)
-------------------

New Features (v1.1.0)
------------

- Added proper typing throughout the codebase
- Added custom Docker container for example app
- Added better Docker Compose support

Improvements (v1.1.0)
------------

- Fixed multiple typing issues across test files
- Improved documentation for Docker container usage
- Enhanced serialization of Redis data

___

v1.0.0 (2025-02-19)
-------------------

New Features (v1.0.0)
------------

- Added Redis integration for distributed state management

Improvements (v1.0.0)
------------

- Improved tests & testing coverage (100% coverage)

___

v0.4.0 (2025-02-16)
-------------------

New Features (v0.4.0)
------------

- Added `db_path` parameter to `IPInfoManager` for custom database locations

Improvements (v0.4.0)
------------

- Improved IPInfo database handling with local caching

Bug Fixes (v0.3.4)
---------

- Fixed Azure IP ranges download by adding proper User-Agent headers ([#19](https://github.com/rennf93/fastapi-guard/pull/19))
- Fixed cloud provider validation logic to properly filter invalid entries
- Resolved test coverage gaps on all test files

___

v0.3.4 (2025-01-26)
-------------------

Bug Fixes (v0.3.3)
---------

- Fixed issue with accepted `Headers` on `Swagger UI` access/requests.

___

v0.3.3 (2024-12-14)
-------------------

Bug Fixes (v0.3.2)
---------

- Fixed package structure to properly include all required modules
- Resolved import issues with handlers package
- Improved package installation reliability

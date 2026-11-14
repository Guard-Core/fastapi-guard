# noqa
"""
Vulture whitelist for FastAPI Guard.

This file contains false positive suppressions for vulture.
Add items here that are used but vulture incorrectly reports as unused.
This file is excluded from linting.
"""

import typing

_ = typing


# FastAPI specific - these are used by FastAPI's dependency injection
# and may appear unused to static analysis
app
middleware
exception_handler
on_event
get
post
put
delete
patch
options
head

# Pydantic model fields - these are used but may appear unused
Config
Field
validator
root_validator
model_config
field_validator
model_validator

# Test fixtures, parameters and pytest specific
fixture
mark
parametrize
raises
warns
deprecated_call
approx
skip
xfail
usefixtures
filterwarnings
cleanup_ipban_singleton
cleanup_ipinfo_singleton
cleanup_singleton
cleanup_suspatterns_singleton
mock_hour
expected_fields
missing_header
reset_state
clean_rate_limiter
reset_headers_manager
exc_tb
exc_type
exc_val

# Async context managers and generators
__aenter__
__aexit__
__aiter__
__anext__
asend
athrow
aclose

# Protocol methods that may be implemented but not directly called
__getitem__
__setitem__
__delitem__
__contains__
__len__
__iter__
__next__
__reversed__
__missing__

# Redis and caching related
redis_client
cache_key
cache_prefix
cache_ttl

# Security headers and middleware specific
security_headers
custom_headers
cors_origins
trusted_hosts

# Type hints and typing related
TypeVar
Generic
Protocol
TypedDict
Literal
Any
NoReturn
ClassVar

# Logging related
debug
info
warning
error
critical
exception
log

kwargs

# Common test helpers and mocks
mock
patch
MagicMock
AsyncMock
PropertyMock
call
call_args
call_args_list
called
call_count

# FastAPI Guard specific patterns
block_duration
allowed_hosts
auto_ban_threshold
global_rate_limit
custom_rate_limit_func
whitelist_mode
blacklist_mode
ip_whitelist
ip_blacklist
request_id
attack_detected
penetration_attempt
intrusion_attempt

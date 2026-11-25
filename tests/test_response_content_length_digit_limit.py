from collections.abc import AsyncIterator

import pytest
from starlette.responses import StreamingResponse

from guard.adapters import StarletteGuardResponse


async def _chunks() -> AsyncIterator[bytes]:
    yield b"a"
    yield b"b"


async def _prefix(declared: str) -> bytes:
    response = StreamingResponse(_chunks(), headers={"content-length": declared})
    return await StarletteGuardResponse(response).read_body_prefix(1 << 20)


async def test_a_declared_length_within_the_cap_reads_the_stream_to_its_end() -> None:
    assert await _prefix("2") == b"ab"


@pytest.mark.parametrize("digits", [4300, 4301])
async def test_a_declared_length_past_the_cap_stops_at_the_first_chunk(
    digits: int,
) -> None:
    assert await _prefix("9" * digits) == b"a"


async def test_an_all_zero_declared_length_past_the_limit_is_refused() -> None:
    assert await _prefix("0" * 4301) == b"a"

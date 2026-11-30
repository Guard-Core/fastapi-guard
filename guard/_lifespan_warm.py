from collections.abc import Awaitable, Callable

from starlette.types import Message, Send


def warm_before_startup_complete(
    send: Send, warm: Callable[[], Awaitable[None]]
) -> Send:
    async def warming_send(message: Message) -> None:
        if message["type"] == "lifespan.startup.complete":
            await warm()
        await send(message)

    return warming_send


def stop_before_shutdown_complete(
    send: Send, stop: Callable[[], Awaitable[None]]
) -> Send:
    async def stopping_send(message: Message) -> None:
        if message["type"] == "lifespan.shutdown.complete":
            await stop()
        await send(message)

    return stopping_send

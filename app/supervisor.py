"""In-process supervision for clean Telegram polling restarts."""

import asyncio
from collections.abc import Callable


async def _request_polling_stop(dispatcher, polling_task: asyncio.Task) -> None:
    if polling_task.done():
        return
    try:
        await dispatcher.stop_polling()
    except RuntimeError:
        # aiogram raises if stop_polling wins the race with start_polling before
        # its running lock is acquired. Cancelling that not-yet-started task is
        # safe; our explicit bot-session cleanup still runs below.
        polling_task.cancel()


async def _wait_polling(polling_task: asyncio.Task) -> None:
    try:
        await polling_task
    except asyncio.CancelledError:
        # Suppress only a cancellation of the polling task itself (for example
        # the startup race above). If the supervisor was cancelled, the task is
        # not necessarily cancelled and the original cancellation must propagate.
        if not polling_task.cancelled():
            raise


class BotSupervisor:
    """Run one polling generation at a time and recreate bot resources on request.

    aiogram's start_polling closes the bot session by default. We explicitly
    disable that behavior, stop and await the old polling task, close the old
    session ourselves, and only then construct the next generation.
    """

    def __init__(
        self,
        bot_factory: Callable,
        dispatcher_factory: Callable,
    ):
        self._bot_factory = bot_factory
        self._dispatcher_factory = dispatcher_factory
        self._requests: asyncio.Queue[str] = asyncio.Queue()
        self._stopping = False

    def request_restart(self) -> None:
        if not self._stopping:
            self._requests.put_nowait("restart")

    def stop(self) -> None:
        if self._stopping:
            return
        self._stopping = True
        self._requests.put_nowait("stop")

    async def run(self) -> None:
        while not self._stopping:
            action = await self._run_generation()
            if action == "stop":
                break
            # A restart request starts a fresh Bot, Dispatcher, FSM storage,
            # and polling task. Traffic and background scheduling are supervised
            # separately so their persistent tasks survive polling generations.

    async def _run_generation(self) -> str:
        bot = self._bot_factory()
        dispatcher = self._dispatcher_factory()
        polling_task = asyncio.create_task(
            dispatcher.start_polling(
                bot,
                handle_signals=False,
                close_bot_session=False,
                tasks_shutdown_timeout=5,
            )
        )
        request_task = asyncio.create_task(self._requests.get())
        try:
            done, _ = await asyncio.wait(
                {polling_task, request_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if request_task in done:
                action = request_task.result()
                if action == "stop" or self._stopping:
                    return "stop"
                await _request_polling_stop(dispatcher, polling_task)
                await _wait_polling(polling_task)
                return "restart"

            # If polling exits on its own, propagate any exception and let the
            # process supervisor (systemd/Docker) handle an unexpected failure.
            await _wait_polling(polling_task)
            return "stop"
        finally:
            try:
                if not request_task.done():
                    request_task.cancel()
                if not polling_task.done():
                    await _request_polling_stop(dispatcher, polling_task)
                await _wait_polling(polling_task)
                await asyncio.gather(request_task, return_exceptions=True)
            finally:
                # close_bot_session=False above makes this explicit cleanup
                # necessary on both requested restarts and shutdown.
                await bot.session.close()

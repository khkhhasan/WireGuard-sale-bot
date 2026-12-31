import asyncio

import pytest

from app.supervisor import BotSupervisor


class FakeSession:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True


class FakeBot:
    def __init__(self):
        self.session = FakeSession()


class FakeDispatcher:
    def __init__(self, harness):
        self.harness = harness
        self.stopped = False
        self._stop = asyncio.Event()

    async def start_polling(self, bot, **kwargs):
        self.harness.active += 1
        self.harness.max_active = max(self.harness.max_active, self.harness.active)
        self.harness.started.put_nowait((self, bot, kwargs))
        try:
            await self._stop.wait()
        finally:
            self.harness.active -= 1

    async def stop_polling(self):
        self.stopped = True
        self._stop.set()


class Harness:
    def __init__(self):
        self.started = asyncio.Queue()
        self.active = 0
        self.max_active = 0
        self.bots = []
        self.dispatchers = []

    def make_bot(self):
        bot = FakeBot()
        self.bots.append(bot)
        return bot

    def make_dispatcher(self):
        dispatcher = FakeDispatcher(self)
        self.dispatchers.append(dispatcher)
        return dispatcher


@pytest.mark.asyncio
async def test_restart_stops_old_poller_and_closes_old_session():
    harness = Harness()
    supervisor = BotSupervisor(harness.make_bot, harness.make_dispatcher)
    run_task = asyncio.create_task(supervisor.run())

    first_dispatcher, first_bot, first_kwargs = await asyncio.wait_for(
        harness.started.get(), timeout=2
    )
    assert first_kwargs["close_bot_session"] is False
    assert first_kwargs["handle_signals"] is False

    supervisor.request_restart()
    second_dispatcher, second_bot, _ = await asyncio.wait_for(
        harness.started.get(), timeout=2
    )
    assert first_dispatcher.stopped
    assert first_bot.session.closed
    assert not second_bot.session.closed
    assert harness.active == 1
    assert harness.max_active == 1

    supervisor.stop()
    await asyncio.wait_for(run_task, timeout=2)
    assert second_dispatcher.stopped
    assert second_bot.session.closed
    assert harness.active == 0

import asyncio

import pytest
from aiogram import Dispatcher

from app.bot import (
    admin_refresh_callback,
    admin_test_mikrotik_callback,
    make_dispatcher,
    router,
)
from app.supervisor import BotSupervisor


def _handler_count(item) -> int:
    return sum(
        len(observer.handlers)
        for router_item in (item, *item.sub_routers)
        for observer in router_item.observers.values()
    )


def test_dispatcher_factory_supports_repeated_restarts():
    first = make_dispatcher()
    second = make_dispatcher()

    assert first is not second
    assert first.storage is not second.storage
    assert router.parent_router is None
    assert len(first.sub_routers) == len(second.sub_routers) == 1
    assert first.sub_routers[0] is not second.sub_routers[0]
    assert first.sub_routers[0] is not router
    assert second.sub_routers[0] is not router
    assert first.sub_routers[0].parent_router is first
    assert second.sub_routers[0].parent_router is second
    assert _handler_count(first.sub_routers[0]) == _handler_count(router)
    assert _handler_count(second.sub_routers[0]) == _handler_count(router)
    assert any(
        handler.callback is admin_refresh_callback
        for handler in second.sub_routers[0].callback_query.handlers
    )


def test_mikrotik_connection_test_handler_is_registered():
    assert any(
        handler.callback is admin_test_mikrotik_callback
        for handler in router.callback_query.handlers
    )


class _Session:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True


class _Bot:
    def __init__(self):
        self.session = _Session()


@pytest.mark.asyncio
async def test_real_aiogram_restart_keeps_one_poller(monkeypatch):
    """Use real aiogram polling lifecycle with only the network poll stubbed."""
    started = asyncio.Queue()
    active = 0
    max_active = 0

    async def fake_polling(self, bot, **kwargs):
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        started.put_nowait(self)
        try:
            await asyncio.Future()
        finally:
            active -= 1

    # Dispatcher.start_polling/stop_polling and its router lifecycle are real;
    # replacing _polling avoids contacting Telegram in the test suite.
    monkeypatch.setattr(Dispatcher, "_polling", fake_polling)
    supervisor = BotSupervisor(_Bot, make_dispatcher)
    run_task = asyncio.create_task(supervisor.run())

    first = await asyncio.wait_for(started.get(), timeout=2)
    supervisor.request_restart()
    second = await asyncio.wait_for(started.get(), timeout=2)

    assert first is not second
    assert first.sub_routers[0] is not second.sub_routers[0]
    assert active == 1
    assert max_active == 1

    supervisor.stop()
    await asyncio.wait_for(run_task, timeout=2)
    assert active == 0
    assert max_active == 1

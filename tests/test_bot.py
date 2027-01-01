import asyncio
import logging
from types import SimpleNamespace

import pytest
from aiogram import Dispatcher

from app.bot import (
    admin_order_approve_callback,
    admin_refresh_callback,
    admin_test_mikrotik_callback,
    admin_test_selected_mikrotik_server,
    make_dispatcher,
    router,
    send_config,
    wallet_buy_callback,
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


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "expected_ssl"), [("api", False), ("ssl", True)])
async def test_per_server_connection_test_preserves_selected_transport(
    monkeypatch, method, expected_ssl
):
    server = SimpleNamespace(id=7, host="192.0.2.7")

    class ServerSession:
        async def get(self, _model, server_id):
            assert server_id == 7
            return server

    monkeypatch.setattr(
        "app.bot.SessionLocal", lambda: _SessionContext(ServerSession())
    )
    monkeypatch.setattr("app.bot.is_admin", lambda user_id: user_id == 1)
    calls = []

    async def fake_check(received_server, use_ssl):
        calls.append((received_server, use_ssl))

    monkeypatch.setattr("app.bot.check_mikrotik_server_connection", fake_check)
    bot = _RecordingBot()
    callback = _RecordingCallback(
        bot,
        user_id=1,
        data=f"admin:mikrotik_server_test:7:{method}",
    )

    await admin_test_selected_mikrotik_server(callback)

    assert calls == [(server, expected_ssl)]
    assert "✅" in callback.message.answers[-1][0]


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


_TEST_CONFIG = "[Interface]\nPrivateKey = test-private-key\n"
_TEST_URI = (
    "wireguard://test-private-key%2B%2F%3D@vpn.example.com:51820?"
    "publickey=server-key&address=10.8.0.2%2F32"
)


def _patch_config_payloads(monkeypatch):
    monkeypatch.setattr("app.bot.build_config", lambda _service: _TEST_CONFIG)
    monkeypatch.setattr("app.bot.build_wireguard_uri", lambda _service: _TEST_URI)


class _RecordingBot:
    def __init__(self):
        self.documents = []
        self.messages = []

    async def send_document(self, *args, **kwargs):
        chat_id = kwargs.get("chat_id", args[0] if args else None)
        document = kwargs.get("document", args[1] if len(args) > 1 else None)
        self.documents.append((chat_id, document, kwargs))

    async def send_message(self, *args, **kwargs):
        chat_id = kwargs.get("chat_id", args[0] if args else None)
        text = kwargs.get("text", args[1] if len(args) > 1 else None)
        self.messages.append((chat_id, text, kwargs))


class _RecordingMessage:
    def __init__(self, bot, chat_id=-100500):
        self.bot = bot
        self.chat_id = chat_id
        self.from_user = SimpleNamespace(id=42)
        self.answers = []
        self.edits = []

    async def answer(self, text, **kwargs):
        self.answers.append((text, kwargs))

    async def edit_text(self, text, **kwargs):
        self.edits.append((text, kwargs))


class _RecordingCallback:
    def __init__(self, bot, user_id, data, chat_id=-100500):
        self.bot = bot
        self.from_user = SimpleNamespace(id=user_id)
        self.data = data
        self.message = _RecordingMessage(bot, chat_id=chat_id)
        self.message.from_user = self.from_user
        self.answers = []

    async def answer(self, *args, **kwargs):
        self.answers.append((args, kwargs))


class _SessionContext:
    def __init__(self, session):
        self.session = session

    async def __aenter__(self):
        return self.session

    async def __aexit__(self, *_args):
        return False


class _AdminSession:
    def __init__(self, service):
        self.service = service

    async def execute(self, _query):
        return SimpleNamespace(
            scalar_one_or_none=lambda: self.service
        )


def _patch_wallet_purchase(monkeypatch, service):
    monkeypatch.setattr(
        "app.bot.SessionLocal", lambda: _SessionContext(SimpleNamespace())
    )

    async def fake_ensure_user(_user):
        return None

    async def fake_purchase(*_args, **_kwargs):
        return service

    monkeypatch.setattr("app.bot.ensure_user", fake_ensure_user)
    monkeypatch.setattr("app.bot.wallet_purchase", fake_purchase)


def _patch_admin_order(monkeypatch, service, order):
    session = _AdminSession(service)
    monkeypatch.setattr(
        "app.bot.SessionLocal", lambda: _SessionContext(session)
    )

    async def fake_approve(*_args):
        return order

    monkeypatch.setattr("app.bot.approve_order", fake_approve)
    monkeypatch.setattr("app.bot.is_admin", lambda user_id: user_id == 1)


@pytest.mark.asyncio
async def test_send_config_sends_both_artifacts_only_to_owner(monkeypatch):
    _patch_config_payloads(monkeypatch)
    bot = _RecordingBot()
    service = SimpleNamespace(user_id=42, service_ref="SVC-TEST")

    await send_config(bot, service, owner_id=42)

    assert len(bot.documents) == 1
    document_chat, document, _ = bot.documents[0]
    assert document_chat == 42
    assert document.data == _TEST_CONFIG.encode()
    assert document.filename == "SVC-TEST.conf"
    assert "Private Key" in bot.documents[0][2]["caption"]
    assert bot.documents[0][2]["protect_content"] is False
    assert len(bot.messages) == 1
    message_chat, text, kwargs = bot.messages[0]
    assert message_chat == 42
    assert text == _TEST_URI
    assert kwargs["parse_mode"] is None
    assert kwargs["protect_content"] is False
    assert kwargs["disable_web_page_preview"] is True


@pytest.mark.asyncio
async def test_send_config_rejects_owner_mismatch_before_decrypting(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "app.bot.build_config", lambda _service: calls.append("config")
    )
    monkeypatch.setattr(
        "app.bot.build_wireguard_uri", lambda _service: calls.append("uri")
    )
    bot = _RecordingBot()
    service = SimpleNamespace(user_id=42, service_ref="SVC-TEST")

    with pytest.raises(PermissionError):
        await send_config(bot, service, owner_id=99)

    assert calls == []
    assert bot.documents == []
    assert bot.messages == []


@pytest.mark.asyncio
async def test_wallet_purchase_delivers_to_owner_not_trigger_group(monkeypatch):
    _patch_config_payloads(monkeypatch)
    service = SimpleNamespace(
        user_id=42, service_ref="SVC-TEST", expires_at=None
    )
    _patch_wallet_purchase(monkeypatch, service)
    bot = _RecordingBot()
    callback = _RecordingCallback(
        bot, user_id=42, data="buy:wallet:5", chat_id=-100500
    )

    await wallet_buy_callback(callback)

    assert len(bot.documents) == 1
    assert bot.documents[0][0] == 42
    uri_messages = [item for item in bot.messages if _TEST_URI in item[1]]
    assert len(uri_messages) == 1
    assert uri_messages[0][0] == 42
    assert uri_messages[0][2]["parse_mode"] is None
    assert uri_messages[0][2]["protect_content"] is False
    assert all(chat_id != -100500 for chat_id, *_ in bot.documents)
    assert all(chat_id != -100500 for chat_id, *_ in bot.messages)
    assert all(
        _TEST_URI not in text and _TEST_CONFIG not in text
        for text, _ in callback.message.answers
    )


@pytest.mark.asyncio
async def test_wallet_delivery_failure_does_not_log_key_or_uri(
    monkeypatch, caplog
):
    _patch_config_payloads(monkeypatch)
    service = SimpleNamespace(
        user_id=42, service_ref="SVC-TEST", expires_at=None
    )
    _patch_wallet_purchase(monkeypatch, service)
    bot = _RecordingBot()

    async def fail_document(*_args, **_kwargs):
        raise RuntimeError(_TEST_URI)

    monkeypatch.setattr(bot, "send_document", fail_document)
    callback = _RecordingCallback(
        bot, user_id=42, data="buy:wallet:5", chat_id=-100500
    )
    caplog.set_level(logging.WARNING, logger="app.bot")

    await wallet_buy_callback(callback)

    assert _TEST_URI not in caplog.text
    assert "test-private-key" not in caplog.text
    assert all(
        _TEST_URI not in text and _TEST_CONFIG not in text
        for text, _ in callback.message.answers
    )


@pytest.mark.asyncio
async def test_admin_approval_delivers_both_only_to_order_owner(monkeypatch):
    _patch_config_payloads(monkeypatch)
    order = SimpleNamespace(id=7, user_id=42, kind="purchase")
    service = SimpleNamespace(id=8, user_id=42, service_ref="SVC-TEST")
    _patch_admin_order(monkeypatch, service, order)
    bot = _RecordingBot()
    callback = _RecordingCallback(
        bot, user_id=1, data="admin:order:approve:7", chat_id=-100500
    )

    await admin_order_approve_callback(callback)

    assert len(bot.documents) == 1
    assert bot.documents[0][0] == 42
    uri_messages = [item for item in bot.messages if _TEST_URI in item[1]]
    assert len(uri_messages) == 1
    assert uri_messages[0][0] == 42
    assert uri_messages[0][2]["parse_mode"] is None
    assert all(chat_id not in (1, -100500) for chat_id, *_ in bot.documents)
    assert all(chat_id not in (1, -100500) for chat_id, *_ in bot.messages)
    assert all(
        _TEST_URI not in text and _TEST_CONFIG not in text
        for text, _ in (*callback.message.answers, *callback.message.edits)
    )


@pytest.mark.asyncio
async def test_admin_approval_never_delivers_keys_on_owner_mismatch(monkeypatch):
    _patch_config_payloads(monkeypatch)
    order = SimpleNamespace(id=7, user_id=42, kind="purchase")
    service = SimpleNamespace(id=8, user_id=99, service_ref="SVC-TEST")
    _patch_admin_order(monkeypatch, service, order)
    bot = _RecordingBot()
    callback = _RecordingCallback(
        bot, user_id=1, data="admin:order:approve:7", chat_id=-100500
    )

    await admin_order_approve_callback(callback)

    assert bot.documents == []
    assert all(_TEST_URI not in text for _, text, _ in bot.messages)
    assert all(
        _TEST_URI not in text and _TEST_CONFIG not in text
        for text, _ in (*callback.message.answers, *callback.message.edits)
    )

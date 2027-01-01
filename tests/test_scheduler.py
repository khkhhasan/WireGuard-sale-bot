import stat
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.compat import UTC
from app.config import Settings
from app.models import (
    AuditLog,
    Base,
    Product,
    Service,
    Setting,
    User,
    utcnow,
)
from app.scheduler import (
    BACKUP_TIMEZONE,
    BackgroundScheduler,
    create_scheduled_backup,
    send_expiry_reminders,
)
from app.security import encrypt_private_key, generate_wireguard_keypair


class FakeSession:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True


class FakeBot:
    def __init__(self, fail=False):
        self.session = FakeSession()
        self.fail = fail
        self.messages = []
        self.documents = []

    async def send_message(self, user_id, text, **kwargs):
        if self.fail:
            raise RuntimeError("telegram unavailable")
        self.messages.append((user_id, text, kwargs))
        return SimpleNamespace(message_id=len(self.messages))

    async def send_document(self, **kwargs):
        self.documents.append(kwargs)
        return SimpleNamespace(message_id=len(self.documents))


async def make_factory():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:", poolclass=StaticPool
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    return async_sessionmaker(engine, expire_on_commit=False), engine


async def seed_service(factory, expires_at, *, blocked=False, active=True):
    public_key, private_key = generate_wireguard_keypair()
    async with factory() as session:
        user = User(telegram_id=42, username="buyer", is_blocked=blocked)
        product = Product(
            name="Plan",
            price_toman=1000,
            days=30,
            endpoint="vpn.example.com:51820",
            server_public_key=public_key,
        )
        session.add_all([user, product])
        await session.flush()
        service = Service(
            service_ref="SVC-REMINDER",
            user_id=user.telegram_id,
            product_id=product.id,
            username="wg_reminder",
            public_key=public_key,
            private_key_encrypted=encrypt_private_key(private_key),
            address="10.8.0.2/32",
            endpoint=product.endpoint,
            server_public_key=public_key,
            allowed_ips="0.0.0.0/0, ::/0",
            dns="1.1.1.1",
            expires_at=expires_at,
            is_active=active,
        )
        session.add(service)
        await session.commit()


@pytest.mark.asyncio
async def test_expiry_reminder_is_deduplicated():
    factory, engine = await make_factory()
    try:
        now = utcnow().replace(microsecond=0)
        await seed_service(factory, now + timedelta(days=2))
        runtime = Settings(reminder_enabled=True, reminder_days=3)
        bot = FakeBot()
        assert await send_expiry_reminders(factory, bot, now=now, runtime=runtime) == 1
        assert await send_expiry_reminders(factory, bot, now=now, runtime=runtime) == 0
        assert len(bot.messages) == 1
        async with factory() as session:
            assert await session.scalar(select(func.count()).select_from(AuditLog)) == 1
            assert await session.scalar(select(func.count()).select_from(Setting)) == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_failed_reminder_send_can_be_retried():
    factory, engine = await make_factory()
    try:
        now = utcnow().replace(microsecond=0)
        await seed_service(factory, now + timedelta(days=2))
        runtime = Settings(reminder_enabled=True, reminder_days=3)
        failing = FakeBot(fail=True)
        assert await send_expiry_reminders(factory, failing, now=now, runtime=runtime) == 0
        bot = FakeBot()
        assert await send_expiry_reminders(factory, bot, now=now, runtime=runtime) == 1
        assert len(bot.messages) == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_scheduled_backup_is_encrypted_delivered_and_retained(tmp_path):
    factory, engine = await make_factory()
    try:
        now = utcnow().replace(microsecond=0)
        await seed_service(factory, now + timedelta(days=30))
        runtime = Settings(
            backup_enabled=True,
            backup_directory=str(tmp_path),
            backup_channel_id=-100123,
            backup_retention=2,
        )
        bot = FakeBot()
        first = await create_scheduled_backup(factory, runtime, now=now, bot=bot)
        second = await create_scheduled_backup(
            factory, runtime, now=now + timedelta(seconds=1), bot=bot
        )
        third = await create_scheduled_backup(
            factory, runtime, now=now + timedelta(seconds=2), bot=bot
        )
        assert first is not None and second is not None and third is not None
        assert not first.exists()  # retention keeps only the newest two
        assert second.exists() and third.exists()
        assert stat.S_IMODE(third.stat().st_mode) == 0o600
        assert len(bot.documents) == 3
        assert all(item["chat_id"] == -100123 for item in bot.documents)
        assert "do-not-leak" not in third.read_text()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_background_scheduler_catches_up_daily_backup_once(tmp_path):
    factory, engine = await make_factory()
    try:
        now = utcnow().replace(microsecond=0)
        await seed_service(factory, now + timedelta(days=30))
        # Store the runtime override in the same database used by the scheduler.
        async with factory() as session:
            for key, value in {
                "reminder_enabled": "false",
                "backup_enabled": "true",
                "backup_directory": str(tmp_path),
                "backup_time": "03:00",
            }.items():
                session.add(Setting(key=key, value=value))
            await session.commit()
        scheduler = BackgroundScheduler(factory, FakeBot)
        local_now = now.astimezone(BACKUP_TIMEZONE)
        before = local_now.replace(
            hour=2, minute=59, second=0, microsecond=0
        ).astimezone(UTC)
        assert (await scheduler.run_once(before))["backup"] is None
        due = local_now.replace(
            hour=3, minute=0, second=0, microsecond=0
        ).astimezone(UTC)
        result = await scheduler.run_once(due)
        assert result["backup"] is not None
        assert (await scheduler.run_once(due))["backup"] is None
    finally:
        await engine.dispose()

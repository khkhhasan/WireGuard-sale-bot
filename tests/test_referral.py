import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.errors import BusinessError
from app.models import Base, Setting, User
from app.referral import (
    canonical_phone,
    clear_referrer,
    find_referrer,
    referral_rates,
    set_own_phone,
    set_referrer,
)


@pytest.fixture
async def session_factory():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:", poolclass=StaticPool
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


@pytest.mark.asyncio
async def test_referral_phone_lookup_cycle_and_clear(session_factory):
    async with session_factory() as session:
        session.add_all([
            User(telegram_id=1, username="a"),
            User(telegram_id=2, username="b"),
            User(telegram_id=3, username="c"),
        ])
        await session.flush()
        await set_own_phone(session, 1, "۰۹۱۲۳۴۵۶۷۸۹")
        edge = await set_referrer(session, 2, "09123456789")
        assert edge.referrer_id == 1
        assert (await find_referrer(session, "@a")).telegram_id == 1
        with pytest.raises(BusinessError):
            await set_referrer(session, 1, "@b")
        await clear_referrer(session, 2, admin_id=99)
        edge = await set_referrer(session, 2, "@c")
        assert edge.referrer_id == 3
        await session.commit()


@pytest.mark.asyncio
async def test_referral_rates_are_clamped_and_phone_is_canonical(session_factory):
    assert canonical_phone("+98 912 345 6789") == "09123456789"
    async with session_factory() as session:
        session.add_all([
            Setting(key="referral_reward_percent", value="140"),
            Setting(key="referral_discount_percent", value="not-a-number"),
        ])
        await session.commit()
        rates = await referral_rates(session)
        assert rates["enabled"] is True
        assert rates["reward_percent"] == 100
        assert rates["discount_percent"] == 0

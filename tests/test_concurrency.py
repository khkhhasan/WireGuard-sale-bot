import asyncio
import time

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.ledger import ensure_opening_balance, get_ledger_balance
from app.models import Base, Order, Product, Service, User, WalletTransaction
from app.security import generate_wireguard_keypair
from app.services import BusinessError, wallet_purchase


class SlowProvisioner:
    def __init__(self):
        self.provisioned = []

    def provision(self, peer):
        # Keep the first transaction open long enough for a competing request
        # to reach the same unique idempotency key.
        time.sleep(0.05)
        self.provisioned.append(peer)

    def revoke(self, peer):
        pass


async def make_factory(tmp_path):
    database = tmp_path / "concurrent.db"
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{database}",
        connect_args={"timeout": 30},
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    return async_sessionmaker(engine, expire_on_commit=False), engine


async def seed_shop(factory, balance):
    public_key, _ = generate_wireguard_keypair()
    async with factory() as session:
        user = User(telegram_id=42, username="buyer", wallet_balance=balance)
        product = Product(
            name="Plan",
            price_toman=10_000,
            days=30,
            traffic_mb=100,
            endpoint="vpn.example.com:51820",
            server_public_key=public_key,
            is_active=True,
        )
        session.add_all([user, product])
        await session.flush()
        await ensure_opening_balance(session, user)
        await session.commit()
        return product.id


@pytest.mark.asyncio
async def test_concurrent_same_key_purchase_has_one_financial_effect(tmp_path):
    factory, engine = await make_factory(tmp_path)
    try:
        product_id = await seed_shop(factory, 100_000)
        provisioner = SlowProvisioner()

        async def purchase():
            async with factory() as session:
                return await wallet_purchase(
                    session,
                    42,
                    product_id,
                    provisioner,
                    idempotency_key="same-purchase-key",
                )

        first, second = await asyncio.gather(purchase(), purchase())
        assert first.id == second.id
        assert first.order_id == second.order_id

        async with factory() as session:
            assert await session.scalar(select(func.count()).select_from(Order)) == 1
            assert await session.scalar(select(func.count()).select_from(Service)) == 1
            entries = list((await session.scalars(
                select(WalletTransaction).order_by(WalletTransaction.id)
            )).all())
            assert [entry.kind for entry in entries] == [
                "opening_balance", "wallet_purchase"
            ]
            assert await get_ledger_balance(session, 42) == 90_000
            assert (await session.get(User, 42)).wallet_balance == 90_000
        assert len(provisioner.provisioned) == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_concurrent_distinct_keys_cannot_overspend(tmp_path):
    factory, engine = await make_factory(tmp_path)
    try:
        product_id = await seed_shop(factory, 15_000)
        provisioner = SlowProvisioner()

        async def purchase(key):
            async with factory() as session:
                return await wallet_purchase(
                    session, 42, product_id, provisioner, idempotency_key=key
                )

        results = await asyncio.gather(
            purchase("first-key"), purchase("second-key"), return_exceptions=True
        )
        assert sum(isinstance(result, Service) for result in results) == 1
        errors = [result for result in results if isinstance(result, Exception)]
        assert len(errors) == 1
        assert isinstance(errors[0], BusinessError)
        assert "Insufficient" in str(errors[0])

        async with factory() as session:
            assert await session.scalar(select(func.count()).select_from(Order)) == 1
            assert await session.scalar(select(func.count()).select_from(Service)) == 1
            assert await get_ledger_balance(session, 42) == 5_000
            assert (await session.get(User, 42)).wallet_balance == 5_000
        assert len(provisioner.provisioned) == 1
    finally:
        await engine.dispose()

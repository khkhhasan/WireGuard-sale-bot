
import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.backup import TABLES, create_backup, restore_backup
from app.database import init_db
from app.errors import BusinessError
from app.ledger import get_ledger_balance
from app.models import (
    Base,
    Commission,
    Coupon,
    Order,
    Product,
    Referral,
    Setting,
    User,
    WalletTransaction,
)
from app.referral import set_own_phone, set_referrer
from app.security import generate_wireguard_keypair
from app.services import (
    apply_wallet_deduction,
    approve_order,
    create_card_order,
    create_coupon,
    create_topup_order,
    reject_order,
    wallet_purchase,
)


class FakeProvisioner:
    def __init__(self):
        self.provisioned = []
        self.revoked = []

    def provision(self, peer):
        self.provisioned.append(peer)

    def revoke(self, peer):
        self.revoked.append(peer)


@pytest.fixture
async def factory():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:", poolclass=StaticPool
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


async def seed_shop(factory, *, buyer_balance=100_000, with_referrer=False):
    public_key, _ = generate_wireguard_keypair()
    async with factory() as session:
        buyer = User(telegram_id=42, username="buyer", wallet_balance=buyer_balance)
        referrer = None
        if with_referrer:
            referrer = User(telegram_id=7, username="referrer", wallet_balance=0)
            session.add(referrer)
        product = Product(
            name="Plan",
            price_toman=10_000,
            days=30,
            traffic_mb=100,
            endpoint="vpn.example.com:51820",
            server_public_key=public_key,
            is_active=True,
        )
        session.add_all([buyer, product])
        await session.flush()
        if referrer is not None:
            await set_referrer(session, buyer.telegram_id, "@referrer")
            await set_own_phone(session, referrer.telegram_id, "09123456789")
            session.add(Setting(key="referral_reward_percent", value="10"))
            session.add(Setting(key="referral_discount_percent", value="20"))
        await session.commit()
        return buyer.telegram_id, product.id


@pytest.mark.asyncio
async def test_ledger_opening_balance_debit_and_idempotent_retry(factory):
    user_id, product_id = await seed_shop(factory)
    key = "purchase-retry-key"
    async with factory() as session:
        first = await wallet_purchase(
            session, user_id, product_id, FakeProvisioner(), idempotency_key=key
        )
        second = await wallet_purchase(
            session, user_id, product_id, FakeProvisioner(), idempotency_key=key
        )
        assert first.id == second.id
        assert await get_ledger_balance(session, user_id) == 90_000
        entries = list((await session.scalars(
            select(WalletTransaction).where(WalletTransaction.user_id == user_id)
            .order_by(WalletTransaction.id)
        )).all())
        assert [entry.kind for entry in entries] == ["opening_balance", "wallet_purchase"]
        assert [entry.balance_after for entry in entries] == [100_000, 90_000]
        assert (await session.get(User, user_id)).wallet_balance == 90_000


@pytest.mark.asyncio
async def test_topup_and_wallet_deduction_refund_are_ledger_events(factory):
    user_id, product_id = await seed_shop(factory, buyer_balance=5_000)
    async with factory() as session:
        topup = await create_topup_order(session, user_id, 2_000, "topup-key")
        await approve_order(session, topup.id, admin_id=1, provisioner=FakeProvisioner())
    async with factory() as session:
        order = await create_card_order(session, user_id, product_id, idempotency_key="card-key")
        await apply_wallet_deduction(session, order.id, 2_000, user_id=user_id)
        await reject_order(session, order.id, admin_id=1)
        assert (await session.get(User, user_id)).wallet_balance == 7_000
        kinds = list((await session.scalars(
            select(WalletTransaction.kind).where(WalletTransaction.user_id == user_id)
            .order_by(WalletTransaction.id)
        )).all())
        assert kinds == [
            "opening_balance", "topup", "wallet_order_payment", "wallet_refund"
        ]
        assert await get_ledger_balance(session, user_id) == 7_000


@pytest.mark.asyncio
async def test_coupon_capacity_is_reserved_and_released_on_rejection(factory):
    user_id, product_id = await seed_shop(factory, buyer_balance=0)
    async with factory() as session:
        coupon = await create_coupon(
            session, admin_id=1, code="SAVE10", percent=10, max_uses=1
        )
        first = await create_card_order(
            session, user_id, product_id, coupon_code="save10", idempotency_key="coupon-1"
        )
        first_id = first.id
        coupon_id = coupon.id
        with pytest.raises(BusinessError):
            await create_card_order(
                session, user_id, product_id, coupon_code="SAVE10", idempotency_key="coupon-2"
            )
        await reject_order(session, first_id, admin_id=1)
        second = await create_card_order(
            session, user_id, product_id, coupon_code="SAVE10", idempotency_key="coupon-3"
        )
        await approve_order(session, second.id, admin_id=1, provisioner=FakeProvisioner())
        stored = await session.get(Coupon, coupon_id)
        assert (stored.used, stored.reserved_uses) == (1, 0)
        assert second.amount_toman == 9_000
        assert second.original_amount_toman == 10_000
        assert second.discount_amount_toman == 1_000


@pytest.mark.asyncio
async def test_referral_snapshot_pays_commission_and_buyer_cashback(factory):
    user_id, product_id = await seed_shop(factory, with_referrer=True)
    async with factory() as session:
        coupon = await create_coupon(session, admin_id=1, code="SAVE10", percent=10)
        service = await wallet_purchase(
            session,
            user_id,
            product_id,
            FakeProvisioner(),
            coupon_code=coupon.code,
            idempotency_key="referral-purchase",
        )
        order = await session.get(Order, service.order_id)
        assert order.amount_toman == 9_000
        assert order.commission_snapshot["referral_discount_amount"] == 1_800
        commission = await session.scalar(select(Commission).where(Commission.order_id == order.id))
        assert (commission.rate, commission.amount_toman, commission.status) == (10, 900, "paid")
        assert await get_ledger_balance(session, user_id) == 92_800
        assert await get_ledger_balance(session, 7) == 900
        # Later setting changes cannot rewrite the historical snapshot.
        setting = await session.get(Setting, "referral_reward_percent")
        setting.value = "50"
        await session.commit()
        assert order.commission_snapshot["referral_reward_percent"] == 10


@pytest.mark.asyncio
async def test_wallet_deduction_is_used_for_card_approval(factory):
    user_id, product_id = await seed_shop(factory, buyer_balance=5_000)
    async with factory() as session:
        order = await create_card_order(session, user_id, product_id)
        await apply_wallet_deduction(session, order.id, 2_000, user_id=user_id)
        await approve_order(session, order.id, admin_id=1, provisioner=FakeProvisioner())
        assert order.card_amount_toman == 8_000
        assert (await session.get(User, user_id)).wallet_balance == 3_000
        assert await get_ledger_balance(session, user_id) == 3_000


@pytest.mark.asyncio
async def test_v4_migration_snapshots_old_balance_only_once(tmp_path):
    database = tmp_path / "old.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{database}")
    try:
        async with engine.begin() as connection:
            await connection.execute(text(
                "CREATE TABLE users ("
                "telegram_id BIGINT PRIMARY KEY, username VARCHAR(255), "
                "full_name VARCHAR(255), is_blocked BOOLEAN NOT NULL, "
                "wallet_balance BIGINT NOT NULL, created_at DATETIME NOT NULL)"
            ))
            await connection.execute(text(
                "INSERT INTO users "
                "(telegram_id, username, full_name, is_blocked, wallet_balance, created_at) "
                "VALUES (42, 'old', 'Old User', FALSE, 500, '2026-01-01 00:00:00')"
            ))
        await init_db(bind=engine)
        await init_db(bind=engine)
        async with engine.connect() as connection:
            rows = (await connection.execute(text(
                "SELECT kind, amount_toman, balance_after FROM wallet_transactions"
            ))).all()
            assert rows == [("opening_balance", 500, 500)]
            assert await connection.scalar(text("SELECT wallet_balance FROM users")) == 500
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_v4_backup_round_trip_preserves_ledger_referral_and_coupon(factory, tmp_path):
    user_id, product_id = await seed_shop(factory, with_referrer=True)
    backup = tmp_path / "ledger-backup.bin"
    async with factory() as session:
        coupon = await create_coupon(session, admin_id=1, code="SAVE10", percent=10)
        service = await wallet_purchase(
            session,
            user_id,
            product_id,
            FakeProvisioner(),
            coupon_code=coupon.code,
            idempotency_key="backup-ledger-order",
        )
        order_id = service.order_id
        coupon_id = coupon.id
        await create_backup(session, backup)

    async with factory() as session:
        for model in reversed(TABLES):
            await session.execute(delete(model))
        await session.commit()

    async with factory() as session:
        await restore_backup(session, backup)
        assert await session.get(Order, order_id) is not None
        assert await session.get(Coupon, coupon_id) is not None
        assert await session.scalar(select(Referral).where(Referral.referred_user_id == user_id)) is not None
        assert await session.scalar(
            select(WalletTransaction).where(WalletTransaction.order_id == order_id)
        ) is not None
        assert await session.scalar(select(Commission).where(Commission.order_id == order_id)) is not None
        assert await get_ledger_balance(session, user_id) == 92_800
        assert await get_ledger_balance(session, 7) == 900


@pytest.mark.asyncio
async def test_free_purchase_still_snapshots_existing_balance(factory):
    user_id, product_id = await seed_shop(factory, buyer_balance=500)
    async with factory() as session:
        product = await session.get(Product, product_id)
        product.price_toman = 0
        await session.commit()
    async with factory() as session:
        service = await wallet_purchase(
            session, user_id, product_id, FakeProvisioner(), idempotency_key="free-order"
        )
        order = await session.get(Order, service.order_id)
        assert order.amount_toman == 0
        assert order.status == "paid"
        assert await get_ledger_balance(session, user_id) == 500
        assert (await session.get(User, user_id)).wallet_balance == 500

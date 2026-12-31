import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.models import Base, Order, Product, Service, Setting, User
from app.runtime import get_runtime_settings, set_runtime_setting
from app.security import generate_wireguard_keypair
from app.services import (
    BusinessError,
    approve_order,
    create_topup_order,
    renew_service,
    wallet_purchase,
)
from app.wireguard import ProvisioningError, build_config


class FakeProvisioner:
    def __init__(self, fail=False):
        self.fail = fail
        self.provisioned = []
        self.revoked = []

    def provision(self, peer):
        if self.fail:
            raise ProvisioningError("test network failure")
        self.provisioned.append(peer)

    def revoke(self, peer):
        self.revoked.append(peer)


@pytest.fixture
async def session_factory():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def make_user_and_product(factory, balance=100_000):
    async with factory() as session:
        user = User(telegram_id=42, username="buyer", wallet_balance=balance)
        server_public_key, _ = generate_wireguard_keypair()
        product = Product(
            name="Test plan",
            price_toman=10_000,
            days=30,
            traffic_mb=100,
            endpoint="vpn.example.com:51820",
            server_public_key=server_public_key,
            allowed_ips="0.0.0.0/0, ::/0",
            dns="1.1.1.1",
            is_active=True,
        )
        session.add_all([user, product])
        await session.commit()
        return user.telegram_id, product.id


@pytest.mark.asyncio
async def test_wallet_purchase_provisions_and_debits_once(session_factory):
    user_id, product_id = await make_user_and_product(session_factory)
    provisioner = FakeProvisioner()
    async with session_factory() as session:
        service = await wallet_purchase(session, user_id, product_id, provisioner)
        assert service.is_active
        assert service.address.endswith("/32")
        assert len(provisioner.provisioned) == 1
        user = await session.get(User, user_id)
        assert user.wallet_balance == 90_000
        order = await session.get(Order, service.order_id)
        assert order.status == "paid"
        config = build_config(service)
        assert "[Interface]" in config
        assert service.address in config
        assert service.endpoint in config

    async with session_factory() as session:
        second = await wallet_purchase(session, user_id, product_id, provisioner)
        assert second.address != service.address
        assert len(provisioner.provisioned) == 2


@pytest.mark.asyncio
async def test_failed_provisioning_rolls_back_balance_and_records(session_factory):
    user_id, product_id = await make_user_and_product(session_factory)
    provisioner = FakeProvisioner(fail=True)
    async with session_factory() as session:
        with pytest.raises(ProvisioningError):
            await wallet_purchase(session, user_id, product_id, provisioner)
    async with session_factory() as session:
        user = await session.get(User, user_id)
        assert user.wallet_balance == 100_000
        assert await session.scalar(select(func.count()).select_from(Order)) == 0
        assert await session.scalar(select(func.count()).select_from(Service)) == 0


@pytest.mark.asyncio
async def test_topup_approval_is_idempotent(session_factory):
    user_id, _ = await make_user_and_product(session_factory, balance=0)
    async with session_factory() as session:
        order = await create_topup_order(session, user_id, 25_000)
        order_id = order.id
    async with session_factory() as session:
        await approve_order(session, order_id, admin_id=1, provisioner=FakeProvisioner())
    async with session_factory() as session:
        user = await session.get(User, user_id)
        assert user.wallet_balance == 25_000
        with pytest.raises(BusinessError):
            await approve_order(session, order_id, admin_id=1, provisioner=FakeProvisioner())
    async with session_factory() as session:
        assert (await session.get(User, user_id)).wallet_balance == 25_000


@pytest.mark.asyncio
async def test_insufficient_balance_does_not_create_order(session_factory):
    user_id, product_id = await make_user_and_product(session_factory, balance=5_000)
    async with session_factory() as session:
        with pytest.raises(BusinessError):
            await wallet_purchase(session, user_id, product_id, FakeProvisioner())
    async with session_factory() as session:
        assert (await session.get(User, user_id)).wallet_balance == 5_000
        assert await session.scalar(select(func.count()).select_from(Order)) == 0


@pytest.mark.asyncio
async def test_renewal_extends_expiry_and_debits_wallet(session_factory):
    user_id, product_id = await make_user_and_product(session_factory)
    async with session_factory() as session:
        service = await wallet_purchase(session, user_id, product_id, FakeProvisioner())
        old_expiry = service.expires_at
        service_ref = service.service_ref
    async with session_factory() as session:
        renewed = await renew_service(session, user_id, service_ref)
        assert renewed.expires_at > old_expiry
        assert (await session.get(User, user_id)).wallet_balance == 80_000


@pytest.mark.asyncio
async def test_runtime_settings_encrypt_and_decrypt_sensitive_values(session_factory):
    async with session_factory() as session:
        await set_runtime_setting(session, "mikrotik_password", "secret-password")
        await set_runtime_setting(session, "provisioner", "mikrotik")
        await session.commit()
        stored = await session.get(Setting, "mikrotik_password")
        assert stored.value != "secret-password"
        runtime = await get_runtime_settings(session)
        assert runtime.mikrotik_password == "secret-password"
        assert runtime.provisioner == "mikrotik"

from datetime import timedelta

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.models import (
    Base,
    Product,
    Service,
    ServiceTrafficState,
    Setting,
    User,
    utcnow,
)
from app.security import encrypt_private_key, generate_wireguard_keypair
from app.traffic import TrafficController, counter_delta
from app.wireguard import PeerStats


class FakeTrafficProvisioner:
    def __init__(self, rx=0, tx=0):
        self.stats = PeerStats(rx=rx, tx=tx)
        self.revoked = []
        self.provisioned = []

    def provision(self, peer):
        self.provisioned.append(peer)

    def revoke(self, peer):
        self.revoked.append(peer)

    def read_peer_stats(self, peer):
        return self.stats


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


async def make_service(factory, total_bytes=1000):
    public_key, private_key = generate_wireguard_keypair()
    async with factory() as session:
        user = User(telegram_id=42, wallet_balance=100_000)
        product = Product(
            name="Plan",
            price_toman=1000,
            days=30,
            traffic_mb=1,
            endpoint="vpn.example.com:51820",
            server_public_key=public_key,
        )
        session.add_all([user, product])
        await session.flush()
        service = Service(
            service_ref="SVC-TEST",
            user_id=user.telegram_id,
            product_id=product.id,
            username="wg_test",
            public_key=public_key,
            private_key_encrypted=encrypt_private_key(private_key),
            address="10.8.0.2/32",
            endpoint=product.endpoint,
            server_public_key=product.server_public_key,
            allowed_ips="0.0.0.0/0, ::/0",
            dns="1.1.1.1",
            expires_at=utcnow() + timedelta(days=30),
            traffic_total_bytes=total_bytes,
            is_active=True,
        )
        session.add(service)
        session.add(Setting(key="provisioner", value="mikrotik"))
        await session.commit()
        return service.id


@pytest.mark.asyncio
async def test_counter_delta_handles_normal_reset_and_rollover():
    assert counter_delta(100, 160) == 60
    assert counter_delta(100, 20) == 20
    assert counter_delta((1 << 32) - 10, 5) == 15
    assert counter_delta(0, 0) == 0
    with pytest.raises(ValueError):
        counter_delta(-1, 10)


@pytest.mark.asyncio
async def test_accounting_persists_and_rebases_after_counter_reset(session_factory):
    service_id = await make_service(session_factory)
    provisioner = FakeTrafficProvisioner(rx=100, tx=200)
    controller = TrafficController(
        session_factory, provisioner_factory=lambda _settings: provisioner
    )

    await controller.sync_once()
    async with session_factory() as session:
        service = await session.get(Service, service_id)
        assert service.traffic_used_bytes == 0
        state = await session.get(ServiceTrafficState, service_id)
        assert (state.last_rx, state.last_tx) == (100, 200)

    provisioner.stats = PeerStats(rx=150, tx=260)
    # A new controller instance verifies that the snapshot is database-backed.
    await TrafficController(
        session_factory, provisioner_factory=lambda _settings: provisioner
    ).sync_once()
    async with session_factory() as session:
        service = await session.get(Service, service_id)
        assert service.traffic_used_bytes == 110

    provisioner.stats = PeerStats(rx=10, tx=20)
    await controller.sync_once()
    async with session_factory() as session:
        service = await session.get(Service, service_id)
        assert service.traffic_used_bytes == 140
        assert service.is_active
        state = await session.get(ServiceTrafficState, service_id)
        assert (state.last_rx, state.last_tx) == (10, 20)


@pytest.mark.asyncio
async def test_quota_revokes_peer_and_marks_service_inactive(session_factory):
    service_id = await make_service(session_factory, total_bytes=100)
    provisioner = FakeTrafficProvisioner()
    controller = TrafficController(
        session_factory, provisioner_factory=lambda _settings: provisioner
    )
    await controller.sync_once()
    provisioner.stats = PeerStats(rx=60, tx=50)
    await controller.sync_once()

    async with session_factory() as session:
        service = await session.get(Service, service_id)
        assert service.traffic_used_bytes == 110
        assert not service.is_active
    assert len(provisioner.revoked) == 1


@pytest.mark.asyncio
async def test_expiry_revokes_without_reading_counters(session_factory):
    service_id = await make_service(session_factory)

    async with session_factory() as session:
        service = await session.get(Service, service_id)
        service.expires_at = utcnow() - timedelta(seconds=1)
        await session.commit()

    class ExpiryProvisioner(FakeTrafficProvisioner):
        def read_peer_stats(self, peer):
            raise AssertionError("expiry must not require a counter read")

    expiry_provisioner = ExpiryProvisioner()
    await TrafficController(
        session_factory, provisioner_factory=lambda _settings: expiry_provisioner
    ).sync_once()
    async with session_factory() as session:
        assert not (await session.get(Service, service_id)).is_active
    assert len(expiry_provisioner.revoked) == 1


@pytest.mark.asyncio
async def test_non_mikrotik_controller_does_not_touch_peers(session_factory):
    service_id = await make_service(session_factory)
    async with session_factory() as session:
        setting = await session.get(Setting, "provisioner")
        setting.value = "local"
        await session.commit()
    provisioner = FakeTrafficProvisioner(rx=100, tx=100)
    await TrafficController(
        session_factory, provisioner_factory=lambda _settings: provisioner
    ).sync_once()
    async with session_factory() as session:
        assert await session.get(ServiceTrafficState, service_id) is None
    assert not provisioner.revoked

from types import SimpleNamespace

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.models import (
    Base,
    MikroTikServer,
    Product,
    Service,
    Setting,
    User,
)
from app.runtime import get_runtime_settings, set_runtime_setting
from app.security import decrypt_secret, encrypt_secret, generate_wireguard_keypair
from app.services import (
    BusinessError,
    automatic_product_defaults,
    create_mikrotik_server,
    renew_service,
    wallet_purchase,
)
from app.traffic import TrafficController
from app.wireguard import (
    MikroTikProvisioner,
    PeerStats,
    ProvisioningError,
    settings_for_mikrotik_server,
)


class FakeProvisioner:
    def __init__(self):
        self.provisioned = []
        self.revoked = []
        self.stats = PeerStats(rx=0, tx=0)

    def provision(self, peer):
        self.provisioned.append(peer)

    def revoke(self, peer):
        self.revoked.append(peer)

    def read_peer_stats(self, _peer):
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


async def add_server(
    session,
    *,
    host="192.0.2.10",
    pool="10.10.0.0/29",
    username="router-user",
    password="router-password",
    use_ssl=True,
):
    server = MikroTikServer(
        name=host,
        host=host,
        api_port=18728,
        api_ssl_port=18729,
        username=username,
        password_encrypted=encrypt_secret(password),
        wireguard_interface="wg1",
        address_pool=pool,
        use_ssl=use_ssl,
        ssl_verify=True,
        is_active=True,
    )
    session.add(server)
    await session.flush()
    return server


async def add_product(session, server_id, name="Plan"):
    public_key, _ = generate_wireguard_keypair()
    product = Product(
        mikrotik_server_id=server_id,
        name=name,
        price_toman=1000,
        days=30,
        traffic_mb=100,
        endpoint="vpn.example.com:51820",
        server_public_key=public_key,
        allowed_ips="0.0.0.0/0, ::/0",
        dns="1.1.1.1",
        is_active=True,
    )
    session.add(product)
    await session.flush()
    return product


async def make_two_server_setup(factory):
    async with factory() as session:
        user = User(telegram_id=42, username="buyer", wallet_balance=1_000_000)
        server_a = await add_server(session, host="192.0.2.10", pool="10.10.0.0/29")
        server_b = await add_server(
            session,
            host="192.0.2.20",
            pool="10.20.0.0/29",
            username="other-user",
            password="other-password",
            use_ssl=False,
        )
        product_a = await add_product(session, server_a.id, "Server A plan")
        product_b = await add_product(session, server_b.id, "Server B plan")
        session.add(user)
        await session.commit()
        return {
            "server_a": server_a.id,
            "server_b": server_b.id,
            "product_a": product_a.id,
            "product_b": product_b.id,
        }


@pytest.mark.asyncio
async def test_purchase_snapshots_each_server_and_uses_its_address_pool(session_factory):
    ids = await make_two_server_setup(session_factory)
    async with session_factory() as session:
        service_a = await wallet_purchase(
            session, 42, ids["product_a"], FakeProvisioner()
        )
        service_b = await wallet_purchase(
            session, 42, ids["product_b"], FakeProvisioner()
        )

        assert service_a.mikrotik_server_id == ids["server_a"]
        assert service_b.mikrotik_server_id == ids["server_b"]
        assert service_a.address == "10.10.0.2/32"
        assert service_b.address == "10.20.0.2/32"


@pytest.mark.asyncio
async def test_renewal_uses_service_snapshot_after_product_reassignment(
    session_factory, monkeypatch
):
    ids = await make_two_server_setup(session_factory)
    initial = FakeProvisioner()
    async with session_factory() as session:
        service = await wallet_purchase(
            session, 42, ids["product_a"], initial
        )
        service_id = service.id
        service_ref = service.service_ref

    async with session_factory() as session:
        product = await session.get(Product, ids["product_a"])
        product.mikrotik_server_id = ids["server_b"]
        service = await session.get(Service, service_id)
        service.is_active = False
        await session.commit()

    routed_ids = []
    snapshot_provisioner = FakeProvisioner()
    other_provisioner = FakeProvisioner()

    async def fake_get_server_provisioner(_session, server_id, *, require_active=False):
        routed_ids.append(server_id)
        assert require_active is False
        return (
            snapshot_provisioner
            if server_id == ids["server_a"]
            else other_provisioner
        )

    monkeypatch.setattr(
        "app.runtime.get_provisioner_for_server_id",
        fake_get_server_provisioner,
    )
    async with session_factory() as session:
        renewed = await renew_service(session, 42, service_ref)

    assert routed_ids == [ids["server_a"]]
    assert renewed.mikrotik_server_id == ids["server_a"]
    assert len(snapshot_provisioner.provisioned) == 1
    assert other_provisioner.provisioned == []


@pytest.mark.asyncio
async def test_traffic_uses_snapshot_even_with_global_provisioner_disabled(
    session_factory, monkeypatch
):
    ids = await make_two_server_setup(session_factory)
    async with session_factory() as session:
        service = await wallet_purchase(
            session, 42, ids["product_a"], FakeProvisioner()
        )
        service_id = service.id
        product = await session.get(Product, ids["product_a"])
        # A NULL product association must not erase an existing service snapshot.
        product.mikrotik_server_id = None
        session.add(Setting(key="provisioner", value="none"))
        await session.commit()

    traffic_provisioner = FakeProvisioner()
    traffic_provisioner.stats = PeerStats(rx=10, tx=20)
    routed_ids = []
    global_factory_calls = []

    async def fake_for_service(_session, service):
        routed_ids.append(service.mikrotik_server_id)
        return traffic_provisioner

    def global_factory(_runtime):
        global_factory_calls.append(True)
        return FakeProvisioner()

    monkeypatch.setattr("app.traffic.get_provisioner_for_service", fake_for_service)
    await TrafficController(
        session_factory, provisioner_factory=global_factory
    ).sync_once()

    assert routed_ids == [ids["server_a"]]
    assert global_factory_calls == []
    async with session_factory() as session:
        service = await session.get(Service, service_id)
        assert service.traffic_used_bytes == 30


@pytest.mark.asyncio
async def test_server_settings_keep_credentials_ports_and_protocol_isolated(
    session_factory, monkeypatch
):
    async with session_factory() as session:
        server = await add_server(
            session,
            host="192.0.2.99",
            pool="10.30.0.0/29",
            username="alice",
            password="alice-secret",
            use_ssl=False,
        )
        await session.commit()
        api_settings = settings_for_mikrotik_server(server, use_ssl=False)
        ssl_settings = settings_for_mikrotik_server(server, use_ssl=True)

    assert api_settings.mikrotik_host == "192.0.2.99"
    assert api_settings.mikrotik_port == 18728
    assert api_settings.mikrotik_ssl_port == 18729
    assert api_settings.mikrotik_username == "alice"
    assert api_settings.mikrotik_password == "alice-secret"
    assert api_settings.mikrotik_use_ssl is False
    assert ssl_settings.mikrotik_use_ssl is True

    captured = []

    class FailingPool:
        def __init__(self, **kwargs):
            captured.append(kwargs)

        def get_api(self):
            raise RuntimeError("login =password=do-not-leak")

        def disconnect(self):
            pass

    monkeypatch.setattr("routeros_api.RouterOsApiPool", FailingPool)
    for settings, expected_port in ((api_settings, 18728), (ssl_settings, 18729)):
        with pytest.raises(ProvisioningError) as exc_info:
            MikroTikProvisioner(settings)._connect()
        assert "do-not-leak" not in str(exc_info.value)

    assert [item["port"] for item in captured] == [18728, 18729]
    assert [item["use_ssl"] for item in captured] == [False, True]
    assert [item["plaintext_login"] for item in captured] == [False, True]
    assert all(item["username"] == "alice" for item in captured)


@pytest.mark.asyncio
async def test_create_server_stores_pool_and_encrypts_credentials(session_factory):
    async with session_factory() as session:
        server = await create_mikrotik_server(
            session,
            admin_id=1,
            host="192.0.2.50",
            api_port=28728,
            api_ssl_port=28729,
            username="router-admin",
            password="secret-password",
            wireguard_interface="wg9",
            address_pool="10.30.0.1/24",
        )
        assert server.address_pool == "10.30.0.0/24"
        assert server.password_encrypted != "secret-password"
        assert decrypt_secret(server.password_encrypted) == "secret-password"
        runtime = await get_runtime_settings(session)
        assert runtime.mikrotik_server_id == server.id
        assert runtime.provisioner == "mikrotik"

        with pytest.raises(BusinessError):
            await create_mikrotik_server(
                session,
                admin_id=1,
                host="192.0.2.51",
                api_port=28728,
                api_ssl_port=28729,
                username="router-admin",
                password="secret-password",
                wireguard_interface="wg9",
                address_pool="not-a-network",
            )


@pytest.mark.asyncio
async def test_product_discovery_never_reuses_another_servers_template(
    session_factory, monkeypatch
):
    ids = await make_two_server_setup(session_factory)
    public_key, _ = generate_wireguard_keypair()
    spec = SimpleNamespace(
        endpoint="vpn-a.example.com:51820", public_key=public_key
    )
    provisioner = SimpleNamespace(read_server_spec=lambda: spec)
    monkeypatch.setattr(
        "app.wireguard.get_mikrotik_server_provisioner",
        lambda _server: provisioner,
    )
    async with session_factory() as session:
        # The latest product belongs to B, while the explicitly selected server
        # is A. Its endpoint/key must not be copied into A's new product.
        await set_runtime_setting(
            session, "mikrotik_server_id", str(ids["server_a"])
        )
        await session.commit()
        defaults = await automatic_product_defaults(session)

    assert defaults["mikrotik_server_id"] == ids["server_a"]
    assert defaults["endpoint"] == spec.endpoint
    assert defaults["server_public_key"] == public_key


@pytest.mark.asyncio
async def test_product_same_server_template_avoids_unnecessary_discovery(
    session_factory, monkeypatch
):
    ids = await make_two_server_setup(session_factory)
    public_key, _ = generate_wireguard_keypair()

    def unexpected_discovery(_server):
        raise AssertionError("same-server template should not be discovered")

    monkeypatch.setattr(
        "app.wireguard.get_mikrotik_server_provisioner", unexpected_discovery
    )
    async with session_factory() as session:
        latest = await session.get(Product, ids["product_b"])
        latest.mikrotik_server_id = ids["server_a"]
        latest.endpoint = "vpn-template.example.com:51820"
        latest.server_public_key = public_key
        await set_runtime_setting(
            session, "mikrotik_server_id", str(ids["server_a"])
        )
        await session.commit()
        defaults = await automatic_product_defaults(session)

    assert defaults["endpoint"] == "vpn-template.example.com:51820"
    assert defaults["server_public_key"] == public_key

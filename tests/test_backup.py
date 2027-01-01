import json
import stat
from datetime import timedelta

import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.backup import TABLES, BackupError, create_backup, restore_backup
from app.models import (
    AuditLog,
    Base,
    MikroTikServer,
    Order,
    Product,
    Service,
    ServiceTrafficState,
    Setting,
    Ticket,
    TicketMessage,
    Transaction,
    User,
    utcnow,
)
from app.security import (
    decrypt_secret,
    encrypt_private_key,
    encrypt_secret,
    generate_wireguard_keypair,
)


async def make_factory():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:", poolclass=StaticPool
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    return async_sessionmaker(engine, expire_on_commit=False), engine


async def seed_all_tables(factory):
    public_key, private_key = generate_wireguard_keypair()
    async with factory() as session:
        user = User(telegram_id=42, username="backup-user", wallet_balance=123)
        product = Product(
            name="Plan",
            price_toman=1000,
            days=30,
            traffic_mb=100,
            endpoint="vpn.example.com:51820",
            server_public_key=public_key,
        )
        session.add_all([user, product])
        await session.flush()
        order = Order(
            order_ref="ORD-BACKUP",
            user_id=user.telegram_id,
            product_id=product.id,
            kind="purchase",
            payment_method="wallet",
            amount_toman=1000,
            status="paid",
        )
        session.add(order)
        await session.flush()
        service = Service(
            service_ref="SVC-BACKUP",
            user_id=user.telegram_id,
            product_id=product.id,
            order_id=order.id,
            username="wg_backup",
            public_key=public_key,
            private_key_encrypted=encrypt_private_key(private_key),
            address="10.8.0.2/32",
            endpoint=product.endpoint,
            server_public_key=product.server_public_key,
            allowed_ips="0.0.0.0/0, ::/0",
            dns="1.1.1.1",
            expires_at=utcnow() + timedelta(days=30),
            traffic_total_bytes=1024,
            traffic_used_bytes=128,
            is_active=True,
        )
        session.add(service)
        await session.flush()
        ticket = Ticket(
            ticket_ref="TCK-BACKUP",
            user_id=user.telegram_id,
            subject="Backup ticket",
            status="open",
        )
        session.add(ticket)
        await session.flush()
        session.add_all([
            ServiceTrafficState(service_id=service.id),
            Transaction(
                user_id=user.telegram_id,
                order_id=order.id,
                kind="wallet_purchase",
                amount_toman=-1000,
            ),
            AuditLog(admin_id=1, action="backup-test"),
            TicketMessage(
                ticket_id=ticket.id,
                sender_id=user.telegram_id,
                body="ticket body",
            ),
            Setting(key="bank_description", value="do-not-leak-this-value"),
        ])
        await session.commit()


async def test_encrypted_backup_round_trip_and_permissions(tmp_path):
    factory, engine = await make_factory()
    try:
        await seed_all_tables(factory)
        backup_path = tmp_path / "backup.bin"
        async with factory() as session:
            await create_backup(session, backup_path)
        assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600
        assert "do-not-leak-this-value" not in backup_path.read_text()

        async with factory() as session:
            for model in reversed(TABLES):
                await session.execute(delete(model))
            await session.commit()
        async with factory() as session:
            await restore_backup(session, backup_path)
            assert (await session.get(User, 42)).username == "backup-user"
            assert (await session.get(Service, 1)).service_ref == "SVC-BACKUP"
            assert (await session.get(Setting, "bank_description")).value == "do-not-leak-this-value"
            assert (await session.get(Ticket, 1)).ticket_ref == "TCK-BACKUP"
            assert (await session.get(TicketMessage, 1)).body == "ticket body"
    finally:
        await engine.dispose()


async def test_invalid_backup_does_not_delete_existing_data(tmp_path):
    factory, engine = await make_factory()
    try:
        await seed_all_tables(factory)
        invalid = tmp_path / "invalid.bin"
        invalid.write_text("not-a-valid-backup", encoding="utf-8")
        async with factory() as session:
            with pytest.raises(BackupError):
                await restore_backup(session, invalid)
            assert await session.get(User, 42) is not None
    finally:
        await engine.dispose()


async def test_legacy_backup_restores_with_empty_ticket_tables(tmp_path):
    factory, engine = await make_factory()
    try:
        await seed_all_tables(factory)
        current = tmp_path / "current.bin"
        async with factory() as session:
            await create_backup(session, current)
        payload = json.loads(decrypt_secret(current.read_text()))
        payload["format"] = 1
        payload["tables"].pop("tickets")
        payload["tables"].pop("ticket_messages")
        legacy = tmp_path / "legacy.bin"
        legacy.write_text(encrypt_secret(json.dumps(payload)), encoding="utf-8")

        async with factory() as session:
            await restore_backup(session, legacy)
            assert (await session.get(User, 42)) is not None
            assert await session.get(Ticket, 1) is None
            assert await session.get(TicketMessage, 1) is None
    finally:
        await engine.dispose()


async def test_v3_backup_preserves_server_snapshot_and_address_pool(tmp_path):
    factory, engine = await make_factory()
    try:
        await seed_all_tables(factory)
        async with factory() as session:
            server = MikroTikServer(
                name="backup-router",
                host="192.0.2.80",
                api_port=18728,
                api_ssl_port=18729,
                username="backup-router-user",
                password_encrypted=encrypt_secret("backup-router-password"),
                wireguard_interface="wg-backup",
                address_pool="10.80.0.0/29",
                use_ssl=True,
                ssl_verify=True,
                is_active=True,
            )
            session.add(server)
            await session.flush()
            product = await session.scalar(select(Product).where(Product.name == "Plan"))
            service = await session.scalar(
                select(Service).where(Service.service_ref == "SVC-BACKUP")
            )
            product.mikrotik_server_id = server.id
            service.mikrotik_server_id = server.id
            await session.commit()
            server_id = server.id

        backup_path = tmp_path / "v3.bin"
        async with factory() as session:
            await create_backup(session, backup_path)
        async with factory() as session:
            await restore_backup(session, backup_path)
            restored_server = await session.get(MikroTikServer, server_id)
            assert restored_server.address_pool == "10.80.0.0/29"
            product = await session.scalar(select(Product).where(Product.name == "Plan"))
            service = await session.scalar(
                select(Service).where(Service.service_ref == "SVC-BACKUP")
            )
            assert product.mikrotik_server_id == server_id
            assert service.mikrotik_server_id == server_id
    finally:
        await engine.dispose()


async def test_v2_backup_restores_with_null_server_snapshots(tmp_path):
    factory, engine = await make_factory()
    try:
        await seed_all_tables(factory)
        current = tmp_path / "current.bin"
        async with factory() as session:
            await create_backup(session, current)
        payload = json.loads(decrypt_secret(current.read_text()))
        payload["format"] = 2
        payload["tables"].pop("mikrotik_servers")
        for table in ("products", "services"):
            for row in payload["tables"][table]:
                row.pop("mikrotik_server_id", None)
        legacy = tmp_path / "v2.bin"
        legacy.write_text(encrypt_secret(json.dumps(payload)), encoding="utf-8")

        async with factory() as session:
            await restore_backup(session, legacy)
            product = await session.scalar(select(Product).where(Product.name == "Plan"))
            service = await session.scalar(
                select(Service).where(Service.service_ref == "SVC-BACKUP")
            )
            assert product.mikrotik_server_id is None
            assert service.mikrotik_server_id is None
    finally:
        await engine.dispose()

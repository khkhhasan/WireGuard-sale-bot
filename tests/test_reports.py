import csv
import io
from datetime import timedelta

from openpyxl import load_workbook
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.health import collect_health
from app.models import (
    Base,
    Order,
    Product,
    Service,
    Transaction,
    User,
    utcnow,
)
from app.reports import build_report
from app.security import encrypt_private_key, generate_wireguard_keypair
from app.version import APP_VERSION


async def make_session_factory():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:", poolclass=StaticPool
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    return async_sessionmaker(engine, expire_on_commit=False), engine


async def seed_records(factory):
    public_key, private_key = generate_wireguard_keypair()
    async with factory() as session:
        user = User(telegram_id=42, username="=2+2", wallet_balance=5000)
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
            order_ref="ORD-TEST",
            user_id=user.telegram_id,
            product_id=product.id,
            kind="purchase",
            payment_method="wallet",
            amount_toman=1000,
            status="paid",
            created_at=utcnow(),
            paid_at=utcnow(),
        )
        session.add(order)
        await session.flush()
        service = Service(
            service_ref="SVC-TEST",
            user_id=user.telegram_id,
            product_id=product.id,
            order_id=order.id,
            username="wg_test",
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
        session.add(Transaction(
            user_id=user.telegram_id,
            order_id=order.id,
            kind="wallet_purchase",
            amount_toman=-1000,
            status="paid",
        ))
        await session.commit()


async def test_xlsx_report_contains_real_records_and_no_key_fields():
    factory, engine = await make_session_factory()
    try:
        await seed_records(factory)
        async with factory() as session:
            content, filename = await build_report(session, "xlsx")
        assert filename.endswith(".xlsx")
        workbook = load_workbook(io.BytesIO(content), read_only=True)
        assert workbook.sheetnames == [
            "Orders", "Services", "Transactions", "WalletTransactions",
            "Referrals", "Coupons", "Commissions", "Users", "Products",
        ]
        order_values = list(workbook["Orders"].values)
        assert "ORD-TEST" in order_values[1]
        service_values = list(workbook["Services"].values)
        assert "SVC-TEST" in service_values[1]
        all_values = [
            str(value)
            for sheet in workbook.worksheets
            for row in sheet.values
            for value in row
            if value is not None
        ]
        assert not any("private_key" in value or "server_public_key" in value for value in all_values)
        assert not any(value.startswith("=") for value in all_values)
    finally:
        await engine.dispose()


async def test_csv_report_is_excel_friendly_and_contains_orders():
    factory, engine = await make_session_factory()
    try:
        await seed_records(factory)
        async with factory() as session:
            content, filename = await build_report(session, "csv")
        assert filename.endswith(".csv")
        assert content.startswith(b"\xef\xbb\xbf")
        rows = list(csv.DictReader(io.StringIO(content.decode("utf-8-sig"))))
        assert rows[0]["order_ref"] == "ORD-TEST"
        assert rows[0]["amount_toman"] == "1000"
        assert "private_key" not in rows[0]
    finally:
        await engine.dispose()


async def test_health_status_is_non_secret_and_reports_controller():
    factory, engine = await make_session_factory()
    try:
        async with factory() as session:
            status = await collect_health(session, controller_running=True)
        assert status["version"] == APP_VERSION
        assert status["database"] == "ok"
        assert status["database_engine"] == "sqlite"
        assert status["traffic_controller"] == "running"
        assert status["mikrotik_configured"] is False
        assert "mikrotik_password" not in status
        assert "bot_token" not in status
    finally:
        await engine.dispose()

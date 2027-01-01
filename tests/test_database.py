from sqlalchemy import func, inspect, select, text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from app.database import SCHEMA_VERSION, init_db
from app.models import MikroTikServer, SchemaMigration, User, utcnow


async def test_init_db_is_additive_idempotent_and_preserves_rows():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:", poolclass=StaticPool
    )
    try:
        # Simulate an installation that predates the newer tables.
        async with engine.begin() as connection:
            await connection.run_sync(User.__table__.create)
            await connection.execute(
                User.__table__.insert().values(telegram_id=42, username="keep-me")
            )

        await init_db(bind=engine)
        await init_db(bind=engine)

        async with engine.connect() as connection:
            tables = await connection.run_sync(
                lambda sync_connection: inspect(sync_connection).get_table_names()
            )
            assert "service_traffic_states" in tables
            assert "schema_migrations" in tables
            versions = await connection.execute(select(SchemaMigration.version))
            assert list(versions.scalars()) == [SCHEMA_VERSION]
            count = await connection.scalar(select(func.count()).select_from(User))
            assert count == 1
    finally:
        await engine.dispose()


async def test_v3_backfill_does_not_reroute_legacy_services_on_restart():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:", poolclass=StaticPool
    )
    try:
        async with engine.begin() as connection:
            await connection.run_sync(MikroTikServer.__table__.create)
            await connection.execute(
                MikroTikServer.__table__.insert().values(
                    name="router",
                    host="192.0.2.1",
                    api_port=8728,
                    api_ssl_port=8729,
                    username="router-user",
                    password_encrypted="encrypted",
                    wireguard_interface="wg1",
                    address_pool="10.10.0.0/29",
                    use_ssl=True,
                    ssl_verify=True,
                    is_active=True,
                    created_at=utcnow(),
                )
            )
            # Simulate a pre-v3 products table with an association and a
            # services table that does not have the snapshot column yet.
            await connection.execute(text(
                "CREATE TABLE products ("
                "id INTEGER PRIMARY KEY, mikrotik_server_id INTEGER, "
                "name VARCHAR(255), price_toman BIGINT, days INTEGER, "
                "endpoint VARCHAR(255), server_public_key VARCHAR(255))"
            ))
            await connection.execute(text(
                "CREATE TABLE services ("
                "id INTEGER PRIMARY KEY, product_id INTEGER, address VARCHAR(255))"
            ))
            await connection.execute(text(
                "INSERT INTO products "
                "(id, mikrotik_server_id, name, price_toman, days, endpoint, "
                "server_public_key) VALUES (1, 1, 'p', 1, 1, 'e', 'k')"
            ))
            await connection.execute(text(
                "INSERT INTO services (id, product_id, address) "
                "VALUES (1, 1, '10.10.0.2/32')"
            ))

        await init_db(bind=engine)
        async with engine.connect() as connection:
            assert await connection.scalar(
                text("SELECT mikrotik_server_id FROM services WHERE id = 1")
            ) == 1

        # This row represents a legacy service intentionally left on global
        # settings. A restart must not backfill it from the product again.
        async with engine.begin() as connection:
            await connection.execute(text(
                "INSERT INTO services (id, product_id, address) "
                "VALUES (2, 1, '10.10.0.3/32')"
            ))
        await init_db(bind=engine)
        async with engine.connect() as connection:
            assert await connection.scalar(
                text("SELECT mikrotik_server_id FROM services WHERE id = 2")
            ) is None
    finally:
        await engine.dispose()

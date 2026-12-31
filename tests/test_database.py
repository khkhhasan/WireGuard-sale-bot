from sqlalchemy import func, inspect, select
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from app.database import SCHEMA_VERSION, init_db
from app.models import SchemaMigration, User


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

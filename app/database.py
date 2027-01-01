from collections.abc import AsyncIterator

from sqlalchemy import insert, inspect, select, text
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from .config import get_settings

settings = get_settings()
engine = create_async_engine(settings.database_url, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


SCHEMA_VERSION = 3


async def _table_columns(connection, table: str) -> set[str]:
    return await connection.run_sync(
        lambda sync_connection: {
            column["name"]
            for column in inspect(sync_connection).get_columns(table)
        }
    )


async def init_db(bind=None) -> None:
    # Imported here to avoid a circular import at module load time.
    from .models import Base, SchemaMigration

    bind = bind or engine
    async with bind.begin() as connection:
        # This is an additive, idempotent baseline migration. create_all adds
        # missing tables without dropping or rewriting existing business rows.
        await connection.run_sync(Base.metadata.create_all)

        # create_all does not alter an existing table. Add the nullable server
        # associations used for safe multi-router provisioning.
        added_server_columns: set[str] = set()
        for table in ("products", "services"):
            columns = await _table_columns(connection, table)
            if "mikrotik_server_id" not in columns:
                await connection.execute(text(
                    f"ALTER TABLE {table} ADD COLUMN mikrotik_server_id INTEGER "
                    "REFERENCES mikrotik_servers(id) ON DELETE RESTRICT"
                ))
                added_server_columns.add(table)
            # Also repair a missing index when a column was added by an earlier
            # partial migration. IF NOT EXISTS keeps repeated init_db harmless.
            await connection.execute(text(
                f"CREATE INDEX IF NOT EXISTS ix_{table}_mikrotik_server_id "
                f"ON {table} (mikrotik_server_id)"
            ))

        # address_pool is nullable so servers from older multi-server schemas
        # can retain the legacy global-pool fallback.
        server_columns = await _table_columns(connection, "mikrotik_servers")
        if "address_pool" not in server_columns:
            await connection.execute(text(
                "ALTER TABLE mikrotik_servers ADD COLUMN address_pool VARCHAR(255)"
            ))

        # Backfill only while upgrading to schema v3 (or when the service
        # column itself was just added). Running this on every startup would
        # silently assign a newly changed product server to old services whose
        # snapshot was intentionally NULL for legacy global provisioning.
        services_columns = await _table_columns(connection, "services")
        if "mikrotik_server_id" in services_columns:
            applied = await connection.execute(select(SchemaMigration.version))
            applied_versions = set(applied.scalars())
            if "services" in added_server_columns or SCHEMA_VERSION not in applied_versions:
                await connection.execute(text(
                    "UPDATE services SET mikrotik_server_id = "
                    "(SELECT p.mikrotik_server_id FROM products p "
                    "WHERE p.id = services.product_id) "
                    "WHERE mikrotik_server_id IS NULL AND EXISTS ("
                    "SELECT 1 FROM products p WHERE p.id = services.product_id "
                    "AND p.mikrotik_server_id IS NOT NULL)"
                ))

        values = {"version": SCHEMA_VERSION}
        if connection.dialect.name == "postgresql":
            statement = postgresql_insert(SchemaMigration).values(**values).on_conflict_do_nothing(
                index_elements=["version"]
            )
        elif connection.dialect.name == "sqlite":
            statement = sqlite_insert(SchemaMigration).values(**values).on_conflict_do_nothing(
                index_elements=["version"]
            )
        else:
            result = await connection.execute(
                select(SchemaMigration.version).where(
                    SchemaMigration.version == SCHEMA_VERSION
                )
            )
            statement = None
            if result.scalar_one_or_none() is None:
                statement = insert(SchemaMigration).values(**values)
        if statement is not None:
            await connection.execute(statement)


async def session_scope() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session

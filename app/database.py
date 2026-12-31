from collections.abc import AsyncIterator

from sqlalchemy import insert, select
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from .config import get_settings

settings = get_settings()
engine = create_async_engine(settings.database_url, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


SCHEMA_VERSION = 1


async def init_db(bind=None) -> None:
    # Imported here to avoid a circular import at module load time.
    from .models import Base, SchemaMigration

    bind = bind or engine
    async with bind.begin() as connection:
        # This is an additive, idempotent baseline migration. create_all adds
        # missing tables (including service_traffic_states) without touching
        # existing business rows. The ledger gives later migrations a stable
        # starting point for SQLite and PostgreSQL installations.
        await connection.run_sync(Base.metadata.create_all)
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

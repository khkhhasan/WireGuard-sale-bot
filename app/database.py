from collections.abc import AsyncIterator

from sqlalchemy import func, insert, inspect, select, text, update
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from .config import get_settings

settings = get_settings()
engine = create_async_engine(settings.database_url, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


SCHEMA_VERSION = 4


async def _table_columns(connection, table: str) -> set[str]:
    return await connection.run_sync(
        lambda sync_connection: {
            column["name"]
            for column in inspect(sync_connection).get_columns(table)
        }
    )


async def init_db(bind=None) -> None:
    # Imported here to avoid a circular import at module load time.
    from .models import Base, SchemaMigration, User, WalletTransaction, utcnow

    bind = bind or engine
    async with bind.begin() as connection:
        # This is an additive, idempotent baseline migration. create_all adds
        # missing tables without dropping or rewriting existing business rows.
        await connection.run_sync(Base.metadata.create_all)

        # Schema v4 is additive.  In particular, do not rebuild orders or
        # users: existing receipt, service and wallet rows must survive.
        user_columns = await _table_columns(connection, "users")
        for name, ddl in (
            ("phone_number", "VARCHAR(32)"),
            ("referral_prompted", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ):
            if name not in user_columns:
                await connection.execute(text(f"ALTER TABLE users ADD COLUMN {name} {ddl}"))
        await connection.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_users_phone_number ON users (phone_number)"
        ))

        order_columns = await _table_columns(connection, "orders")
        for name, ddl in (
            ("original_amount_toman", "BIGINT"),
            ("discount_amount_toman", "BIGINT"),
            ("coupon_id", "INTEGER REFERENCES coupons(id) ON DELETE RESTRICT"),
            ("referrer_id", "BIGINT REFERENCES users(telegram_id)"),
            ("commission_snapshot", "JSON"),
            ("idempotency_key", "VARCHAR(128)"),
            ("wallet_used_amount_toman", "BIGINT"),
        ):
            if name not in order_columns:
                await connection.execute(text(f"ALTER TABLE orders ADD COLUMN {name} {ddl}"))
        await connection.execute(text(
            "UPDATE orders SET original_amount_toman = amount_toman "
            "WHERE original_amount_toman IS NULL"
        ))
        await connection.execute(text(
            "UPDATE orders SET discount_amount_toman = 0 "
            "WHERE discount_amount_toman IS NULL"
        ))
        await connection.execute(text(
            "UPDATE orders SET wallet_used_amount_toman = 0 "
            "WHERE wallet_used_amount_toman IS NULL"
        ))
        for statement in (
            "CREATE INDEX IF NOT EXISTS ix_orders_coupon_id ON orders (coupon_id)",
            "CREATE INDEX IF NOT EXISTS ix_orders_referrer_id ON orders (referrer_id)",
            (
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_orders_idempotency_key "
                "ON orders (idempotency_key)"
            ),
        ):
            await connection.execute(text(statement))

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

        applied = await connection.execute(select(SchemaMigration.version))
        applied_versions = set(applied.scalars())

        # Backfill only while upgrading from a pre-v3 schema (or when the
        # service column itself was just added).  A v3 installation already
        # has its snapshot decisions and must not be rerouted by a v4 startup.
        services_columns = await _table_columns(connection, "services")
        if "mikrotik_server_id" in services_columns:
            should_backfill_v3 = (
                "services" in added_server_columns
                or (3 not in applied_versions and SCHEMA_VERSION not in applied_versions)
            )
            if should_backfill_v3:
                await connection.execute(text(
                    "UPDATE services SET mikrotik_server_id = "
                    "(SELECT p.mikrotik_server_id FROM products p "
                    "WHERE p.id = services.product_id) "
                    "WHERE mikrotik_server_id IS NULL AND EXISTS ("
                    "SELECT 1 FROM products p WHERE p.id = services.product_id "
                    "AND p.mikrotik_server_id IS NOT NULL)"
                ))

        # Snapshot each pre-ledger cached balance exactly once.  The unique
        # opening:<telegram_id> key also makes a partial manual retry safe.
        if SCHEMA_VERSION not in applied_versions:
            await connection.execute(text(
                "UPDATE users SET wallet_balance = 0 WHERE wallet_balance IS NULL"
            ))
            users = (await connection.execute(
                select(User.telegram_id, User.wallet_balance, User.created_at)
            )).mappings().all()
            for row in users:
                user_id = row["telegram_id"]
                balance = int(row["wallet_balance"] or 0)
                if balance == 0:
                    continue
                exists = await connection.scalar(
                    select(WalletTransaction.id).where(
                        WalletTransaction.user_id == user_id
                    ).limit(1)
                )
                if exists is not None:
                    credit = await connection.scalar(
                        select(func.coalesce(func.sum(WalletTransaction.amount_toman), 0)).where(
                            WalletTransaction.user_id == user_id,
                            WalletTransaction.type == "credit",
                        )
                    )
                    debit = await connection.scalar(
                        select(func.coalesce(func.sum(WalletTransaction.amount_toman), 0)).where(
                            WalletTransaction.user_id == user_id,
                            WalletTransaction.type == "debit",
                        )
                    )
                    ledger_balance = int(credit or 0) - int(debit or 0)
                    if balance != ledger_balance:
                        await connection.execute(
                            update(User)
                            .where(User.telegram_id == user_id)
                            .values(wallet_balance=ledger_balance)
                        )
                    continue
                await connection.execute(insert(WalletTransaction).values(
                    user_id=user_id,
                    type="credit" if balance > 0 else "debit",
                    amount_toman=abs(balance),
                    balance_after=balance,
                    kind="opening_balance",
                    ref_type="system",
                    ref_id=str(user_id),
                    note="Opening balance during wallet ledger migration",
                    idempotency_key=f"opening:{user_id}",
                    created_at=row["created_at"] or utcnow(),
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

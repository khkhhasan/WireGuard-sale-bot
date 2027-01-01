"""Append-only wallet accounting shared by purchases, approvals and referrals.

``User.wallet_balance`` remains for fast lookups and backwards compatibility,
but every financial mutation also writes a WalletTransaction.  The ledger is
the source of truth; the cached column is checked against it on every change.
"""

from sqlalchemy import case, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .errors import BusinessError
from .models import Transaction, User, WalletTransaction, utcnow
from .security import new_reference


async def get_ledger_balance(session: AsyncSession, user_id: int) -> int:
    """Return the signed sum of all immutable wallet entries."""
    signed_amount = case(
        (WalletTransaction.type == "credit", WalletTransaction.amount_toman),
        (WalletTransaction.type == "debit", -WalletTransaction.amount_toman),
        else_=0,
    )
    balance = await session.scalar(
        select(func.coalesce(func.sum(signed_amount), 0)).where(
            WalletTransaction.user_id == user_id
        )
    )
    return int(balance or 0)


async def list_wallet_transactions(
    session: AsyncSession, user_id: int, limit: int = 20
) -> list[WalletTransaction]:
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    result = await session.execute(
        select(WalletTransaction)
        .where(WalletTransaction.user_id == user_id)
        .order_by(WalletTransaction.id.desc())
        .limit(limit)
    )
    return list(result.scalars())


async def ensure_opening_balance(session: AsyncSession, user: User) -> WalletTransaction | None:
    """Snapshot a pre-ledger balance once, without rewriting its history.

    This also makes old test/installation databases created with ``create_all``
    safe before they have run the full v4 migration.  Existing ledger rows are
    never replaced by an opening balance.
    """
    if user.wallet_balance is None:
        user.wallet_balance = 0
    existing = await session.scalar(
        select(WalletTransaction.id)
        .where(WalletTransaction.user_id == user.telegram_id)
        .limit(1)
    )
    if existing is not None or user.wallet_balance == 0:
        return None
    balance = int(user.wallet_balance)
    values = {
        "user_id": user.telegram_id,
        "type": "credit" if balance > 0 else "debit",
        "amount_toman": abs(balance),
        "balance_after": balance,
        "kind": "opening_balance",
        "ref_type": "system",
        "ref_id": str(user.telegram_id),
        "note": "Opening balance during wallet ledger migration",
        "idempotency_key": f"opening:{user.telegram_id}",
        "created_at": user.created_at or utcnow(),
    }
    dialect = session.bind.dialect.name
    if dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as sqlite_insert

        statement = sqlite_insert(WalletTransaction).values(**values).on_conflict_do_nothing(
            index_elements=["idempotency_key"]
        )
    elif dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as postgresql_insert

        statement = postgresql_insert(WalletTransaction).values(**values).on_conflict_do_nothing(
            index_elements=["idempotency_key"]
        )
    else:
        entry = WalletTransaction(**values)
        session.add(entry)
        await session.flush()
        return entry
    await session.execute(statement)
    return await session.scalar(
        select(WalletTransaction).where(
            WalletTransaction.idempotency_key == values["idempotency_key"]
        )
    )


async def change_wallet(
    session: AsyncSession,
    user_id: int,
    delta: int,
    *,
    kind: str,
    ref_type: str,
    ref_id: str | int | None = None,
    order_id: int | None = None,
    created_by: int | None = None,
    note: str | None = None,
    idempotency_key: str | None = None,
) -> WalletTransaction:
    """Atomically change the cached balance and append one ledger entry.

    The caller owns the surrounding transaction.  In particular, provisioning
    can still roll back both the order and its wallet entry together.  The
    atomic User update serializes competing debits on PostgreSQL; the ledger
    check after the update detects any cache/ledger divergence before commit.
    """
    delta = int(delta)
    if delta == 0:
        raise BusinessError("Wallet amount cannot be zero.")
    key = idempotency_key or new_reference("WLT")
    if len(key) > 128:
        raise BusinessError("Wallet idempotency key is too long.")
    existing = await session.scalar(
        select(WalletTransaction).where(WalletTransaction.idempotency_key == key)
    )
    if existing is not None:
        if existing.user_id != user_id:
            raise BusinessError("Wallet idempotency key belongs to another user.")
        return existing

    user = await session.get(User, user_id)
    if user is None:
        raise BusinessError("User not found.")
    await ensure_opening_balance(session, user)

    if delta < 0:
        conditions = [User.telegram_id == user_id, User.wallet_balance >= -delta]
    else:
        conditions = [User.telegram_id == user_id]
    result = await session.execute(
        update(User)
        .where(*conditions)
        .values(wallet_balance=User.wallet_balance + delta)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        if delta < 0:
            raise BusinessError("Insufficient wallet balance.")
        raise BusinessError("User not found.")
    await session.refresh(user)

    # This statement sees other committed entries as well as entries already
    # flushed in this transaction, but not the entry about to be inserted.
    ledger_before = await get_ledger_balance(session, user_id)
    expected_balance = ledger_before + delta
    if int(user.wallet_balance) != expected_balance:
        raise BusinessError(
            "Wallet ledger and cached balance differ; reconciliation is required."
        )

    entry = WalletTransaction(
        user_id=user_id,
        order_id=order_id,
        type="credit" if delta > 0 else "debit",
        amount_toman=abs(delta),
        balance_after=int(user.wallet_balance),
        kind=kind,
        ref_type=ref_type,
        ref_id=str(ref_id) if ref_id is not None else None,
        created_by=created_by,
        note=note,
        idempotency_key=key,
    )
    session.add(entry)
    await session.flush()
    # Keep the old table as a compatibility projection for existing reports
    # and older administrative exports.  New code never uses it for balances.
    session.add(Transaction(
        user_id=user_id,
        order_id=order_id,
        kind=kind,
        amount_toman=delta,
        status="paid",
        note=note,
    ))
    return entry


async def reconcile_wallet_cache(session: AsyncSession, user: User) -> int:
    """Repair only the denormalized cache from the immutable ledger.

    PostgreSQL row locking keeps this administrative repair from racing a wallet
    mutation.  Telegram balance display deliberately does not call this function.
    """
    await ensure_opening_balance(session, user)
    locked = await session.scalar(
        select(User).where(User.telegram_id == user.telegram_id).with_for_update()
    )
    if locked is None:
        raise BusinessError("User not found.")
    balance = await get_ledger_balance(session, locked.telegram_id)
    if locked.wallet_balance != balance:
        locked.wallet_balance = balance
        await session.flush()
    return balance

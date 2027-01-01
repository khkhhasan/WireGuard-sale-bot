"""Encrypted, portable backups for SQLite and PostgreSQL installations."""

import argparse
import base64
import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from .database import SessionLocal, init_db
from .models import (
    AuditLog,
    Commission,
    Coupon,
    MikroTikServer,
    Order,
    Product,
    Referral,
    Service,
    ServiceTrafficState,
    Setting,
    Ticket,
    TicketMessage,
    Transaction,
    User,
    WalletTransaction,
    utcnow,
)
from .security import decrypt_secret, encrypt_secret


class BackupError(RuntimeError):
    pass


# Insertion order respects foreign keys; reversal is used for restoration.
TABLES = (
    User,
    Referral,
    MikroTikServer,
    Coupon,
    Product,
    Order,
    Service,
    ServiceTrafficState,
    Transaction,
    WalletTransaction,
    Commission,
    AuditLog,
    Setting,
    Ticket,
    TicketMessage,
)
FORMAT_VERSION = 4
PRE_LEDGER_FORMAT_VERSION = 3
LEGACY_FORMAT_VERSION = 1
PRE_SERVER_FORMAT_VERSION = 2
_TYPE_KEY = "__wireguard_backup_type__"


def _encode(value):
    if isinstance(value, datetime):
        return {_TYPE_KEY: "datetime", "value": value.isoformat()}
    if isinstance(value, bytes):
        return {
            _TYPE_KEY: "bytes",
            "value": base64.b64encode(value).decode("ascii"),
        }
    return value


def _decode(value):
    if isinstance(value, dict) and _TYPE_KEY in value:
        kind = value.get(_TYPE_KEY)
        if kind == "datetime":
            return datetime.fromisoformat(value["value"])
        if kind == "bytes":
            return base64.b64decode(value["value"], validate=True)
        raise ValueError("Unknown backup value type.")
    return value


def _columns(model) -> list[str]:
    return [column.key for column in model.__mapper__.columns]


async def _snapshot(session: AsyncSession, model) -> list[dict]:
    result = await session.execute(select(model))
    columns = _columns(model)
    return [
        {key: _encode(getattr(row, key)) for key in columns}
        for row in result.scalars()
    ]


async def create_backup(session: AsyncSession, destination: str | Path) -> Path:
    """Write an authenticated encrypted backup with owner-only permissions."""
    payload = {
        "format": FORMAT_VERSION,
        "created_at": _encode(utcnow()),
        "tables": {},
    }
    for model in TABLES:
        payload["tables"][model.__tablename__] = await _snapshot(session, model)
    try:
        encrypted = encrypt_secret(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        )
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.", dir=path.parent
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(encrypted)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary_name, 0o600)
            os.replace(temporary_name, path)
            os.chmod(path, 0o600)
        except Exception:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
            raise
        return path
    except Exception as exc:
        raise BackupError("Could not create the encrypted backup.") from exc


async def restore_backup(session: AsyncSession, source: str | Path) -> None:
    """Validate and restore a backup in one transaction.

    The caller should stop the bot before restoring. No rows are deleted until
    the encrypted payload and every table/column shape have been validated.
    """
    try:
        encrypted = Path(source).read_text(encoding="utf-8").strip()
        payload = json.loads(decrypt_secret(encrypted))
        version = payload.get("format")
        if version not in {
            LEGACY_FORMAT_VERSION,
            PRE_SERVER_FORMAT_VERSION,
            PRE_LEDGER_FORMAT_VERSION,
            FORMAT_VERSION,
        }:
            raise ValueError("Unsupported backup format.")
        table_payload = payload.get("tables")
        current_tables = {model.__tablename__ for model in TABLES}
        if not isinstance(table_payload, dict) or not set(table_payload).issubset(
            current_tables
        ):
            raise TypeError("Backup table set is invalid.")
        if version == FORMAT_VERSION:
            if set(table_payload) != current_tables:
                raise ValueError("Backup table set is invalid.")
        else:
            # Older formats predate one or more additive tables.  They remain
            # restorable; missing tables simply restore as empty collections.
            ledger_tables = {
                "referrals", "coupons", "wallet_transactions", "commissions"
            }
            required_tables = current_tables - ledger_tables
            if version in {LEGACY_FORMAT_VERSION, PRE_SERVER_FORMAT_VERSION}:
                required_tables -= {"mikrotik_servers"}
            if version == LEGACY_FORMAT_VERSION:
                required_tables -= {"tickets", "ticket_messages"}
            if not required_tables.issubset(table_payload):
                raise ValueError("Legacy backup table set is invalid.")
        decoded: dict[type, list[dict]] = {}
        for model in TABLES:
            rows = table_payload.get(model.__tablename__, [])
            if not isinstance(rows, list):
                raise TypeError("Backup rows are invalid.")
            current_columns = set(_columns(model))
            decoded_rows = []
            for row in rows:
                if not isinstance(row, dict):
                    raise TypeError("Backup columns are invalid.")
                if version == FORMAT_VERSION:
                    if set(row) != current_columns:
                        raise ValueError("Backup columns are invalid.")
                elif not set(row).issubset(current_columns):
                    # Older backups may omit any fields introduced later, but
                    # unknown fields are still rejected rather than silently
                    # discarding data or executing unexpected values.
                    raise ValueError("Backup columns are invalid.")
                # Missing fields are omitted so model defaults (NULL/False)
                # apply when restoring an older backup.
                decoded_rows.append({key: _decode(value) for key, value in row.items()})
            if model is Order:
                for row in decoded_rows:
                    row.setdefault("original_amount_toman", row.get("amount_toman"))
                    row.setdefault("discount_amount_toman", 0)
                    row.setdefault("wallet_used_amount_toman", 0)
            decoded[model] = decoded_rows
    except Exception as exc:
        raise BackupError("Backup is invalid or cannot be decrypted.") from exc

    try:
        # Restore is a standalone administrative operation, not part of a
        # caller's business transaction.
        await session.rollback()
        session.expunge_all()
        for model in reversed(TABLES):
            await session.execute(delete(model))
        for model in TABLES:
            for row in decoded[model]:
                session.add(model(**row))
        # Backups from before the ledger did not contain WalletTransaction
        # rows.  Snapshot each restored cached balance once so the next wallet
        # operation cannot see an empty ledger beside a non-zero cache.
        from .ledger import ensure_opening_balance

        restored_users = (await session.execute(select(User))).scalars().all()
        for user in restored_users:
            await ensure_opening_balance(session, user)
        await session.commit()
    except Exception as exc:
        await session.rollback()
        raise BackupError("Could not restore backup; changes were rolled back.") from exc


async def _run(args: argparse.Namespace) -> None:
    await init_db()
    async with SessionLocal() as session:
        if args.command == "create":
            path = await create_backup(session, args.path)
            print(f"Encrypted backup created: {path}")
        else:
            await restore_backup(session, args.path)
            print("Backup restored successfully.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypted WireGuard sale bot backup.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    create = subparsers.add_parser("create", help="Create an encrypted backup.")
    create.add_argument("path", help="Destination file; permissions are set to 600.")
    restore = subparsers.add_parser("restore", help="Restore after stopping the bot.")
    restore.add_argument("path", help="Encrypted backup file.")
    args = parser.parse_args()
    try:
        import asyncio

        asyncio.run(_run(args))
    except BackupError as exc:
        parser.exit(1, f"Error: {exc}\n")


if __name__ == "__main__":
    main()

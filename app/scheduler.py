"""Background expiry reminders and encrypted daily backups.

The traffic controller remains responsible for revoking expired peers.  This
module only sends renewal reminders and writes backups; it never provisions or
changes a service's financial state.
"""

import asyncio
import hashlib
import html
import logging
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from aiogram.types import FSInputFile
from sqlalchemy import delete, select

from .backup import create_backup
from .compat import UTC
from .keyboards import main_menu
from .models import AuditLog, Service, Setting, User, utcnow
from .runtime import get_runtime_settings

logger = logging.getLogger(__name__)

try:
    BACKUP_TIMEZONE = ZoneInfo("Asia/Tehran")
except Exception:  # noqa: BLE001 - pragma: no cover; minimal Python installations
    from datetime import timezone

    BACKUP_TIMEZONE = timezone(timedelta(hours=3, minutes=30), name="Asia/Tehran")

REMINDER_ACTION = "scheduler_expiry_reminder"
_CLAIM_PREFIX = "scheduler:expiry:"


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _reminder_target(service_ref: str, expires_at: datetime) -> str:
    # A renewal changes this timestamp and therefore gets a new reminder.  The
    # reminder window is deliberately not part of the key: changing the window
    # must not send the same expiry notification again.
    return f"service:{service_ref}:expires:{int(_as_utc(expires_at).timestamp())}"


def _claim_key(target: str) -> str:
    # Setting.key is intentionally short.  Hashing also keeps arbitrary
    # service references from becoming configuration keys.
    digest = hashlib.sha256(target.encode("utf-8")).hexdigest()
    return _CLAIM_PREFIX + digest


async def _claim_reminder(session, key: str) -> bool:
    """Atomically claim a reminder across processes, not just tasks.

    Setting has a primary key, so the dialect-specific insert is an atomic
    compare-and-set.  The internal key is backed up with the other settings;
    it is never exposed by the runtime-settings editor.
    """
    values = {"key": key, "value": utcnow().isoformat()}
    dialect = session.bind.dialect.name
    try:
        if dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert

            statement = insert(Setting).values(**values).on_conflict_do_nothing(
                index_elements=["key"]
            )
        elif dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert

            statement = insert(Setting).values(**values).on_conflict_do_nothing(
                index_elements=["key"]
            )
        else:
            if await session.get(Setting, key) is not None:
                await session.rollback()
                return False
            session.add(Setting(**values))
            await session.commit()
            return True
        result = await session.execute(statement)
        await session.commit()
        return result.rowcount == 1
    except Exception:
        await session.rollback()
        logger.warning("Could not claim expiry reminder %s", key, exc_info=True)
        return False


async def _release_reminder_claim(session_factory, key: str, target: str) -> None:
    """Allow a retry after an ordinary Telegram send failure."""
    async with session_factory() as session:
        await session.execute(delete(Setting).where(Setting.key == key))
        await session.execute(delete(AuditLog).where(
            AuditLog.action == REMINDER_ACTION,
            AuditLog.target == target,
        ))
        await session.commit()


async def _record_reminder(session_factory, target: str, user_id: int) -> None:
    async with session_factory() as session:
        session.add(AuditLog(
            admin_id=0,
            action=REMINDER_ACTION,
            target=target,
            details=f"user_id={user_id}",
        ))
        await session.commit()


async def send_expiry_reminders(
    session_factory,
    bot,
    *,
    now: datetime | None = None,
    runtime=None,
) -> int:
    """Send each active service's expiry reminder at most once per expiry.

    A persistent atomic claim prevents duplicate sends when the scheduler is
    restarted or another worker is running.  If Telegram rejects the send, the
    claim is removed so a later pass can retry.
    """
    now = _as_utc(now or utcnow())
    async with session_factory() as session:
        runtime = runtime or await get_runtime_settings(session)
        if not runtime.reminder_enabled or runtime.reminder_days <= 0:
            return 0
        horizon = now + timedelta(days=runtime.reminder_days)
        rows = (await session.execute(
            select(
                Service.id,
                Service.service_ref,
                Service.expires_at,
                User.telegram_id,
            )
            .join(User, User.telegram_id == Service.user_id)
            .where(Service.is_active.is_(True), User.is_blocked.is_(False))
        )).all()

    candidates = []
    for service_id, service_ref, expires_at, user_id in rows:
        expires_at = _as_utc(expires_at)
        if now < expires_at <= horizon:
            candidates.append((service_id, service_ref, expires_at, user_id))

    sent = 0
    for _service_id, service_ref, expires_at, user_id in candidates:
        target = _reminder_target(service_ref, expires_at)
        key = _claim_key(target)
        async with session_factory() as session:
            already_recorded = await session.scalar(select(AuditLog.id).where(
                AuditLog.action == REMINDER_ACTION,
                AuditLog.target == target,
            ).limit(1))
            if already_recorded is not None:
                continue
            claimed = await _claim_reminder(session, key)
        if not claimed:
            continue
        expires_label = _as_utc(expires_at).strftime("%Y-%m-%d %H:%M UTC")
        try:
            await bot.send_message(
                user_id,
                "⏰ سرویس <b>" + html.escape(service_ref) + "</b> تا "
                + expires_label + " منقضی می‌شود.\n"
                "برای تمدید از «سرویس‌های من» استفاده کنید.",
                reply_markup=main_menu(),
            )
        except Exception:  # noqa: BLE001 - a blocked user must not stop other reminders
            await _release_reminder_claim(session_factory, key, target)
            logger.info("Could not send expiry reminder for %s", service_ref)
            continue
        try:
            await _record_reminder(session_factory, target, user_id)
        except Exception:  # noqa: BLE001 - the claim still prevents duplicates
            # The atomic claim still prevents a duplicate on the next pass.
            logger.warning("Could not record expiry reminder audit for %s", service_ref)
        sent += 1
    return sent


def _prune_backups(directory: Path, retention: int) -> None:
    files = sorted(
        directory.glob("wireguard-sale-*.bin"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    for old in files[retention:]:
        try:
            old.unlink()
        except OSError:
            logger.warning("Could not remove old backup %s", old)


async def create_scheduled_backup(
    session_factory,
    runtime,
    *,
    now: datetime | None = None,
    bot=None,
) -> Path | None:
    """Create one encrypted backup and optionally send it to a Telegram channel."""
    if not runtime.backup_enabled:
        return None
    now = _as_utc(now or utcnow())
    local_now = now.astimezone(BACKUP_TIMEZONE)
    directory = Path(runtime.backup_directory).expanduser()
    destination = directory / f"wireguard-sale-{local_now:%Y%m%d-%H%M%S}.bin"
    async with session_factory() as session:
        await create_backup(session, destination)
    await asyncio.to_thread(_prune_backups, directory, runtime.backup_retention)
    if runtime.backup_channel_id is not None:
        if bot is None:
            raise ValueError("A bot is required to deliver a scheduled backup.")
        await bot.send_document(
            chat_id=runtime.backup_channel_id,
            document=FSInputFile(str(destination)),
            caption=f"💾 بکاپ رمزنگاری‌شده\n📄 {destination.name}",
        )
    return destination


class BackgroundScheduler:
    """Run reminder and backup passes without blocking Telegram polling."""

    def __init__(
        self,
        session_factory,
        bot_factory,
        *,
        poll_interval: float = 300,
    ):
        self._session_factory = session_factory
        self._bot_factory = bot_factory
        self._poll_interval = poll_interval
        self._lock = asyncio.Lock()
        self._last_backup_date = None

    async def run(self) -> None:
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                # A failed backup/reminder pass must not stop polling or traffic
                # accounting.  The next pass retries ordinary failures.
                logger.exception("Background scheduler pass failed")
            await asyncio.sleep(self._poll_interval)

    def _backup_due(self, now: datetime, runtime) -> bool:
        local_now = now.astimezone(BACKUP_TIMEZONE)
        if self._last_backup_date == local_now.date():
            return False
        hour, minute = (int(part) for part in runtime.backup_time.split(":"))
        scheduled = local_now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        # If the process starts after the configured time, catch up once rather
        # than silently skipping the day's backup.
        return local_now >= scheduled

    async def run_once(self, now: datetime | None = None) -> dict:
        """Execute one due pass; exposed separately for deterministic tests."""
        now = _as_utc(now or utcnow())
        async with self._lock:
            async with self._session_factory() as session:
                runtime = await get_runtime_settings(session)
            bot = None
            try:
                reminders = 0
                if runtime.reminder_enabled:
                    bot = self._bot_factory()
                    reminders = await send_expiry_reminders(
                        self._session_factory, bot, now=now, runtime=runtime
                    )
                backup = None
                if runtime.backup_enabled and self._backup_due(now, runtime):
                    # Mark the attempt before doing I/O so a persistent failure
                    # does not create a backup every scheduler pass.
                    self._last_backup_date = now.astimezone(BACKUP_TIMEZONE).date()
                    if runtime.backup_channel_id is not None and bot is None:
                        bot = self._bot_factory()
                    backup = await create_scheduled_backup(
                        self._session_factory, runtime, now=now, bot=bot
                    )
                return {"reminders": reminders, "backup": backup}
            finally:
                if bot is not None:
                    bot_session = getattr(bot, "session", None)
                    if bot_session is not None:
                        await bot_session.close()

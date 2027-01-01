"""Referral edges, phone lookup and snapshotted referral rates."""

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .errors import BusinessError
from .models import Referral, Setting, User

_REWARD_KEY = "referral_reward_percent"
_DISCOUNT_KEY = "referral_discount_percent"
_ENABLED_KEY = "referral_enabled"
_FA_DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")


def normalize_phone(raw) -> str:
    digits = "".join(
        char for char in str(raw or "").translate(_FA_DIGITS) if char.isdigit()
    )
    if digits.startswith("98") and len(digits) > 10:
        digits = digits[2:]
    digits = digits.removeprefix("0")
    return digits[-10:] if len(digits) >= 10 else digits


def canonical_phone(raw) -> str | None:
    core = normalize_phone(raw)
    return f"0{core}" if len(core) == 10 else None


async def get_referrer_id(session: AsyncSession, user_id: int) -> int | None:
    return await session.scalar(
        select(Referral.referrer_id).where(Referral.referred_user_id == user_id)
    )


async def find_referrer(
    session: AsyncSession, identifier, exclude_user_id: int | None = None
) -> User | None:
    """Find a user by Telegram ID, @username, or normalized Iranian phone."""
    value = str(identifier or "").strip()
    if not value:
        return None
    username = value.lstrip("@")
    candidate = None
    if username.isdigit():
        candidate = await session.get(User, int(username))
    if candidate is None and not username.isdigit():
        candidate = await session.scalar(
            select(User).where(func.lower(User.username) == username.lower())
        )
    if candidate is None:
        core = normalize_phone(value)
        if len(core) == 10:
            for user in (await session.scalars(
                select(User).where(User.phone_number.is_not(None))
            )).all():
                if normalize_phone(user.phone_number) == core:
                    candidate = user
                    break
    if candidate is None or candidate.telegram_id == exclude_user_id:
        return None
    return candidate


async def set_referrer(
    session: AsyncSession,
    user_id: int,
    identifier,
    *,
    admin_id: int | None = None,
    allow_change: bool = False,
) -> Referral:
    """Set a referral edge, rejecting self-reference and cycles."""
    user = await session.get(User, user_id)
    if user is None:
        raise BusinessError("User not found.")
    referrer = await find_referrer(session, identifier, exclude_user_id=user_id)
    if referrer is None:
        raise BusinessError("Referrer user was not found.")
    if referrer.telegram_id == user_id:
        raise BusinessError("You cannot refer yourself.")

    # Follow the proposed referrer's existing chain before changing an edge.
    current = referrer
    seen: set[int] = set()
    while current.telegram_id not in seen:
        if current.telegram_id == user_id:
            raise BusinessError("This referral would create a cycle.")
        seen.add(current.telegram_id)
        next_id = await get_referrer_id(session, current.telegram_id)
        if next_id is None:
            break
        current = await session.get(User, next_id)
        if current is None:
            break

    edge = await session.scalar(
        select(Referral).where(Referral.referred_user_id == user_id)
    )
    if edge is not None and edge.referrer_id == referrer.telegram_id:
        user.referral_prompted = True
        await session.flush()
        return edge
    if edge is not None and not allow_change:
        raise BusinessError("A referrer is already registered for this user.")
    previous = edge.referrer_id if edge is not None else None
    if edge is None:
        edge = Referral(
            referrer_id=referrer.telegram_id,
            referred_user_id=user_id,
        )
        session.add(edge)
    else:
        edge.referrer_id = referrer.telegram_id
    user.referral_prompted = True
    await session.flush()
    if admin_id is not None:
        from .models import AuditLog

        session.add(AuditLog(
            admin_id=admin_id,
            action="set_referrer",
            target=str(user_id),
            details=f"previous={previous}; new={referrer.telegram_id}",
        ))
    return edge


async def clear_referrer(
    session: AsyncSession, user_id: int, *, admin_id: int | None = None
) -> None:
    user = await session.get(User, user_id)
    if user is None:
        raise BusinessError("User not found.")
    edge = await session.scalar(
        select(Referral).where(Referral.referred_user_id == user_id)
    )
    if edge is not None:
        await session.delete(edge)
    user.referral_prompted = True
    await session.flush()
    if admin_id is not None:
        from .models import AuditLog

        session.add(AuditLog(
            admin_id=admin_id,
            action="clear_referrer",
            target=str(user_id),
        ))


async def set_own_phone(session: AsyncSession, user_id: int, raw_phone: str) -> User:
    user = await session.get(User, user_id)
    if user is None:
        raise BusinessError("User not found.")
    phone = canonical_phone(raw_phone)
    if phone is None:
        raise BusinessError("Enter a valid Iranian mobile number, for example 09123456789.")
    duplicate = await session.scalar(
        select(User).where(User.phone_number == phone, User.telegram_id != user_id)
    )
    if duplicate is not None:
        raise BusinessError("This phone number is already registered.")
    user.phone_number = phone
    await session.flush()
    return user


async def _setting(session: AsyncSession, key: str, default: str) -> str:
    row = await session.get(Setting, key)
    return row.value if row is not None else default


def _percent(value: str, default: float) -> float:
    try:
        return max(0.0, min(100.0, float(value)))
    except (TypeError, ValueError):
        return default


async def referral_rates(session: AsyncSession) -> dict[str, float | bool]:
    enabled = (await _setting(session, _ENABLED_KEY, "true")).lower() not in {
        "false", "0", "no", "off"
    }
    return {
        "enabled": enabled,
        "reward_percent": _percent(
            await _setting(session, _REWARD_KEY, "5"), 5.0
        ) if enabled else 0.0,
        "discount_percent": _percent(
            await _setting(session, _DISCOUNT_KEY, "0"), 0.0
        ) if enabled else 0.0,
    }

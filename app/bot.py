import asyncio
import copy
import html
import ipaddress
import logging
import signal
from datetime import datetime, timedelta

from aiogram import Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.filters import Command, CommandStart
from aiogram.filters.command import CommandObject
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import BufferedInputFile, CallbackQuery, Message
from sqlalchemy import func, select

from .config import get_settings
from .database import SessionLocal, init_db
from .health import collect_health
from .keyboards import (
    back_row,
    button,
    main_menu,
    markup,
    mikrotik_servers_keyboard,
    orders_keyboard,
    products_keyboard,
    services_keyboard,
    ticket_detail_keyboard,
    tickets_keyboard,
    users_keyboard,
)
from .ledger import get_ledger_balance, list_wallet_transactions
from .models import (
    AuditLog,
    Coupon,
    MikroTikServer,
    Order,
    Product,
    Referral,
    Service,
    Setting,
    Ticket,
    TicketMessage,
    User,
    utcnow,
)
from .referral import (
    clear_referrer,
    get_referrer_id,
    referral_rates,
    set_own_phone,
    set_referrer,
)
from .reports import ReportError, build_report
from .runtime import (
    EDITABLE_RUNTIME_FIELDS,
    SENSITIVE_FIELDS,
    decrypt_setting_value,
    encrypt_setting_value,
    get_runtime_settings,
    set_runtime_setting,
)
from .scheduler import BackgroundScheduler
from .services import (
    BusinessError,
    adjust_wallet,
    apply_wallet_deduction,
    approve_order,
    automatic_product_defaults,
    check_mikrotik_connection,
    check_mikrotik_server_connection,
    close_ticket,
    create_automatic_product,
    create_card_order,
    create_coupon,
    create_mikrotik_server,
    create_ticket,
    create_topup_order,
    get_or_create_user,
    reject_order,
    renew_service,
    reply_ticket,
    set_user_blocked,
    validate_product_endpoint,
    validate_product_public_key,
    wallet_purchase,
)
from .supervisor import BotSupervisor
from .traffic import TrafficController
from .version import APP_VERSION
from .wireguard import ProvisioningError, build_config, build_wireguard_uri

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger(__name__)
settings = get_settings()
router = Router()


class MikrotikServerForm(StatesGroup):
    host = State()
    api_port = State()
    api_ssl_port = State()
    username = State()
    password = State()
    wireguard_interface = State()
    address_pool = State()


_supervisor: BotSupervisor | None = None
_traffic_task: asyncio.Task | None = None
_scheduler_task: asyncio.Task | None = None


def is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def callback_idempotency(prefix: str, callback: CallbackQuery) -> str:
    """Build a stable retry key, also tolerating lightweight test messages."""
    message = callback.message
    chat = getattr(message, "chat", None)
    chat_id = getattr(chat, "id", getattr(message, "chat_id", 0))
    message_id = getattr(message, "message_id", getattr(message, "chat_id", 0))
    return f"{prefix}:{callback.from_user.id}:{chat_id}:{message_id}"


def format_datetime(value: datetime | None) -> str:
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=utcnow().tzinfo)
    return value.strftime("%Y-%m-%d %H:%M UTC")


async def edit_or_answer(callback: CallbackQuery, text: str, reply_markup=None) -> None:
    try:
        await callback.message.edit_text(text, reply_markup=reply_markup)
    except TelegramBadRequest:
        await callback.message.answer(text, reply_markup=reply_markup)


async def ensure_user(telegram_user) -> User:
    async with SessionLocal() as session:
        user = await get_or_create_user(session, telegram_user)
        await session.commit()
        return user


async def get_setting(session, key: str, default: str = "") -> str:
    item = await session.get(Setting, key)
    return decrypt_setting_value(key, item.value) if item else default


async def set_setting(session, key: str, value: str) -> None:
    stored_value = encrypt_setting_value(key, value)
    item = await session.get(Setting, key)
    if item is None:
        item = Setting(key=key, value=stored_value)
        session.add(item)
    else:
        item.value = stored_value


async def bank_details(session) -> dict[str, str]:
    return {
        "card": await get_setting(session, "bank_card_number", settings.bank_card_number),
        "account": await get_setting(session, "bank_account_name", settings.bank_account_name),
        "description": await get_setting(session, "bank_description", settings.bank_description),
    }


async def maintenance_enabled() -> bool:
    async with SessionLocal() as session:
        return (await get_setting(session, "maintenance", "false")).lower() == "true"


async def notify_admins(bot: Bot, text: str) -> None:
    for admin_id in settings.admin_ids:
        try:
            await bot.send_message(admin_id, text)
        except Exception:
            logger.warning("Could not notify admin %s", admin_id, exc_info=True)


def payment_instructions(order: Order, details: dict[str, str]) -> str:
    return (
        f"🧾 سفارش <b>{esc(order.order_ref)}</b> با شناسه <b>{order.id}</b> ایجاد شد.\n"
        f"مبلغ: <b>{order.amount_toman:,} تومان</b>\n"
        f"پرداخت با کیف پول: {order.wallet_used_amount_toman or 0:,} | "
        f"باقی‌مانده کارت: <b>{order.card_amount_toman:,} تومان</b>\n\n"
        f"💳 کارت: {esc(details['card'] or 'توسط مدیر تنظیم نشده')}\n"
        f"🏦 نام: {esc(details['account'] or 'توسط مدیر تنظیم نشده')}\n"
        f"📝 {esc(details['description'])}\n\n"
        f"پس از واریز، رسید را با دستور زیر ارسال کنید:\n"
        f"<code>/receipt {order.id} توضیح رسید</code>"
    )


# ---------------------------------------------------------------------------
# User commands
# ---------------------------------------------------------------------------


@router.message(CommandStart())
@router.message(Command("menu"))
async def start_handler(message: Message, command: CommandObject) -> None:
    if message.from_user is None:
        return
    user = await ensure_user(message.from_user)
    if command.args and command.command == "start":
        try:
            async with SessionLocal() as session:
                await set_referrer(session, user.telegram_id, command.args.strip())
                await session.commit()
        except BusinessError as exc:
            await message.answer(f"❌ {esc(exc)}")
    if user.is_blocked:
        await message.answer("حساب شما مسدود شده است. با پشتیبانی تماس بگیرید.")
        return
    if await maintenance_enabled() and not is_admin(user.telegram_id):
        await message.answer("سامانه موقتاً در حالت تعمیرات است. لطفاً بعداً مراجعه کنید.")
        return
    await message.answer(
        f"سلام {esc(message.from_user.full_name)} 🌹\nانتخاب کنید:",
        reply_markup=main_menu(is_admin(user.telegram_id)),
    )


@router.message(Command("help"))
async def help_command(message: Message) -> None:
    await message.answer(help_text(), reply_markup=main_menu(is_admin(message.from_user.id)))


@router.callback_query(F.data == "help:show")
async def help_callback(callback: CallbackQuery) -> None:
    await callback.answer()
    await edit_or_answer(callback, help_text(), main_menu(is_admin(callback.from_user.id)))


@router.callback_query(F.data == "menu:main")
async def main_menu_callback(callback: CallbackQuery) -> None:
    await callback.answer()
    await edit_or_answer(
        callback,
        "منوی اصلی",
        main_menu(is_admin(callback.from_user.id)),
    )


def help_text() -> str:
    return (
        "❓ <b>راهنما</b>\n"
        "<code>/buy</code> — خرید سرویس\n"
        "<code>/my_services</code> — سرویس‌های من\n"
        "<code>/config SERVICE_REF</code> — دریافت فایل کانفیگ\n"
        "<code>/renew SERVICE_REF</code> — تمدید با کیف پول\n"
        "<code>/wallet</code> — موجودی کیف پول\n"
        "<code>/topup AMOUNT</code> — درخواست افزایش موجودی\n"
        "<code>/wallet_history</code> — تاریخچه دفترکل کیف پول\n"
        "<code>/referral REFERRER</code> — ثبت معرف با آیدی یا @username\n"
        "<code>/my_phone NUMBER</code> — ثبت شماره برای یافتن معرف\n"
        "<code>/receipt ORDER_ID توضیح</code> — ارسال رسید\n"
        "<code>/ticket</code> — ایجاد تیکت پشتیبانی\n"
        "<code>/tickets</code> — تیکت‌های من\n"
        "<code>/health</code> — وضعیت سامانه (مدیر)\n"
        "<code>/version</code> — شمارهٔ نسخهٔ ربات\n"
        "<code>/reports</code> — گزارش‌های مدیریتی (مدیر)\n"
        "مدیر می‌تواند از <code>/admin</code> وارد پنل تلگرام شود."
    )


@router.message(Command("referral"))
async def referral_command(message: Message, command: CommandObject) -> None:
    """Register a referrer by Telegram ID, @username, or saved phone number."""
    await ensure_user(message.from_user)
    if not command.args:
        async with SessionLocal() as session:
            referrer_id = await get_referrer_id(session, message.from_user.id)
        if referrer_id:
            await message.answer(f"معرف شما: <code>{referrer_id}</code>")
        else:
            await message.answer(
                "فرمت: <code>/referral REFERRER_ID</code> یا "
                "<code>/referral @username</code>. "
                "لینک دعوت: <code>/start REFERRER_ID</code>"
            )
        return
    try:
        async with SessionLocal() as session:
            await set_referrer(session, message.from_user.id, command.args.strip())
            await session.commit()
        await message.answer("✅ معرف شما ثبت شد.")
    except BusinessError as exc:
        await message.answer(f"❌ {esc(exc)}")


@router.message(Command("admin_referral"))
async def admin_referral_command(message: Message, command: CommandObject) -> None:
    if not is_admin(message.from_user.id):
        await message.answer("⛔ دسترسی ندارید.")
        return
    parts = command.args.split(maxsplit=1) if command.args else []
    if len(parts) != 2:
        await message.answer(
            "فرمت: <code>/admin_referral USER_ID REFERRER_ID</code> یا "
            "<code>/admin_referral USER_ID clear</code>"
        )
        return
    try:
        user_id = int(parts[0])
        async with SessionLocal() as session:
            if parts[1].lower() == "clear":
                await clear_referrer(session, user_id, admin_id=message.from_user.id)
            else:
                await set_referrer(
                    session,
                    user_id,
                    parts[1],
                    admin_id=message.from_user.id,
                    allow_change=True,
                )
            await session.commit()
        await message.answer("✅ رابط معرف کاربر به‌روز شد.")
    except (ValueError, BusinessError) as exc:
        await message.answer(f"❌ {esc(exc) if isinstance(exc, BusinessError) else 'شناسه کاربر معتبر نیست.'}")


@router.message(Command("my_phone"))
async def my_phone_command(message: Message, command: CommandObject) -> None:
    await ensure_user(message.from_user)
    if not command.args:
        await message.answer("فرمت: <code>/my_phone 09123456789</code>")
        return
    try:
        async with SessionLocal() as session:
            user = await set_own_phone(session, message.from_user.id, command.args.strip())
            await session.commit()
        await message.answer(f"✅ شماره ذخیره شد: <code>{esc(user.phone_number)}</code>")
    except BusinessError as exc:
        await message.answer(f"❌ {esc(exc)}")


@router.message(Command("referrals"))
async def referrals_command(message: Message) -> None:
    async with SessionLocal() as session:
        referred = await session.scalar(
            select(func.count()).select_from(Referral).where(
                Referral.referrer_id == message.from_user.id
            )
        )
        paid = await session.scalar(
            select(func.count()).select_from(Order).where(
                Order.referrer_id == message.from_user.id,
                Order.status == "paid",
                Order.product_id.is_not(None),
            )
        )
        rates = await referral_rates(session)
    await message.answer(
        f"🎁 معرفی‌های شما: <b>{referred or 0}</b>\n"
        f"سفارش‌های پرداختی معرفی‌شده: <b>{paid or 0}</b>\n"
        f"پاداش معرف: <b>{rates['reward_percent']}%</b>"
    )


async def show_product_list(message: Message) -> None:
    async with SessionLocal() as session:
        result = await session.execute(select(Product).where(Product.is_active.is_(True)).order_by(Product.id))
        products = result.scalars().all()
    if not products:
        await message.answer("محصول فعالی ثبت نشده است.")
        return
    await message.answer("📦 محصولات موجود:", reply_markup=products_keyboard(products))


@router.message(Command("buy"))
async def buy_command(message: Message) -> None:
    await show_product_list(message)


@router.message(Command("wallet_buy"))
async def wallet_buy_command(message: Message, command: CommandObject) -> None:
    """Buy with an optional coupon: /wallet_buy PRODUCT_ID [CODE]."""
    parts = command.args.split() if command.args else []
    if not 1 <= len(parts) <= 2:
        await message.answer("فرمت: <code>/wallet_buy PRODUCT_ID [CODE]</code>")
        return
    try:
        product_id = int(parts[0])
        await ensure_user(message.from_user)
        async with SessionLocal() as session:
            service = await wallet_purchase(
                session,
                message.from_user.id,
                product_id,
                coupon_code=parts[1] if len(parts) == 2 else None,
                idempotency_key=(
                    f"wallet_buy:{message.from_user.id}:{message.chat.id}:{message.id}"
                ),
            )
    except (ValueError, BusinessError) as exc:
        await message.answer(f"❌ {esc(exc) if isinstance(exc, BusinessError) else 'شناسه محصول معتبر نیست.'}")
        return
    except ProvisioningError:
        await message.answer("❌ پروویژنینگ ناموفق بود؛ عملیات مالی بازگردانده شد.")
        return
    except Exception as exc:  # noqa: BLE001 - never expose provisioner payloads
        logger.warning("Wallet command purchase failed (%s)", type(exc).__name__)
        await message.answer("❌ خرید با خطا مواجه شد؛ مبلغ کسر نشده یا عملیات بررسی شد.")
        return

    try:
        await send_config(message.bot, service, owner_id=message.from_user.id)
    except Exception as exc:  # noqa: BLE001 - purchase is already committed
        logger.warning("Could not deliver wallet command config (%s)", type(exc).__name__)
        await message.answer(
            "❌ خرید ثبت شد اما ارسال کانفیگ ناموفق بود؛ از «سرویس‌های من» دوباره تلاش کنید."
        )
        return
    await message.answer(
        f"✅ خرید موفق شد. شناسه سرویس: <code>{esc(service.service_ref)}</code>"
    )


@router.message(Command("card_buy"))
async def card_buy_command(message: Message, command: CommandObject) -> None:
    """Create a card order with an optional coupon."""
    parts = command.args.split() if command.args else []
    if not 1 <= len(parts) <= 2:
        await message.answer("فرمت: <code>/card_buy PRODUCT_ID [CODE]</code>")
        return
    try:
        product_id = int(parts[0])
        await ensure_user(message.from_user)
        async with SessionLocal() as session:
            order = await create_card_order(
                session,
                message.from_user.id,
                product_id,
                coupon_code=parts[1] if len(parts) == 2 else None,
                idempotency_key=(
                    f"card_buy:{message.from_user.id}:{message.chat.id}:{message.id}"
                ),
            )
            details = await bank_details(session)
        await message.answer(payment_instructions(order, details))
        await notify_admins(message.bot, f"🧾 سفارش جدید #{order.id} در انتظار بررسی است.")
    except (ValueError, BusinessError) as exc:
        await message.answer(f"❌ {esc(exc) if isinstance(exc, BusinessError) else 'شناسه محصول معتبر نیست.'}")


@router.callback_query(F.data == "buy:list")
async def buy_list_callback(callback: CallbackQuery) -> None:
    await callback.answer()
    await show_product_list(callback.message)


async def show_product(message: Message, product_id: int) -> None:
    async with SessionLocal() as session:
        product = await session.get(Product, product_id)
    if product is None or not product.is_active:
        await message.answer("این محصول در دسترس نیست.")
        return
    traffic = "نامحدود" if product.traffic_mb == 0 else f"{product.traffic_mb:,} مگابایت"
    text = (
        f"📦 <b>{esc(product.name)}</b>\n"
        f"{esc(product.description or '')}\n\n"
        f"💰 قیمت: <b>{product.price_toman:,} تومان</b>\n"
        f"⏳ اعتبار: {product.days} روز\n"
        f"📊 حجم: {traffic}\n"
        f"🌐 Endpoint: <code>{esc(product.endpoint)}</code>"
    )
    keyboard = markup([
        [button("👛 پرداخت با کیف پول", f"buy:wallet:{product.id}")],
        [button("💳 کارت به کارت", f"buy:card:{product.id}")],
        back_row("buy:list"),
    ])
    await message.answer(text, reply_markup=keyboard)


@router.callback_query(F.data.startswith("buy:product:"))
async def product_callback(callback: CallbackQuery) -> None:
    await callback.answer()
    await show_product(callback.message, int(callback.data.rsplit(":", 1)[1]))


@router.callback_query(F.data.startswith("buy:wallet:"))
async def wallet_buy_callback(callback: CallbackQuery) -> None:
    product_id = int(callback.data.rsplit(":", 1)[1])
    await callback.answer("در حال پردازش خرید…")
    try:
        await ensure_user(callback.from_user)
        async with SessionLocal() as session:
            service = await wallet_purchase(
                session,
                callback.from_user.id,
                product_id,
                idempotency_key=callback_idempotency("wallet_callback", callback),
            )
    except BusinessError as exc:
        await callback.message.answer(f"❌ {esc(exc)}")
        return
    except ProvisioningError:
        # Raw provisioner errors can contain connection credentials.
        logger.warning("Wallet provisioning failed")
        await callback.message.answer(
            "❌ خرید به دلیل خطای پروویژنینگ ناموفق بود؛ عملیات بررسی شد."
        )
        return
    except Exception as exc:  # noqa: BLE001 - return a safe, non-sensitive error
        logger.warning("Wallet purchase failed (%s)", type(exc).__name__)
        await callback.message.answer("❌ خطای غیرمنتظره؛ مبلغ کسر نشده یا عملیات بررسی شد. دوباره تلاش کنید.")
        return

    try:
        await send_config(
            callback.bot, service, owner_id=callback.from_user.id
        )
    except Exception as exc:  # noqa: BLE001 - delivery must not expose payloads
        # The purchase is already committed. Never include a config/URI payload
        # in logs or in the error shown to the triggering chat.
        logger.warning("Could not deliver wallet config (%s)", type(exc).__name__)
        await callback.message.answer(
            "❌ ارسال کانفیگ ناموفق بود؛ از «سرویس‌های من» دوباره تلاش کنید."
        )
        return

    try:
        await callback.message.answer(
            f"✅ خرید موفق شد.\nشناسه سرویس: <code>{esc(service.service_ref)}</code>\n"
            f"انقضا: {format_datetime(service.expires_at)}\nفایل کانفیگ و لینک هم ارسال شد."
        )
    except Exception as exc:  # noqa: BLE001 - confirmation is best-effort
        logger.warning(
            "Wallet purchase confirmation failed (%s)", type(exc).__name__
        )


@router.callback_query(F.data.startswith("buy:card:"))
async def card_buy_callback(callback: CallbackQuery) -> None:
    product_id = int(callback.data.rsplit(":", 1)[1])
    await callback.answer()
    try:
        await ensure_user(callback.from_user)
        async with SessionLocal() as session:
            order = await create_card_order(
                session,
                callback.from_user.id,
                product_id,
                idempotency_key=callback_idempotency("card_callback", callback),
            )
            details = await bank_details(session)
        await callback.message.answer(payment_instructions(order, details))
        await notify_admins(callback.bot, f"🧾 سفارش جدید #{order.id} در انتظار بررسی است.")
    except (BusinessError, ProvisioningError) as exc:
        await callback.message.answer(f"❌ {esc(exc)}")
    except Exception:
        logger.exception("Card order creation failed")
        await callback.message.answer("❌ ایجاد سفارش با خطا مواجه شد.")


@router.message(Command("wallet"))
@router.callback_query(F.data == "wallet:show")
async def wallet_handler(event: Message | CallbackQuery) -> None:
    if isinstance(event, CallbackQuery):
        await event.answer()
        message = event.message
        telegram_user = event.from_user
    else:
        message = event
        telegram_user = event.from_user
    user = await ensure_user(telegram_user)
    async with SessionLocal() as session:
        # Read-only display: never overwrite a concurrently changing cache.
        balance = await get_ledger_balance(session, user.telegram_id)
    await message.answer(
        f"👛 موجودی کیف پول: <b>{balance:,} تومان</b>\n"
        "برای افزایش موجودی از <code>/topup AMOUNT</code> استفاده کنید.",
        reply_markup=markup([
            [button("💳 افزایش موجودی", "wallet:topup_help")],
            [button("🧾 تاریخچه کیف پول", "wallet:history")],
            [button("🎁 معرف و پورسانت", "referral:show")],
            back_row(),
        ]),
    )


@router.callback_query(F.data == "wallet:topup_help")
async def topup_help_callback(callback: CallbackQuery) -> None:
    await callback.answer()
    await callback.message.answer("برای درخواست افزایش موجودی بنویسید:\n<code>/topup 100000</code>")


@router.message(Command("wallet_history"))
@router.callback_query(F.data == "wallet:history")
async def wallet_history_handler(event: Message | CallbackQuery) -> None:
    if isinstance(event, CallbackQuery):
        await event.answer()
        message = event.message
        user_id = event.from_user.id
    else:
        message = event
        user_id = event.from_user.id
    await ensure_user(event.from_user)
    async with SessionLocal() as session:
        entries = await list_wallet_transactions(session, user_id, limit=20)
    if not entries:
        await message.answer("هنوز تراکنش کیف پول ثبت نشده است.")
        return
    lines = ["🧾 <b>تاریخچه کیف پول</b>"]
    for entry in entries:
        sign = "+" if entry.type == "credit" else "−"
        lines.append(
            f"{sign}<b>{entry.amount_toman:,}</b> تومان | موجودی: "
            f"<b>{entry.balance_after:,}</b><br><small>{esc(entry.kind)} · "
            f"{format_datetime(entry.created_at)}</small>"
        )
    await message.answer("\n".join(lines), reply_markup=markup([back_row("wallet:show")]))


@router.callback_query(F.data == "referral:show")
async def referral_show_callback(callback: CallbackQuery) -> None:
    await callback.answer()
    await ensure_user(callback.from_user)
    async with SessionLocal() as session:
        referrer_id = await get_referrer_id(session, callback.from_user.id)
        rates = await referral_rates(session)
    await callback.message.answer(
        f"🎁 وضعیت معرف: <code>{referrer_id or 'ثبت نشده'}</code>\n"
        f"پاداش معرف: <b>{rates['reward_percent']}%</b>\n"
        "برای ثبت معرف از <code>/referral @username</code> استفاده کنید.",
        reply_markup=markup([back_row("wallet:show")]),
    )


@router.message(Command("topup"))
async def topup_command(message: Message, command: CommandObject) -> None:
    if not command.args:
        await message.answer("مبلغ را وارد کنید؛ مثال: <code>/topup 100000</code>")
        return
    try:
        amount = int(command.args.strip())
        await ensure_user(message.from_user)
        async with SessionLocal() as session:
            order = await create_topup_order(
                session,
                message.from_user.id,
                amount,
                idempotency_key=f"topup:{message.from_user.id}:{message.chat.id}:{message.id}",
            )
            details = await bank_details(session)
        await message.answer(payment_instructions(order, details))
        await notify_admins(message.bot, f"💰 درخواست شارژ #{order.id} به مبلغ {amount:,} تومان.")
    except (ValueError, BusinessError) as exc:
        await message.answer(f"❌ {esc(exc) if isinstance(exc, BusinessError) else 'مبلغ معتبر نیست.'}")


@router.message(Command("receipt"))
async def receipt_command(message: Message, command: CommandObject) -> None:
    if not command.args:
        await message.answer("فرمت: <code>/receipt ORDER_ID توضیح رسید</code>")
        return
    parts = command.args.split(maxsplit=1)
    try:
        order_id = int(parts[0])
    except ValueError:
        await message.answer("شناسه سفارش معتبر نیست.")
        return
    async with SessionLocal() as session:
        order = await session.get(Order, order_id)
        if order is None or order.user_id != message.from_user.id:
            await message.answer("سفارش یافت نشد.")
            return
        if order.status != "pending":
            await message.answer("این سفارش قبلاً بررسی شده است.")
            return
        if message.photo:
            order.receipt_file_id = message.photo[-1].file_id
            order.receipt_text = message.caption or (parts[1] if len(parts) > 1 else "")
        elif message.document:
            order.receipt_file_id = message.document.file_id
            order.receipt_text = message.caption or (parts[1] if len(parts) > 1 else "")
        else:
            if len(parts) < 2 or not parts[1].strip():
                await message.answer("لطفاً عکس/فایل رسید یا توضیح رسید را همراه دستور ارسال کنید.")
                return
            order.receipt_text = parts[1].strip()
        await session.commit()
    await message.answer("✅ رسید ثبت شد و برای مدیر ارسال شد.")
    await notify_admins(message.bot, f"📎 رسید جدید برای سفارش #{order.id} ثبت شد.")


@router.message(Command("wallet_pay"))
async def wallet_pay_command(message: Message, command: CommandObject) -> None:
    """Pay part of a pending card order from wallet: /wallet_pay ORDER_ID AMOUNT."""
    parts = command.args.split() if command.args else []
    if len(parts) != 2:
        await message.answer("فرمت: <code>/wallet_pay ORDER_ID AMOUNT</code>")
        return
    try:
        order_id, amount = int(parts[0]), int(parts[1])
        async with SessionLocal() as session:
            order = await apply_wallet_deduction(
                session, order_id, amount, user_id=message.from_user.id
            )
        await message.answer(
            f"✅ {amount:,} تومان از کیف پول کسر شد. "
            f"باقی‌مانده کارت: <b>{order.card_amount_toman:,} تومان</b>."
        )
    except (ValueError, BusinessError) as exc:
        await message.answer(f"❌ {esc(exc) if isinstance(exc, BusinessError) else 'مقادیر معتبر نیست.'}")


async def show_services(message: Message, user_id: int) -> None:
    async with SessionLocal() as session:
        result = await session.execute(
            select(Service).where(Service.user_id == user_id).order_by(Service.id.desc())
        )
        services = result.scalars().all()
    if not services:
        await message.answer("هنوز سرویسی ندارید. از /buy خرید کنید.")
        return
    await message.answer("📡 سرویس‌های شما:", reply_markup=services_keyboard(services))


@router.message(Command("my_services"))
async def my_services_command(message: Message) -> None:
    await show_services(message, message.from_user.id)


@router.callback_query(F.data == "services:list")
async def services_list_callback(callback: CallbackQuery) -> None:
    await callback.answer()
    await show_services(callback.message, callback.from_user.id)


async def service_details(session, service: Service) -> str:
    product = await session.get(Product, service.product_id)
    used_mb = service.traffic_used_bytes / (1024 * 1024)
    total_mb = service.traffic_total_bytes / (1024 * 1024)
    traffic = "نامحدود" if not service.traffic_total_bytes else f"{used_mb:.1f} / {total_mb:.1f} مگابایت"
    return (
        f"📡 <b>{esc(product.name if product else service.service_ref)}</b>\n"
        f"شناسه: <code>{esc(service.service_ref)}</code>\n"
        f"نام کاربری: <code>{esc(service.username)}</code>\n"
        f"وضعیت: {'✅ فعال' if service.is_active else '⛔ غیرفعال'}\n"
        f"انقضا: {format_datetime(service.expires_at)}\n"
        f"ترافیک: {traffic}\n"
        f"Endpoint: <code>{esc(service.endpoint)}</code>"
    )


def service_keyboard(service: Service):
    return markup([
        [button("📄 دریافت کانفیگ", f"service:config:{service.id}")],
        [button("🔄 تمدید با کیف پول", f"service:renew:{service.id}")],
        back_row("services:list"),
    ])


async def show_service(message: Message, service: Service) -> None:
    async with SessionLocal() as session:
        text = await service_details(session, service)
    await message.answer(text, reply_markup=service_keyboard(service))


@router.callback_query(F.data.startswith("service:open:"))
async def service_open_callback(callback: CallbackQuery) -> None:
    await callback.answer()
    service_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        service = await session.get(Service, service_id)
        if service is None or service.user_id != callback.from_user.id:
            await callback.message.answer("سرویس یافت نشد.")
            return
        text = await service_details(session, service)
    await callback.message.answer(text, reply_markup=service_keyboard(service))


CONFIG_SECURITY_WARNING = (
    "⚠️ این لینک Private Key دارد؛ فقط برای صاحب سرویس نگه دارید و در گروه "
    "یا چت عمومی ارسال نکنید."
)


async def send_config(bot: Bot, service: Service, *, owner_id: int) -> None:
    """Send both config artifacts only to the owning service user.

    ``owner_id`` is checked before decrypting either payload. In particular, a
    button or command received in a group must never cause delivery to that
    group's chat; the stored service owner is always the Telegram recipient.
    """
    if owner_id != service.user_id:
        raise PermissionError("WireGuard config owner mismatch")

    # Build both payloads before sending so a URI encoding error cannot leave a
    # user with only half of the requested delivery. Neither value is logged.
    config = build_config(service)
    uri = build_wireguard_uri(service)
    recipient_id = service.user_id
    await bot.send_document(
        chat_id=recipient_id,
        document=BufferedInputFile(
            config.encode(), filename=f"{service.service_ref}.conf"
        ),
        # Keep the warning with the document, but leave the URI itself in its
        # own plain-text message so Telegram clients can select and copy it.
        caption=CONFIG_SECURITY_WARNING,
        parse_mode=None,
        protect_content=False,
    )
    await bot.send_message(
        chat_id=recipient_id,
        text=uri,
        # The bot has a global HTML default. Explicitly disable parsing and
        # content protection so the standalone URI is copied byte-for-byte.
        parse_mode=None,
        protect_content=False,
        disable_web_page_preview=True,
    )


@router.callback_query(F.data.startswith("service:config:"))
async def service_config_callback(callback: CallbackQuery) -> None:
    await callback.answer()
    service_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        service = await session.get(Service, service_id)
        if service is None or service.user_id != callback.from_user.id:
            await callback.message.answer("سرویس یافت نشد.")
            return
        try:
            await send_config(
                callback.bot, service, owner_id=callback.from_user.id
            )
        except Exception as exc:  # noqa: BLE001 - do not log key payloads
            # Do not log exception payloads: config builders handle private keys.
            logger.warning("Could not deliver client config (%s)", type(exc).__name__)
            await callback.message.answer("❌ ساخت کانفیگ با خطا مواجه شد.")


@router.message(Command("config"))
async def config_command(message: Message, command: CommandObject) -> None:
    if not command.args:
        await message.answer("فرمت: <code>/config SERVICE_REF</code>")
        return
    async with SessionLocal() as session:
        result = await session.execute(
            select(Service).where(
                Service.service_ref == command.args.strip(),
                Service.user_id == message.from_user.id,
            )
        )
        service = result.scalar_one_or_none()
        if service is None:
            await message.answer("سرویس یافت نشد.")
            return
        try:
            await send_config(
                message.bot, service, owner_id=message.from_user.id
            )
        except Exception as exc:  # noqa: BLE001 - do not log key payloads
            # Keep private-key and URI material out of logs and triggering chats.
            logger.warning("Could not deliver client config (%s)", type(exc).__name__)
            await message.answer("❌ ساخت کانفیگ با خطا مواجه شد.")


async def renew_from_message(
    message: Message, user_id: int, service_ref: str, idempotency_key: str | None = None
) -> None:
    try:
        async with SessionLocal() as session:
            service = await renew_service(
                session, user_id, service_ref, idempotency_key=idempotency_key
            )
        await message.answer(
            f"✅ تمدید موفق شد.\nشناسه: <code>{esc(service.service_ref)}</code>\n"
            f"انقضای جدید: {format_datetime(service.expires_at)}"
        )
    except BusinessError as exc:
        await message.answer(f"❌ {esc(exc)}")
    except Exception as exc:  # noqa: BLE001 - never log raw renewal payloads
        logger.warning("Renewal failed (%s)", type(exc).__name__)
        await message.answer("❌ تمدید با خطا مواجه شد.")


@router.message(Command("renew"))
async def renew_command(message: Message, command: CommandObject) -> None:
    if not command.args:
        await message.answer("فرمت: <code>/renew SERVICE_REF</code>")
        return
    await renew_from_message(
        message,
        message.from_user.id,
        command.args.strip(),
        idempotency_key=(
            f"renew:{message.from_user.id}:{message.chat.id}:{message.id}"
        ),
    )


@router.callback_query(F.data.startswith("service:renew:"))
async def service_renew_callback(callback: CallbackQuery) -> None:
    await callback.answer("در حال تمدید…")
    service_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        service = await session.get(Service, service_id)
        if service is None or service.user_id != callback.from_user.id:
            await callback.message.answer("سرویس یافت نشد.")
            return
        ref = service.service_ref
    await renew_from_message(
        callback.message,
        callback.from_user.id,
        ref,
        idempotency_key=callback_idempotency("renew_callback", callback),
    )


# ---------------------------------------------------------------------------
# Administrator panel (entirely inside Telegram)
# ---------------------------------------------------------------------------


class ProductForm(StatesGroup):
    # Every other product field is resolved automatically by the service layer.
    days = State()
    traffic = State()


class CreditForm(StatesGroup):
    amount = State()
    reason = State()


class SettingsForm(StatesGroup):
    card = State()
    account = State()
    description = State()


class RuntimeSettingForm(StatesGroup):
    value = State()


class BroadcastForm(StatesGroup):
    text = State()


class TicketForm(StatesGroup):
    subject = State()
    body = State()
    reply = State()


@router.message(Command("cancel"))
async def cancel_handler(message: Message, state: FSMContext) -> None:
    await state.clear()
    await message.answer("عملیات لغو شد.")


TICKET_STATUS_LABELS = {
    "open": "باز",
    "answered": "پاسخ داده شد",
    "closed": "بسته",
}


def _ticket_status(status: str) -> str:
    return TICKET_STATUS_LABELS.get(status, status)


async def _get_ticket_detail(ticket_id: int) -> tuple[Ticket | None, list[TicketMessage]]:
    async with SessionLocal() as session:
        ticket = await session.get(Ticket, ticket_id)
        if ticket is None:
            return None, []
        result = await session.execute(
            select(TicketMessage)
            .where(TicketMessage.ticket_id == ticket_id)
            .order_by(TicketMessage.id)
        )
        return ticket, list(result.scalars())


def _ticket_text(ticket: Ticket, messages: list[TicketMessage]) -> str:
    lines = [
        f"🎫 <b>{esc(ticket.subject)}</b>",
        f"شناسه: <code>{esc(ticket.ticket_ref)}</code> | وضعیت: {_ticket_status(ticket.status)}",
        f"کاربر: <code>{ticket.user_id}</code>",
        "",
    ]
    for message in messages:
        sender = "مدیر" if message.is_admin else "کاربر"
        lines.append(
            f"<b>{sender}:</b> {esc(message.body)}\n"
            f"<small>{format_datetime(message.created_at)}</small>"
        )
    return "\n".join(lines)


async def _show_ticket(event: Message | CallbackQuery, ticket: Ticket, messages: list[TicketMessage], admin: bool) -> None:
    text = _ticket_text(ticket, messages)
    keyboard = ticket_detail_keyboard(ticket, admin=admin)
    if isinstance(event, CallbackQuery):
        await edit_or_answer(event, text, keyboard)
    else:
        await event.answer(text, reply_markup=keyboard)


@router.message(Command("tickets"))
@router.callback_query(F.data == "tickets:list")
async def tickets_list_handler(event: Message | CallbackQuery) -> None:
    if isinstance(event, CallbackQuery):
        await event.answer()
    async with SessionLocal() as session:
        result = await session.execute(
            select(Ticket)
            .where(Ticket.user_id == event.from_user.id)
            .order_by(Ticket.updated_at.desc())
            .limit(50)
        )
        tickets = list(result.scalars())
    text = "🎫 تیکت‌های شما" if tickets else "🎫 هنوز تیکتی ثبت نشده است."
    if isinstance(event, CallbackQuery):
        await edit_or_answer(event, text, tickets_keyboard(tickets))
    else:
        await event.answer(text, reply_markup=tickets_keyboard(tickets))


@router.message(Command("ticket"))
async def ticket_create_command(message: Message, state: FSMContext) -> None:
    await ensure_user(message.from_user)
    await state.set_state(TicketForm.subject)
    await message.answer("موضوع تیکت را ارسال کنید یا /cancel بزنید.")


@router.callback_query(F.data == "tickets:new")
async def ticket_create_callback(callback: CallbackQuery, state: FSMContext) -> None:
    await callback.answer()
    await ensure_user(callback.from_user)
    await state.set_state(TicketForm.subject)
    await callback.message.answer("موضوع تیکت را ارسال کنید یا /cancel بزنید.")


@router.message(TicketForm.subject)
async def ticket_subject_handler(message: Message, state: FSMContext) -> None:
    subject = (message.text or "").strip()
    if not subject:
        await message.answer("موضوع نمی‌تواند خالی باشد.")
        return
    if len(subject) > 255:
        await message.answer("موضوع حداکثر ۲۵۵ کاراکتر باشد.")
        return
    await state.update_data(subject=subject)
    await state.set_state(TicketForm.body)
    await message.answer("متن اولیهٔ تیکت را ارسال کنید.")


@router.message(TicketForm.body)
async def ticket_body_handler(message: Message, state: FSMContext) -> None:
    data = await state.get_data()
    body = (message.text or "").strip()
    if not body:
        await message.answer("متن تیکت نمی‌تواند خالی باشد.")
        return
    try:
        async with SessionLocal() as session:
            ticket = await create_ticket(
                session, message.from_user.id, data["subject"], body
            )
    except BusinessError as exc:
        await message.answer(f"❌ {esc(exc)}")
        return
    await state.clear()
    await message.answer(
        f"✅ تیکت <code>{esc(ticket.ticket_ref)}</code> ایجاد شد."
    )


@router.callback_query(F.data.startswith("tickets:open:"))
async def ticket_open_callback(callback: CallbackQuery) -> None:
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    ticket, messages = await _get_ticket_detail(ticket_id)
    if ticket is None or ticket.user_id != callback.from_user.id:
        await callback.answer("تیکت یافت نشد.", show_alert=True)
        return
    await callback.answer()
    await _show_ticket(callback, ticket, messages, admin=False)


@router.callback_query(F.data.startswith("tickets:reply:"))
@router.callback_query(F.data.startswith("admin:ticket:reply:"))
async def ticket_reply_callback(callback: CallbackQuery, state: FSMContext) -> None:
    admin_request = callback.data.startswith("admin:")
    if admin_request and not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    ticket, _ = await _get_ticket_detail(ticket_id)
    if ticket is None or (not admin_request and ticket.user_id != callback.from_user.id):
        await callback.answer("تیکت یافت نشد.", show_alert=True)
        return
    if not admin_request and ticket.status == "closed":
        await callback.answer("این تیکت بسته است.", show_alert=True)
        return
    await callback.answer()
    await state.set_state(TicketForm.reply)
    await state.update_data(ticket_id=ticket.id)
    await callback.message.answer("متن پاسخ را ارسال کنید.")


@router.message(TicketForm.reply)
async def ticket_reply_message(message: Message, state: FSMContext) -> None:
    data = await state.get_data()
    ticket_id = data.get("ticket_id")
    body = (message.text or "").strip()
    if not isinstance(ticket_id, int) or not body:
        await message.answer("تیکت یا متن پاسخ معتبر نیست.")
        return
    try:
        async with SessionLocal() as session:
            await reply_ticket(
                session,
                ticket_id,
                message.from_user.id,
                body,
                is_admin=is_admin(message.from_user.id),
            )
    except BusinessError as exc:
        await message.answer(f"❌ {esc(exc)}")
        return
    await state.clear()
    ticket, messages = await _get_ticket_detail(ticket_id)
    if ticket is not None:
        await _show_ticket(message, ticket, messages, admin=is_admin(message.from_user.id))
    else:
        await message.answer("✅ پاسخ ثبت شد.")


@router.callback_query(F.data == "admin:tickets")
async def admin_tickets_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        result = await session.execute(
            select(Ticket).order_by(Ticket.updated_at.desc()).limit(50)
        )
        tickets = list(result.scalars())
    await edit_or_answer(
        callback,
        "🎫 تیکت‌های کاربران" if tickets else "🎫 تیکتی وجود ندارد.",
        tickets_keyboard(tickets, admin=True),
    )


@router.callback_query(F.data.startswith("admin:ticket:close:"))
async def admin_ticket_close_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    try:
        async with SessionLocal() as session:
            await close_ticket(session, ticket_id, callback.from_user.id)
    except BusinessError as exc:
        await callback.answer(str(exc), show_alert=True)
        return
    ticket, messages = await _get_ticket_detail(ticket_id)
    await callback.answer("تیکت بسته شد.")
    if ticket is not None:
        await _show_ticket(callback, ticket, messages, admin=True)


@router.callback_query(F.data.startswith("admin:ticket:"))
async def admin_ticket_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    ticket, messages = await _get_ticket_detail(ticket_id)
    if ticket is None:
        await callback.answer("تیکت یافت نشد.", show_alert=True)
        return
    await callback.answer()
    await _show_ticket(callback, ticket, messages, admin=True)


async def admin_panel(message: Message) -> None:
    async with SessionLocal() as session:
        users_count = await session.scalar(select(func.count()).select_from(User))
        orders_count = await session.scalar(select(func.count()).select_from(Order))
        pending_count = await session.scalar(select(func.count()).select_from(Order).where(Order.status == "pending"))
        products_count = await session.scalar(select(func.count()).select_from(Product))
    await message.answer(
        "🛠️ <b>پنل مدیریت تلگرام</b>\n"
        f"کاربران: {users_count or 0} | محصولات: {products_count or 0}\n"
        f"سفارش‌ها: {orders_count or 0} | در انتظار: {pending_count or 0}"
    )
    # Send the actual admin keyboard separately to keep the dashboard text simple.
    from .keyboards import admin_menu

    await message.answer("بخش موردنظر را انتخاب کنید:", reply_markup=admin_menu())


@router.message(Command("admin"))
async def admin_command(message: Message) -> None:
    if not is_admin(message.from_user.id):
        await message.answer("⛔ دسترسی مدیر ندارید.")
        return
    await ensure_user(message.from_user)
    await admin_panel(message)


@router.callback_query(F.data == "admin:mikrotik_servers")
async def admin_mikrotik_servers_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        result = await session.execute(
            select(MikroTikServer).order_by(MikroTikServer.id)
        )
        servers = list(result.scalars())
        runtime = await get_runtime_settings(session)
    await edit_or_answer(
        callback,
        "سرورهای MikroTik:\nبرای هر سرور پورت API، API-SSL، نام کاربری، رمز و Address pool جداگانه وارد می‌شود."
        + (
            "\nسرور انتخاب‌شده برای محصولات جدید: #"
            + str(runtime.mikrotik_server_id)
            if runtime.mikrotik_server_id
            else "\nسرور انتخاب نشده است؛ محصولات legacy از تنظیمات جهانی استفاده می‌کنند."
        ),
        mikrotik_servers_keyboard(servers, runtime.mikrotik_server_id),
    )


@router.callback_query(F.data.startswith("admin:mikrotik_server:"))
async def admin_select_mikrotik_server(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    server_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        server = await session.get(MikroTikServer, server_id)
        if server is None or not server.is_active:
            await callback.answer("سرور پیدا نشد یا غیرفعال است.", show_alert=True)
            return
        await set_runtime_setting(session, "mikrotik_server_id", str(server.id))
        session.add(AuditLog(
            admin_id=callback.from_user.id,
            action="select_mikrotik_server",
            target=str(server.id),
            details="",
        ))
        await session.commit()
    await callback.answer("این سرور برای محصولات جدید و سرویس‌های آینده انتخاب شد.")
    # Build the refreshed list directly; do not answer the same callback twice.
    async with SessionLocal() as session:
        result = await session.execute(select(MikroTikServer).order_by(MikroTikServer.id))
        servers = list(result.scalars())
        runtime = await get_runtime_settings(session)
    await edit_or_answer(
        callback,
        f"سرور {esc(server.host)} برای محصولات جدید انتخاب شد.",
        mikrotik_servers_keyboard(servers, runtime.mikrotik_server_id),
    )


@router.callback_query(F.data.startswith("admin:mikrotik_server_protocol:"))
async def admin_set_mikrotik_server_protocol(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    try:
        _, server_id, method = callback.data.rsplit(":", 2)
        server_id = int(server_id)
    except ValueError:
        await callback.answer("درخواست نامعتبر است.", show_alert=True)
        return
    if method not in {"api", "ssl"}:
        await callback.answer("روش اتصال نامعتبر است.", show_alert=True)
        return
    use_ssl = method == "ssl"
    async with SessionLocal() as session:
        server = await session.get(MikroTikServer, server_id)
        if server is None:
            await callback.answer("سرور پیدا نشد.", show_alert=True)
            return
        server.use_ssl = use_ssl
        session.add(AuditLog(
            admin_id=callback.from_user.id,
            action="set_mikrotik_server_protocol",
            target=str(server.id),
            details=method,
        ))
        await session.commit()
    await callback.answer(
        "روش اتصال تولیدی به API-SSL تغییر کرد." if use_ssl
        else "روش اتصال تولیدی به API تغییر کرد."
    )
    async with SessionLocal() as session:
        result = await session.execute(select(MikroTikServer).order_by(MikroTikServer.id))
        servers = list(result.scalars())
        runtime = await get_runtime_settings(session)
    await edit_or_answer(
        callback,
        f"سرور {esc(server.host)}: روش تولیدی {method.upper()} انتخاب شد.",
        mikrotik_servers_keyboard(servers, runtime.mikrotik_server_id),
    )


@router.callback_query(F.data == "admin:mikrotik_server_add:start")
async def admin_add_mikrotik_server_start(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    await state.clear()
    await state.set_state(MikrotikServerForm.host)
    await callback.message.answer("Host یا IP سرور MikroTik را ارسال کنید:")


@router.message(MikrotikServerForm.host)
async def admin_add_mikrotik_host(message: Message, state: FSMContext) -> None:
    host = (message.text or "").strip()
    if (
        not host
        or "://" in host
        or any(char in host for char in "/@?# \t\r\n")
        or (host.count(":") == 1 and not host.startswith("["))
    ):
        await message.answer("Host معتبر نیست. فقط IP یا نام میزبان بدون پروتکل و port ارسال کنید.")
        return
    await state.update_data(host=host)
    await state.set_state(MikrotikServerForm.api_port)
    await message.answer("پورت API (پیش‌فرض 8728) را ارسال کنید:")


@router.message(MikrotikServerForm.api_port)
async def admin_add_mikrotik_api_port(message: Message, state: FSMContext) -> None:
    try:
        port = int((message.text or "").strip() or "8728")
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        await message.answer("پورت نامعتبر است؛ عدد 1 تا 65535 ارسال کنید.")
        return
    await state.update_data(api_port=port)
    await state.set_state(MikrotikServerForm.api_ssl_port)
    await message.answer("پورت API-SSL (پیش‌فرض 8729) را ارسال کنید:")


@router.message(MikrotikServerForm.api_ssl_port)
async def admin_add_mikrotik_ssl_port(message: Message, state: FSMContext) -> None:
    try:
        port = int((message.text or "").strip() or "8729")
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        await message.answer("پورت نامعتبر است؛ عدد 1 تا 65535 ارسال کنید.")
        return
    await state.update_data(api_ssl_port=port)
    await state.set_state(MikrotikServerForm.username)
    await message.answer("نام کاربری MikroTik را ارسال کنید:")


@router.message(MikrotikServerForm.username)
async def admin_add_mikrotik_username(message: Message, state: FSMContext) -> None:
    username = (message.text or "").strip()
    if not username:
        await message.answer("نام کاربری نمی‌تواند خالی باشد.")
        return
    await state.update_data(username=username)
    await state.set_state(MikrotikServerForm.password)
    await message.answer("رمز عبور MikroTik را ارسال کنید. این رمز ذخیره و نمایش داده نمی‌شود:")


@router.message(MikrotikServerForm.password)
async def admin_add_mikrotik_password(message: Message, state: FSMContext) -> None:
    password = message.text or ""
    if not password:
        await message.answer("رمز نمی‌تواند خالی باشد. دوباره ارسال کنید.")
        return
    # Delete immediately so the credential does not remain in the chat history.
    try:
        await message.delete()
    except TelegramAPIError:
        logger.warning("Could not delete MikroTik password message")
    await state.update_data(password=password)
    await state.set_state(MikrotikServerForm.wireguard_interface)
    await message.answer("نام interface WireGuard در RouterOS (مثلاً wireguard1) را ارسال کنید:")


@router.message(MikrotikServerForm.wireguard_interface)
async def admin_add_mikrotik_interface(message: Message, state: FSMContext) -> None:
    if not is_admin(message.from_user.id):
        await state.clear()
        await message.answer("⛔ دسترسی ندارید.")
        return
    interface = (message.text or "").strip()
    if not interface or any(char in interface for char in " \t\r\n"):
        await message.answer("نام interface معتبر نیست؛ فقط نام interface را ارسال کنید.")
        return
    await state.update_data(wireguard_interface=interface)
    await state.set_state(MikrotikServerForm.address_pool)
    await message.answer(
        "Address pool اختصاصی این RouterOS را ارسال کنید (مثلاً 10.9.0.0/24):"
    )


@router.message(MikrotikServerForm.address_pool)
async def admin_add_mikrotik_address_pool(message: Message, state: FSMContext) -> None:
    if not is_admin(message.from_user.id):
        await state.clear()
        await message.answer("⛔ دسترسی ندارید.")
        return
    data = await state.get_data()
    address_pool = (message.text or "").strip()
    try:
        network = ipaddress.ip_network(address_pool, strict=False)
        if network.num_addresses < 3:
            raise ValueError
    except ValueError:
        await message.answer("Address pool معتبر نیست؛ یک CIDR با حداقل سه آدرس ارسال کنید.")
        return
    try:
        async with SessionLocal() as session:
            server = await create_mikrotik_server(
                session,
                message.from_user.id,
                host=data["host"],
                api_port=data["api_port"],
                api_ssl_port=data["api_ssl_port"],
                username=data["username"],
                password=data["password"],
                wireguard_interface=data["wireguard_interface"],
                address_pool=str(network),
            )
    except (BusinessError, KeyError) as exc:
        await message.answer(f"❌ {esc(exc) if isinstance(exc, BusinessError) else 'فرم incomplete'}")
    else:
        await message.answer(
            f"✅ سرور {esc(server.host)} اضافه شد.\n"
            f"Address pool: {esc(server.address_pool)}\n"
            "Endpoint و Public Key هنگام ساخت محصول اتوماتیک از همین RouterOS خوانده می‌شوند."
        )
    finally:
        await state.clear()


@router.callback_query(F.data == "admin:open")
async def admin_open_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی مدیر ندارید.", show_alert=True)
        return
    await callback.answer()
    await admin_panel(callback.message)


@router.callback_query(F.data == "admin:refresh")
async def admin_refresh_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer("در حال به‌روزرسانی داده‌ها و تنظیمات…")
    try:
        # create_all is idempotent and also adds newly introduced tables to an
        # existing SQLite/PostgreSQL installation without dropping data.
        await init_db()
        async with SessionLocal() as session:
            # Force a fresh read/decrypt of every runtime setting and requery
            # dashboard data instead of relying on a cached admin response.
            await get_runtime_settings(session)
            await bank_details(session)
            users_count = await session.scalar(select(func.count()).select_from(User))
            products_count = await session.scalar(select(func.count()).select_from(Product))
            orders_count = await session.scalar(select(func.count()).select_from(Order))
            session.add(AuditLog(
                admin_id=callback.from_user.id,
                action="refresh_panel",
                details=f"users={users_count or 0}; products={products_count or 0}; orders={orders_count or 0}",
            ))
            await session.commit()
    except Exception:
        logger.exception("Admin panel refresh failed")
        await callback.message.answer("❌ به‌روزرسانی داده‌ها ناموفق بود؛ ربات restart نشد.")
        return

    # stop_polling waits for the current update handler, so requesting here is
    # safe: this callback can finish its Telegram response before the old
    # polling generation is torn down.
    if _supervisor is not None:
        _supervisor.request_restart()
    await edit_or_answer(
        callback,
        "✅ داده‌ها و تنظیمات از دیتابیس به‌روز شدند.\n"
        "ربات با session و تنظیمات تازه راه‌اندازی مجدد می‌شود.",
        markup([back_row("admin:open")]),
    )


def _controller_running() -> bool:
    return _traffic_task is not None and not _traffic_task.done()


def _scheduler_running() -> bool:
    return _scheduler_task is not None and not _scheduler_task.done()


async def _health_text() -> str:
    async with SessionLocal() as session:
        status = await collect_health(
            session,
            controller_running=_controller_running(),
            scheduler_running=_scheduler_running(),
        )
    return (
        "🩺 <b>وضعیت سامانه</b>\n"
        f"نسخه: <code>{esc(status['version'])}</code>\n"
        f"دیتابیس: ✅ متصل ({esc(status['database_engine'])})\n"
        f"Provisioner: <code>{esc(status['provisioner'])}</code>\n"
        f"MikroTik: {'✅ پیکربندی شده' if status['mikrotik_configured'] else '⛔ ناقص'}\n"
        f"Traffic controller: {'✅ در حال اجرا' if status['traffic_controller'] == 'running' else '⛔ متوقف'}\n"
        f"Background scheduler: {'✅ در حال اجرا' if status['scheduler'] == 'running' else '⛔ متوقف'}\n"
        f"کاربران: {status['users']} | سرویس فعال: {status['active_services']} | در انتظار: {status['pending_orders']}"
    )


@router.message(Command("version"))
async def version_command(message: Message) -> None:
    await message.answer(f"نسخهٔ ربات: <code>{esc(APP_VERSION)}</code>")


@router.message(Command("health"))
async def health_command(message: Message) -> None:
    if not is_admin(message.from_user.id):
        await message.answer("⛔ دسترسی مدیر ندارید.")
        return
    try:
        text = await _health_text()
    except Exception:
        logger.exception("Health check failed")
        await message.answer("❌ بررسی وضعیت سامانه ناموفق بود.")
        return
    await message.answer(text)


@router.callback_query(F.data == "admin:health")
async def admin_health_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    try:
        text = await _health_text()
    except Exception:
        logger.exception("Health check failed")
        await callback.message.answer("❌ بررسی وضعیت سامانه ناموفق بود.")
        return
    await edit_or_answer(callback, text, markup([back_row("admin:open")]))


def _reports_keyboard():
    return markup([
        [button("📗 گزارش کامل XLSX", "admin:report:xlsx")],
        [button("📄 سفارش‌ها CSV", "admin:report:csv")],
        back_row("admin:open"),
    ])


@router.message(Command("reports"))
async def reports_command(message: Message) -> None:
    if not is_admin(message.from_user.id):
        await message.answer("⛔ دسترسی مدیر ندارید.")
        return
    await message.answer("📊 انتخاب نوع گزارش:", reply_markup=_reports_keyboard())


@router.callback_query(F.data == "admin:reports")
async def admin_reports_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    await edit_or_answer(
        callback, "📊 انتخاب نوع گزارش:", _reports_keyboard()
    )


@router.callback_query(F.data.startswith("admin:report:"))
async def admin_report_download_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    format = callback.data.rsplit(":", 1)[1]
    if format not in {"xlsx", "csv"}:
        await callback.answer("نوع گزارش معتبر نیست.", show_alert=True)
        return
    await callback.answer("در حال ساخت گزارش…")
    try:
        async with SessionLocal() as session:
            content, filename = await build_report(session, format)
    except ReportError as exc:
        await callback.message.answer(f"❌ {esc(exc)}")
        return
    except Exception:
        logger.exception("Report generation failed")
        await callback.message.answer("❌ ساخت گزارش ناموفق بود.")
        return
    await callback.message.answer_document(
        document=BufferedInputFile(content, filename=filename)
    )


@router.callback_query(F.data == "admin:products")
async def admin_products_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        result = await session.execute(select(Product).order_by(Product.id.desc()))
        products = result.scalars().all()
    text = "📦 محصولات" if products else "📦 هنوز محصولی ثبت نشده است."
    await edit_or_answer(callback, text, products_keyboard(products, admin=True))


@router.callback_query(F.data == "admin:add_product")
async def admin_add_product_callback(callback: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer("در حال آماده‌سازی مقادیر خودکار…")
    try:
        async with SessionLocal() as session:
            # Fail before asking questions if no automatic server template is
            # available; the administrator can configure it in Network settings.
            await automatic_product_defaults(session)
    except BusinessError as exc:
        await callback.message.answer(f"❌ {esc(exc)}")
        return
    except Exception:
        logger.exception("Could not resolve automatic product defaults")
        await callback.message.answer("❌ دریافت مقادیر خودکار ناموفق بود.")
        return
    await state.set_state(ProductForm.days)
    await callback.message.answer(
        "مدت اعتبار محصول را برحسب روز وارد کنید یا /cancel بزنید."
    )


@router.callback_query(F.data.startswith("admin:product:toggle:"))
async def admin_product_toggle_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    product_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        product = await session.get(Product, product_id)
        if product is None:
            await callback.answer("محصول یافت نشد.", show_alert=True)
            return
        product.is_active = not product.is_active
        session.add(AuditLog(
            admin_id=callback.from_user.id,
            action="toggle_product",
            target=str(product.id),
            details=f"active={product.is_active}",
        ))
        await session.commit()
    await callback.answer("وضعیت محصول تغییر کرد.")
    await edit_or_answer(callback, f"محصول #{product.id} به‌روز شد.", products_keyboard([product], admin=True))


@router.callback_query(F.data.startswith("admin:product:"))
async def admin_product_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    product_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        product = await session.get(Product, product_id)
    if product is None:
        await callback.message.answer("محصول یافت نشد.")
        return
    text = (
        f"📦 <b>{esc(product.name)}</b>\n"
        f"وضعیت: {'فعال' if product.is_active else 'غیرفعال'}\n"
        f"قیمت: {product.price_toman:,} تومان | روز: {product.days} | حجم MB: {product.traffic_mb}\n"
        f"Endpoint: <code>{esc(product.endpoint)}</code>"
    )
    keyboard = markup([
        [button("تغییر وضعیت", f"admin:product:toggle:{product.id}")],
        back_row("admin:products"),
    ])
    await edit_or_answer(callback, text, keyboard)


@router.message(ProductForm.days)
async def product_form_days(message: Message, state: FSMContext) -> None:
    if not is_admin(message.from_user.id):
        await state.clear()
        return
    try:
        value = int((message.text or "").strip())
        if value <= 0:
            raise ValueError
    except ValueError:
        await message.answer("مدت باید عدد صحیح مثبت باشد.")
        return
    await state.update_data(days=value)
    await state.set_state(ProductForm.traffic)
    await message.answer(
        "حجم را به مگابایت وارد کنید؛ برای نامحدود عدد 0 را بزنید."
    )


@router.message(ProductForm.traffic)
async def product_form_traffic(message: Message, state: FSMContext) -> None:
    if not is_admin(message.from_user.id):
        await state.clear()
        return
    try:
        traffic_mb = int((message.text or "").strip())
        if traffic_mb < 0:
            raise ValueError
    except ValueError:
        await message.answer("حجم باید عدد صحیح غیرمنفی باشد.")
        return
    data = await state.get_data()
    try:
        async with SessionLocal() as session:
            product = await create_automatic_product(
                session,
                admin_id=message.from_user.id,
                days=data["days"],
                traffic_mb=traffic_mb,
            )
    except BusinessError as exc:
        await message.answer(f"❌ {esc(exc)}")
        return
    except Exception:
        logger.exception("Automatic product creation failed")
        await message.answer("❌ ساخت محصول با خطا مواجه شد.")
        return
    await state.clear()
    traffic_label = "نامحدود" if product.traffic_mb == 0 else f"{product.traffic_mb:,} مگابایت"
    await message.answer(
        f"✅ محصول #{product.id} با مقادیر خودکار ایجاد شد.\n"
        f"مدت: {product.days} روز | حجم: {traffic_label}"
    )


@router.callback_query(F.data == "admin:orders")
async def admin_orders_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        result = await session.execute(select(Order).order_by(Order.id.desc()).limit(30))
        orders = result.scalars().all()
    await edit_or_answer(
        callback,
        "🧾 آخرین سفارش‌ها" if orders else "🧾 سفارشی وجود ندارد.",
        orders_keyboard(orders),
    )


async def order_details(session, order: Order) -> tuple[str, User | None, Product | None]:
    user = await session.get(User, order.user_id)
    product = await session.get(Product, order.product_id) if order.product_id else None
    receipt = order.receipt_text or ("فایل رسید ارسال شده" if order.receipt_file_id else "—")
    text = (
        f"🧾 سفارش #{order.id} · <code>{esc(order.order_ref)}</code>\n"
        f"نوع: {esc(order.kind)} | روش: {esc(order.payment_method)}\n"
        f"کاربر: <code>{order.user_id}</code> | محصول: {esc(product.name if product else 'شارژ کیف پول')}\n"
        f"مبلغ نهایی: <b>{order.amount_toman:,} تومان</b> | وضعیت: <b>{esc(order.status)}</b>\n"
        f"قیمت اصلی: {order.original_amount_toman or order.amount_toman:,} | تخفیف: "
        f"{order.discount_amount_toman or 0:,}\n"
        f"پرداخت با کیف پول: {order.wallet_used_amount_toman or 0:,} | "
        f"باقی‌مانده کارت: {order.card_amount_toman:,}\n"
        f"رسید: {esc(receipt)}\n"
        f"توضیح مدیر: {esc(order.admin_note or '—')}"
    )
    return text, user, product


@router.callback_query(F.data.startswith("admin:order:approve:"))
async def admin_order_approve_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    order_id = int(callback.data.rsplit(":", 1)[1])
    await callback.answer("در حال تأیید…")
    order = None
    service = None
    try:
        async with SessionLocal() as session:
            order = await approve_order(session, order_id, callback.from_user.id)
            if order.kind == "purchase":
                result = await session.execute(select(Service).where(Service.order_id == order.id))
                service = result.scalar_one_or_none()
    except BusinessError as exc:
        # BusinessError messages are fixed validation messages, unlike raw
        # provisioner exceptions which can contain connection credentials.
        await callback.message.answer(f"❌ {esc(exc)}")
        return
    except ProvisioningError:
        logger.warning("Order provisioning failed")
        await callback.message.answer(
            "❌ تأیید سفارش به دلیل خطای پروویژنینگ ناموفق بود."
        )
        return
    except Exception as exc:  # noqa: BLE001 - never log raw approval payloads
        # Never log raw approval exceptions: provisioner errors can contain
        # credentials or key material.
        logger.warning("Order approval failed (%s)", type(exc).__name__)
        await callback.message.answer("❌ تأیید با خطا مواجه شد؛ سفارش به وضعیت قبلی برگردانده شد.")
        return

    # The database transaction is already committed. A Telegram delivery
    # failure must not be reported as a failed/pending financial order.
    try:
        if service is not None and service.user_id == order.user_id:
            await callback.bot.send_message(
                order.user_id,
                f"✅ سفارش شما تأیید شد. شناسه سرویس: <code>{esc(service.service_ref)}</code>",
            )
            await send_config(
                callback.bot, service, owner_id=order.user_id
            )
        elif service is not None:
            # A corrupt/mismatched order must never turn into a key delivery to
            # either the administrator's chat or a different Telegram user.
            logger.warning(
                "Approved order owner mismatch (order=%s, service=%s)",
                order.id,
                service.id,
            )
            await callback.bot.send_message(
                order.user_id,
                f"✅ درخواست #{order.id} تأیید شد؛ کانفیگ به دلیل ناهماهنگی مالک سرویس ارسال نشد.",
            )
        else:
            await callback.bot.send_message(
                order.user_id,
                f"✅ درخواست #{order.id} تأیید و کیف پول شارژ شد.",
            )
    except Exception as exc:  # noqa: BLE001 - never log notification payloads
        logger.warning(
            "Approved order notification failed (%s)", type(exc).__name__
        )
        if service is not None and service.user_id == order.user_id:
            try:
                await callback.bot.send_message(
                    service.user_id,
                    f"✅ سفارش تأیید شد. برای دریافت مجدد کانفیگ از <code>/config {esc(service.service_ref)}</code> استفاده کنید.",
                )
            except Exception as fallback_exc:  # noqa: BLE001 - best-effort fallback
                logger.warning(
                    "Could not send fallback config notification (%s)",
                    type(fallback_exc).__name__,
                )
    await edit_or_answer(callback, f"✅ سفارش #{order_id} تأیید شد.")


@router.callback_query(F.data.startswith("admin:order:reject:"))
async def admin_order_reject_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    order_id = int(callback.data.rsplit(":", 1)[1])
    try:
        async with SessionLocal() as session:
            order = await reject_order(session, order_id, callback.from_user.id, "رد شده توسط مدیر")
        await callback.bot.send_message(order.user_id, f"❌ سفارش #{order.id} رد شد.")
        await edit_or_answer(callback, f"❌ سفارش #{order_id} رد شد.")
    except BusinessError as exc:
        await callback.answer(str(exc), show_alert=True)


@router.callback_query(F.data.startswith("admin:order:receipt:"))
async def admin_order_receipt_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    order_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        order = await session.get(Order, order_id)
        if order is None or not order.receipt_file_id:
            await callback.answer("فایل رسید یافت نشد.", show_alert=True)
            return
        await callback.message.answer_document(document=order.receipt_file_id)
    await callback.answer()


@router.callback_query(F.data.startswith("admin:order:"))
async def admin_order_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    order_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        order = await session.get(Order, order_id)
        if order is None:
            await callback.message.answer("سفارش یافت نشد.")
            return
        text, _, _ = await order_details(session, order)
    rows = []
    if order.status == "pending":
        rows.append([
            button("✅ تأیید", f"admin:order:approve:{order.id}"),
            button("❌ رد", f"admin:order:reject:{order.id}"),
        ])
    if order.receipt_file_id:
        rows.append([button("📎 مشاهده فایل رسید", f"admin:order:receipt:{order.id}")])
    rows.append(back_row("admin:orders"))
    await edit_or_answer(callback, text, markup(rows))


@router.callback_query(F.data == "admin:users")
async def admin_users_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        result = await session.execute(select(User).order_by(User.telegram_id.desc()).limit(30))
        users = result.scalars().all()
    await edit_or_answer(
        callback,
        "👥 آخرین کاربران" if users else "👥 کاربری وجود ندارد.",
        users_keyboard(users),
    )


@router.callback_query(F.data.startswith("admin:user:block:"))
async def admin_user_block_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    user_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        user = await session.get(User, user_id)
        if user is None:
            await callback.answer("کاربر یافت نشد.", show_alert=True)
            return
        user = await set_user_blocked(session, callback.from_user.id, user_id, not user.is_blocked)
    await callback.answer("وضعیت کاربر تغییر کرد.")
    await edit_or_answer(callback, f"کاربر <code>{user_id}</code> به‌روز شد.", users_keyboard([user]))


@router.callback_query(F.data.startswith("admin:user:credit:"))
async def admin_user_credit_callback(callback: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    user_id = int(callback.data.rsplit(":", 1)[1])
    await callback.answer()
    await state.set_state(CreditForm.amount)
    await state.update_data(user_id=user_id)
    await callback.message.answer("مبلغ افزایش/کاهش اعتبار را با علامت + یا - وارد کنید.")


@router.callback_query(F.data.startswith("admin:user:"))
async def admin_user_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    user_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionLocal() as session:
        user = await session.get(User, user_id)
        if user is None:
            await callback.message.answer("کاربر یافت نشد.")
            return
        services_count = await session.scalar(
            select(func.count()).select_from(Service).where(Service.user_id == user_id)
        )
        balance = await get_ledger_balance(session, user_id)
    text = (
        f"👤 <code>{user.telegram_id}</code>\n"
        f"یوزرنیم: {esc(user.username or '—')} | نام: {esc(user.full_name or '—')}\n"
        f"موجودی: <b>{balance:,} تومان</b> | سرویس‌ها: {services_count or 0}\n"
        f"وضعیت: {'مسدود' if user.is_blocked else 'فعال'}"
    )
    keyboard = markup([
        [button("رفع مسدودی" if user.is_blocked else "مسدودسازی", f"admin:user:block:{user_id}")],
        [button("افزایش/کاهش اعتبار", f"admin:user:credit:{user_id}")],
        back_row("admin:users"),
    ])
    await edit_or_answer(callback, text, keyboard)


@router.message(CreditForm.amount)
async def credit_form_amount(message: Message, state: FSMContext) -> None:
    if not is_admin(message.from_user.id):
        await state.clear()
        return
    try:
        amount = int((message.text or "").strip())
        if amount == 0:
            raise ValueError
    except ValueError:
        await message.answer("مبلغ باید عدد صحیح غیرصفر باشد.")
        return
    await state.update_data(amount=amount)
    await state.set_state(CreditForm.reason)
    await message.answer("دلیل این تغییر را بنویسید.")


@router.message(CreditForm.reason)
async def credit_form_reason(message: Message, state: FSMContext) -> None:
    if not is_admin(message.from_user.id):
        await state.clear()
        return
    data = await state.get_data()
    reason = (message.text or "").strip()
    if not reason:
        await message.answer("دلیل نمی‌تواند خالی باشد.")
        return
    try:
        async with SessionLocal() as session:
            user = await adjust_wallet(session, message.from_user.id, data["user_id"], data["amount"], reason)
        await state.clear()
        await message.answer(f"✅ موجودی کاربر <code>{user.telegram_id}</code> به {user.wallet_balance:,} تومان رسید.")
    except BusinessError as exc:
        await message.answer(f"❌ {esc(exc)}")


@router.callback_query(F.data == "admin:settings")
async def admin_settings_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        maintenance = await get_setting(session, "maintenance", "false")
        details = await bank_details(session)
        runtime = await get_runtime_settings(session)
    card_status = "ثبت شده" if details["card"] else "تنظیم نشده"
    text = (
        "⚙️ <b>تنظیمات</b>\n"
        f"Provisioning: <code>{esc(runtime.provisioner)}</code>\n"
        f"حالت تعمیرات: {'روشن' if maintenance.lower() == 'true' else 'خاموش'}\n"
        f"کارت: {card_status}\n"
        f"نام حساب: {esc(details['account'] or 'تنظیم نشده')}"
    )
    keyboard = markup([
        [button("🌐 شبکه و WireGuard", "admin:settings:network")],
        [button("📡 تنظیمات MikroTik", "admin:settings:mikrotik")],
        [button("تغییر حالت تعمیرات", "admin:settings:toggle_maintenance")],
        [button("ویرایش اطلاعات کارت", "admin:settings:edit_bank")],
        [button("🎁 تنظیمات معرف و پورسانت", "admin:settings:referral")],
        [button("⏰ یادآوری انقضا و بکاپ روزانه", "admin:settings:scheduler")],
        [button("🎟 کوپن‌های تخفیف", "admin:coupons")],
        back_row("admin:open"),
    ])
    await edit_or_answer(callback, text, keyboard)


@router.callback_query(F.data == "admin:settings:scheduler")
async def admin_scheduler_settings_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        runtime = await get_runtime_settings(session)
    await edit_or_answer(
        callback,
        "⏰ <b>یادآوری و بکاپ</b>\n"
        f"یادآوری: {'فعال' if runtime.reminder_enabled else 'غیرفعال'} | "
        f"پنجره: {runtime.reminder_days} روز\n"
        f"بکاپ روزانه: {'فعال' if runtime.backup_enabled else 'غیرفعال'} | "
        f"ساعت: {runtime.backup_time} (Asia/Tehran)\n"
        f"پوشه: <code>{esc(runtime.backup_directory)}</code> | "
        f"نگهداری: {runtime.backup_retention} فایل\n"
        f"کانال مقصد: <code>{runtime.backup_channel_id or 'تنظیم نشده'}</code>",
        markup([
            [button("یادآوری", "admin:settings:edit:reminder_enabled"),
             button("پنجره یادآوری", "admin:settings:edit:reminder_days")],
            [button("بکاپ روزانه", "admin:settings:edit:backup_enabled"),
             button("ساعت بکاپ", "admin:settings:edit:backup_time")],
            [button("پوشه بکاپ", "admin:settings:edit:backup_directory"),
             button("کانال مقصد", "admin:settings:edit:backup_channel_id")],
            [button("تعداد نگهداری", "admin:settings:edit:backup_retention")],
            back_row("admin:settings"),
        ]),
    )


@router.callback_query(F.data == "admin:settings:referral")
async def admin_referral_settings_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        rates = await referral_rates(session)
    await edit_or_answer(
        callback,
        "🎁 <b>تنظیمات معرف</b>\n"
        f"وضعیت: {'فعال' if rates['enabled'] else 'غیرفعال'}\n"
        f"پاداش معرف: <b>{rates['reward_percent']}%</b>\n"
        f"بازگشت به کیف پول خریدار: <b>{rates['discount_percent']}%</b>",
        markup([
            [button("تغییر وضعیت", "admin:settings:edit:referral_enabled")],
            [
                button("درصد پاداش", "admin:settings:edit:referral_reward_percent"),
                button("درصد بازگشت", "admin:settings:edit:referral_discount_percent"),
            ],
            back_row("admin:settings"),
        ]),
    )


@router.callback_query(F.data == "admin:coupons")
async def admin_coupons_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        coupons = list((await session.scalars(
            select(Coupon).order_by(Coupon.id.desc()).limit(30)
        )).all())
    if not coupons:
        text = "🎟 هنوز کوپنی ساخته نشده است."
    else:
        text = "🎟 <b>کوپن‌های تخفیف</b>\n" + "\n".join(
            f"<code>{esc(coupon.code)}</code> | {coupon.percent or coupon.fixed_toman}"
            f"{'٪' if coupon.percent else ' تومان'} | مصرف: {coupon.used} | "
            f"رزرو: {coupon.reserved_uses}"
            for coupon in coupons
        )
    await edit_or_answer(
        callback,
        text,
        markup([
            [button("➕ ساخت کوپن", "admin:coupon_help")],
            back_row("admin:settings"),
        ]),
    )


@router.callback_query(F.data == "admin:coupon_help")
async def admin_coupon_help_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    await callback.message.answer(
        "ساخت کوپن: <code>/coupon CODE PERCENT [MAX_USES] [MIN_AMOUNT] [DAYS]</code>\n"
        "مثال: <code>/coupon WELCOME10 10 100 50000 30</code>\n"
        "برای مبلغ ثابت: <code>/coupon SAVE1000 FIXED:1000</code>"
    )


@router.message(Command("coupon"))
async def coupon_create_command(message: Message, command: CommandObject) -> None:
    if not is_admin(message.from_user.id):
        await message.answer("⛔ دسترسی ندارید.")
        return
    parts = command.args.split() if command.args else []
    if len(parts) < 2 or len(parts) > 5:
        await message.answer(
            "فرمت: <code>/coupon CODE PERCENT [MAX_USES] [MIN_AMOUNT] [DAYS]</code>"
        )
        return
    try:
        if parts[1].upper().startswith("FIXED:"):
            percent = 0.0
            fixed = int(parts[1].split(":", 1)[1])
        else:
            percent = float(parts[1])
            fixed = 0
        max_uses = int(parts[2]) if len(parts) > 2 else 0
        minimum = int(parts[3]) if len(parts) > 3 else 0
        expiry = (
            utcnow() + timedelta(days=int(parts[4])) if len(parts) > 4 else None
        )
        async with SessionLocal() as session:
            coupon = await create_coupon(
                session,
                message.from_user.id,
                parts[0],
                percent=percent,
                fixed_toman=fixed,
                max_uses=max_uses,
                min_amount_toman=minimum,
                expires_at=expiry,
            )
        await message.answer(f"✅ کوپن <code>{esc(coupon.code)}</code> ساخته شد.")
    except (ValueError, BusinessError) as exc:
        await message.answer(f"❌ {esc(exc) if isinstance(exc, BusinessError) else 'مقادیر کوپن معتبر نیست.'}")


@router.callback_query(F.data == "admin:settings:toggle_maintenance")
async def admin_toggle_maintenance_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    async with SessionLocal() as session:
        current = await get_setting(session, "maintenance", "false")
        new_value = "false" if current.lower() == "true" else "true"
        await set_setting(session, "maintenance", new_value)
        session.add(AuditLog(
            admin_id=callback.from_user.id,
            action="toggle_maintenance",
            details=new_value,
        ))
        await session.commit()
    await callback.answer("حالت تعمیرات تغییر کرد.")
    await edit_or_answer(callback, f"حالت تعمیرات: {'روشن' if new_value == 'true' else 'خاموش'}", markup([back_row("admin:settings")]))


@router.callback_query(F.data == "admin:settings:edit_bank")
async def admin_edit_bank_callback(callback: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    await state.set_state(SettingsForm.card)
    await callback.message.answer("شماره کارت جدید را ارسال کنید یا /skip بزنید.")


@router.message(SettingsForm.card)
async def settings_form_card(message: Message, state: FSMContext) -> None:
    value = (message.text or "").strip()
    await state.update_data(card=None if value == "/skip" else value)
    await state.set_state(SettingsForm.account)
    await message.answer("نام صاحب حساب را ارسال کنید یا /skip بزنید.")


@router.message(SettingsForm.account)
async def settings_form_account(message: Message, state: FSMContext) -> None:
    value = (message.text or "").strip()
    await state.update_data(account=None if value == "/skip" else value)
    await state.set_state(SettingsForm.description)
    await message.answer("توضیح پرداخت را ارسال کنید یا /skip بزنید.")


@router.message(SettingsForm.description)
async def settings_form_description(message: Message, state: FSMContext) -> None:
    if not is_admin(message.from_user.id):
        await state.clear()
        return
    value = (message.text or "").strip()
    data = await state.get_data()
    async with SessionLocal() as session:
        for key, field in (("bank_card_number", "card"), ("bank_account_name", "account"), ("bank_description", "description")):
            new_value = value if field == "description" and value != "/skip" else data.get(field)
            if field == "description" and value == "/skip":
                new_value = None
            if new_value is not None:
                await set_setting(session, key, new_value)
        session.add(AuditLog(admin_id=message.from_user.id, action="update_bank_details"))
        await session.commit()
    await state.clear()
    await message.answer("✅ اطلاعات پرداخت به‌روز شد.")


@router.callback_query(F.data == "admin:audit")
async def admin_audit_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        result = await session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(20))
        logs = result.scalars().all()
    if not logs:
        text = "📋 هنوز فعالیتی ثبت نشده است."
    else:
        text = "📋 <b>آخرین فعالیت مدیران</b>\n" + "\n".join(
            f"#{log.id} | مدیر <code>{log.admin_id}</code> | {esc(log.action)} | {esc(log.target or '')} | {format_datetime(log.created_at)}"
            for log in logs
        )
    await edit_or_answer(callback, text, markup([back_row("admin:open")]))


@router.callback_query(F.data == "admin:broadcast:start")
@router.message(Command("broadcast"))
async def broadcast_start(event: Message | CallbackQuery, state: FSMContext) -> None:
    user = event.from_user
    if not is_admin(user.id):
        if isinstance(event, CallbackQuery):
            await event.answer("⛔ دسترسی ندارید.", show_alert=True)
        else:
            await event.answer("⛔ دسترسی مدیر ندارید.")
        return
    if isinstance(event, CallbackQuery):
        await event.answer()
        await event.message.answer("متن پیام همگانی را ارسال کنید یا /cancel بزنید.")
    else:
        await event.answer("متن پیام همگانی را ارسال کنید یا /cancel بزنید.")
    await state.set_state(BroadcastForm.text)


@router.message(BroadcastForm.text)
async def broadcast_text(message: Message, state: FSMContext) -> None:
    if not is_admin(message.from_user.id):
        await state.clear()
        return
    text = (message.text or "").strip()
    if not text:
        await message.answer("متن پیام خالی است.")
        return
    async with SessionLocal() as session:
        result = await session.execute(select(User.telegram_id))
        user_ids = list(result.scalars())
    sent = 0
    failed = 0
    for user_id in user_ids:
        try:
            await message.bot.send_message(user_id, text)
            sent += 1
            await asyncio.sleep(0.05)
        except TelegramAPIError:
            failed += 1
    async with SessionLocal() as session:
        session.add(AuditLog(
            admin_id=message.from_user.id,
            action="broadcast",
            details=f"sent={sent}; failed={failed}",
        ))
        await session.commit()
    await state.clear()
    await message.answer(f"ارسال انجام شد. موفق: {sent} | ناموفق: {failed}")


# ---------------------------------------------------------------------------
# Runtime settings editor (network, MikroTik and payment settings)
# ---------------------------------------------------------------------------


def display_setting_value(key: str, value) -> str:
    if key in SENSITIVE_FIELDS:
        return "••••••" if value else "—"
    return str(value) if value not in (None, "") else "—"


@router.callback_query(F.data == "admin:settings:network")
async def admin_network_settings_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        runtime = await get_runtime_settings(session)
    text = (
        "🌐 <b>شبکه و WireGuard</b>\n"
        f"Provisioner: <code>{esc(runtime.provisioner)}</code>\n"
        f"Interface: <code>{esc(runtime.wireguard_interface)}</code>\n"
        f"Address pool: <code>{esc(runtime.wireguard_address_pool)}</code>\n"
        f"DNS: <code>{esc(runtime.wireguard_dns)}</code>\n"
        f"قیمت پیش‌فرض محصول: {runtime.default_product_price if runtime.default_product_price is not None else 'از محصول قبلی'}\n"
        f"Endpoint پیش‌فرض: <code>{esc(runtime.wireguard_endpoint or 'از محصول قبلی')}</code>"
    )
    keyboard = markup([
        [button("تغییر Provisioner", "admin:settings:provisioner")],
        [
            button("WireGuard interface", "admin:settings:edit:wireguard_interface"),
            button("DNS", "admin:settings:edit:wireguard_dns"),
        ],
        [button("Address pool", "admin:settings:edit:wireguard_address_pool")],
        [
            button("قیمت پیش‌فرض محصول", "admin:settings:edit:default_product_price"),
            button("Endpoint پیش‌فرض", "admin:settings:edit:wireguard_endpoint"),
        ],
        [button("Public Key سرور", "admin:settings:edit:wireguard_server_public_key")],
        back_row("admin:settings"),
    ])
    await edit_or_answer(callback, text, keyboard)


@router.callback_query(F.data == "admin:settings:mikrotik")
async def admin_mikrotik_settings_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        runtime = await get_runtime_settings(session)
    text = (
        "📡 <b>تنظیمات MikroTik</b>\n"
        f"Host: <code>{esc(runtime.mikrotik_host or '—')}</code>\n"
        f"API Port: <code>{runtime.mikrotik_port}</code>\n"
        f"API-SSL Port: <code>{runtime.mikrotik_ssl_port}</code>\n"
        f"Username: <code>{esc(runtime.mikrotik_username or '—')}</code>\n"
        f"Password: {'••••••' if runtime.mikrotik_password else '—'}\n"
        f"WireGuard interface: <code>{esc(runtime.mikrotik_wireguard_interface)}</code>\n"
        f"SSL: {'روشن' if runtime.mikrotik_use_ssl else 'خاموش'}\n"
        f"تأیید گواهی: {'روشن' if runtime.mikrotik_ssl_verify else 'خاموش (تست موقت)'}"
    )
    keyboard = markup([
        [button("مدیریت سرورهای چندگانه", "admin:mikrotik_servers")],
        [button("Host", "admin:settings:edit:mikrotik_host")],
        [
            button("API Port", "admin:settings:edit:mikrotik_port"),
            button("API-SSL Port", "admin:settings:edit:mikrotik_ssl_port"),
        ],
        [
            button("Username", "admin:settings:edit:mikrotik_username"),
            button("Password", "admin:settings:edit:mikrotik_password"),
        ],
        [button("WireGuard interface", "admin:settings:edit:mikrotik_wireguard_interface")],
        [
            button("تغییر SSL", "admin:settings:toggle_mikrotik_ssl"),
            button("تأیید گواهی", "admin:settings:toggle_mikrotik_ssl_verify"),
        ],
        [
            button("تست API", "admin:settings:test_mikrotik_api"),
            button("تست API-SSL", "admin:settings:test_mikrotik_ssl"),
        ],
        back_row("admin:settings"),
    ])
    await edit_or_answer(callback, text, keyboard)


@router.callback_query(F.data == "admin:settings:provisioner")
async def admin_provisioner_settings_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        runtime = await get_runtime_settings(session)
    text = f"Provisioner فعلی: <code>{esc(runtime.provisioner)}</code>\nیک حالت را انتخاب کن:"
    keyboard = markup([
        [button("none — غیرفعال برای شروع", "admin:settings:set_provisioner:none")],
        [button("local — wg روی همین میزبان", "admin:settings:set_provisioner:local")],
        [button("mikrotik — RouterOS API", "admin:settings:set_provisioner:mikrotik")],
        back_row("admin:settings:network"),
    ])
    await edit_or_answer(callback, text, keyboard)


@router.callback_query(F.data.startswith("admin:settings:set_provisioner:"))
async def admin_set_provisioner_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    kind = callback.data.rsplit(":", 1)[1]
    if kind not in {"none", "local", "mikrotik"}:
        await callback.answer("حالت معتبر نیست.", show_alert=True)
        return
    async with SessionLocal() as session:
        await set_runtime_setting(session, "provisioner", kind)
        session.add(AuditLog(
            admin_id=callback.from_user.id,
            action="set_provisioner",
            target=kind,
        ))
        await session.commit()
    await callback.answer("Provisioner ذخیره شد.")
    await edit_or_answer(
        callback,
        f"Provisioner به <code>{esc(kind)}</code> تغییر کرد.",
        markup([back_row("admin:settings:network")]),
    )


@router.callback_query(F.data == "admin:settings:toggle_mikrotik_ssl")
async def admin_toggle_mikrotik_ssl_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    async with SessionLocal() as session:
        runtime = await get_runtime_settings(session)
        new_value = not runtime.mikrotik_use_ssl
        await set_runtime_setting(session, "mikrotik_use_ssl", str(new_value).lower())
        session.add(AuditLog(
            admin_id=callback.from_user.id,
            action="toggle_mikrotik_ssl",
            details=str(new_value),
        ))
        await session.commit()
    await callback.answer("SSL تغییر کرد.")
    await edit_or_answer(
        callback,
        f"اتصال MikroTik با SSL: {'روشن' if new_value else 'خاموش'}",
        markup([back_row("admin:settings:mikrotik")]),
    )


@router.callback_query(F.data == "admin:settings:toggle_mikrotik_ssl_verify")
async def admin_toggle_mikrotik_ssl_verify_callback(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    async with SessionLocal() as session:
        runtime = await get_runtime_settings(session)
        new_value = not runtime.mikrotik_ssl_verify
        await set_runtime_setting(
            session, "mikrotik_ssl_verify", str(new_value).lower()
        )
        session.add(AuditLog(
            admin_id=callback.from_user.id,
            action="toggle_mikrotik_ssl_verify",
            details=str(new_value),
        ))
        await session.commit()
    await callback.answer("تأیید گواهی تغییر کرد.")
    if new_value:
        text = "تأیید گواهی SSL روشن شد."
    else:
        text = (
            "⚠️ برای تست موقت، تأیید گواهی SSL خاموش شد. هویت گواهی تأیید "
            "نمی‌شود؛ بعد از تست دوباره آن را روشن کنید."
        )
    await edit_or_answer(
        callback, text, markup([back_row("admin:settings:mikrotik")])
    )


async def _run_mikrotik_connection_test(
    callback: CallbackQuery, use_ssl: bool | None
) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    label = "API-SSL" if use_ssl else "API" if use_ssl is False else "MikroTik"
    await callback.answer(f"در حال تست {label}…")
    try:
        async with SessionLocal() as session:
            runtime = await get_runtime_settings(session)
        await check_mikrotik_connection(runtime, use_ssl=use_ssl)
    except BusinessError as exc:
        text = f"❌ {label}: {esc(exc)}"
    except Exception as exc:  # noqa: BLE001 - return a safe error without leaking payloads
        logger.warning(
            "MikroTik connection test callback failed (%s)", type(exc).__name__
        )
        text = f"❌ تست {label} با خطای غیرمنتظره مواجه شد."
    else:
        text = f"✅ تست اتصال {label} و خواندن interface موفق بود."
    await callback.message.answer(
        text, reply_markup=markup([back_row("admin:settings:mikrotik")])
    )


@router.callback_query(F.data.startswith("admin:mikrotik_server_test:"))
async def admin_test_selected_mikrotik_server(callback: CallbackQuery) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    try:
        _, server_id, method = callback.data.rsplit(":", 2)
        if method not in {"api", "ssl"}:
            raise ValueError
        server_id = int(server_id)
    except ValueError:
        await callback.answer("درخواست تست نامعتبر است.", show_alert=True)
        return
    use_ssl = method == "ssl"
    await callback.answer("در حال تست اتصال…")
    try:
        async with SessionLocal() as session:
            server = await session.get(MikroTikServer, server_id)
            if server is None:
                raise BusinessError("سرور پیدا نشد.")
            await check_mikrotik_server_connection(server, use_ssl=use_ssl)
    except BusinessError as exc:
        text = f"❌ {esc(exc)}"
    except Exception as exc:  # noqa: BLE001
        logger.warning("Server test callback failed (%s)", type(exc).__name__)
        text = "❌ تست اتصال با خطای غیرمنتظره مواجه شد."
    else:
        text = "✅ اتصال و خواندن public server specification موفق بود."
    await callback.message.answer(
        text, reply_markup=markup([back_row("admin:mikrotik_servers")])
    )


@router.callback_query(F.data == "admin:settings:test_mikrotik")
async def admin_test_mikrotik_callback(callback: CallbackQuery) -> None:
    await _run_mikrotik_connection_test(callback, use_ssl=None)


@router.callback_query(F.data == "admin:settings:test_mikrotik_api")
async def admin_test_mikrotik_api_callback(callback: CallbackQuery) -> None:
    await _run_mikrotik_connection_test(callback, use_ssl=False)


@router.callback_query(F.data == "admin:settings:test_mikrotik_ssl")
async def admin_test_mikrotik_ssl_callback(callback: CallbackQuery) -> None:
    await _run_mikrotik_connection_test(callback, use_ssl=True)


@router.callback_query(F.data.startswith("admin:settings:edit:"))
async def admin_edit_runtime_setting_callback(callback: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(callback.from_user.id):
        await callback.answer("⛔ دسترسی ندارید.", show_alert=True)
        return
    key = callback.data.rsplit(":", 1)[1]
    if key not in EDITABLE_RUNTIME_FIELDS:
        await callback.answer("این تنظیم قابل ویرایش نیست.", show_alert=True)
        return
    await callback.answer()
    async with SessionLocal() as session:
        runtime = await get_runtime_settings(session)
    current = display_setting_value(key, getattr(runtime, key))
    await state.set_state(RuntimeSettingForm.value)
    await state.update_data(key=key)
    await callback.message.answer(
        f"تنظیم <code>{esc(key)}</code>\n"
        f"مقدار فعلی: <code>{esc(current)}</code>\n"
        "مقدار جدید را بفرست. برای نگه‌داشتن مقدار فعلی /keep و برای خالی کردن /clear بزن."
    )


@router.message(RuntimeSettingForm.value)
async def runtime_setting_value_handler(message: Message, state: FSMContext) -> None:
    if not is_admin(message.from_user.id):
        await state.clear()
        return
    data = await state.get_data()
    key = data.get("key")
    if key not in EDITABLE_RUNTIME_FIELDS:
        await state.clear()
        await message.answer("تنظیم نامعتبر است.")
        return
    value = (message.text or "").strip()
    if value == "/keep":
        await state.clear()
        await message.answer("بدون تغییر باقی ماند.")
        return
    if value == "/clear":
        value = ""
    elif not value:
        await message.answer("مقدار را متنی بفرست یا /keep یا /clear بزن.")
        return
    required_values = {
        "mikrotik_port",
        "mikrotik_ssl_port",
        "wireguard_interface",
        "wireguard_address_pool",
        "wireguard_dns",
        "mikrotik_wireguard_interface",
        "reminder_days",
        "backup_time",
        "backup_directory",
        "backup_retention",
    }
    if not value and key in required_values:
        await message.answer("این مقدار نمی‌تواند خالی باشد.")
        return
    try:
        if key in {"mikrotik_port", "mikrotik_ssl_port"} and value:
            port = int(value)
            if not 1 <= port <= 65535:
                raise ValueError
        if key == "wireguard_address_pool" and value:
            ipaddress.ip_network(value, strict=False)
        if key == "default_product_price" and value:
            price = int(value)
            if price < 0:
                raise ValueError
        if key in {"referral_reward_percent", "referral_discount_percent"} and value:
            percent = float(value)
            if not 0 <= percent <= 100:
                raise ValueError
        if key in {"reminder_days", "backup_retention"} and value:
            number = int(value)
            if key == "reminder_days" and not 0 <= number <= 30:
                raise ValueError
            if key == "backup_retention" and not 1 <= number <= 365:
                raise ValueError
        if key == "backup_channel_id" and value:
            int(value)
        if key == "backup_time" and value:
            hour, minute = map(int, value.split(":"))
            if not (0 <= hour <= 23 and 0 <= minute <= 59):
                raise ValueError
        if (
            key in {"referral_enabled", "reminder_enabled", "backup_enabled"}
            and value
            and value.lower() not in {"true", "false", "1", "0", "yes", "no", "on", "off"}
        ):
            raise ValueError
        if key == "wireguard_endpoint" and value:
            validate_product_endpoint(value)
        if key == "wireguard_server_public_key" and value:
            validate_product_public_key(value)
    except ValueError:
        await message.answer("مقدار واردشده معتبر نیست؛ دوباره تلاش کن.")
        return
    try:
        async with SessionLocal() as session:
            await set_runtime_setting(session, key, value)
            session.add(AuditLog(
                admin_id=message.from_user.id,
                action="update_runtime_setting",
                target=key,
            ))
            await session.commit()
    except ValueError as exc:
        await message.answer(f"❌ {esc(exc)}")
        return
    await state.clear()
    await message.answer(f"✅ تنظیم <code>{esc(key)}</code> ذخیره شد.")


def make_dispatcher() -> Dispatcher:
    """Create a dispatcher with an independent router for one polling generation.

    aiogram does not allow the same router to be attached to multiple parents.
    The module-level router is therefore a registration template, and each
    restart receives a deep copy instead of reattaching that template.
    """
    dispatcher = Dispatcher()
    dispatcher.include_router(copy.deepcopy(router))
    return dispatcher


async def main() -> None:
    global _supervisor, _traffic_task, _scheduler_task
    if not settings.bot_token:
        raise SystemExit("BOT_TOKEN is missing. Copy .env.example to .env and set it.")
    if not settings.admin_ids:
        raise SystemExit("ADMIN_TELEGRAM_IDS is missing. Set at least one Telegram admin ID.")
    await init_db()

    def make_bot() -> Bot:
        return Bot(
            settings.bot_token,
            default=DefaultBotProperties(parse_mode=ParseMode.HTML),
        )

    supervisor = BotSupervisor(make_bot, make_dispatcher)
    _supervisor = supervisor
    traffic_controller = TrafficController(SessionLocal)
    _traffic_task = asyncio.create_task(traffic_controller.run())
    scheduler = BackgroundScheduler(SessionLocal, make_bot)
    _scheduler_task = asyncio.create_task(scheduler.run())
    traffic_task = _traffic_task
    scheduler_task = _scheduler_task
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, supervisor.stop)
        except NotImplementedError:
            # Windows/event loops without Unix signal support.
            pass
    logger.info(
        "Starting Telegram bot, traffic controller, and background scheduler (version %s)",
        APP_VERSION,
    )
    try:
        await supervisor.run()
    finally:
        supervisor.stop()
        traffic_task.cancel()
        scheduler_task.cancel()
        await asyncio.gather(traffic_task, scheduler_task, return_exceptions=True)
        _supervisor = None
        _traffic_task = None
        _scheduler_task = None


if __name__ == "__main__":
    asyncio.run(main())

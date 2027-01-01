import asyncio
import base64
import binascii
import ipaddress
import logging
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .compat import UTC
from .errors import BusinessError
from .ledger import change_wallet, ensure_opening_balance
from .models import (
    AuditLog,
    Commission,
    Coupon,
    MikroTikServer,
    Order,
    Product,
    Service,
    ServiceTrafficState,
    Ticket,
    TicketMessage,
    Transaction,
    User,
    WalletTransaction,
    utcnow,
)
from .referral import get_referrer_id, referral_rates
from .runtime import (
    get_active_mikrotik_server,
    get_provisioner_for_product,
    get_provisioner_for_service,
    get_runtime_settings,
    set_runtime_setting,
)
from .security import (
    encrypt_private_key,
    encrypt_secret,
    generate_wireguard_keypair,
    new_reference,
    new_username,
)
from .wireguard import PeerSpec, Provisioner, get_provisioner

logger = logging.getLogger(__name__)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


async def get_or_create_user(session: AsyncSession, telegram_user) -> User:
    user = await session.get(User, telegram_user.id)
    if user is None:
        user = User(
            telegram_id=telegram_user.id,
            username=getattr(telegram_user, "username", None),
            full_name=getattr(telegram_user, "full_name", None),
        )
        session.add(user)
    else:
        user.username = getattr(telegram_user, "username", None)
        user.full_name = getattr(telegram_user, "full_name", None)
    await session.flush()
    await ensure_opening_balance(session, user)
    return user


def _validate_user(user: User | None) -> User:
    if user is None:
        raise BusinessError("User not found.")
    if user.is_blocked:
        raise BusinessError("This account is blocked.")
    return user


def _validate_product(product: Product | None) -> Product:
    if product is None or not product.is_active:
        raise BusinessError("This product is not available.")
    if product.price_toman < 0 or product.days <= 0:
        raise BusinessError("Product configuration is invalid.")
    return product


def validate_product_endpoint(value: str) -> str:
    """Validate the host:port form used by WireGuard client configs."""
    value = value.strip()
    if not value or ":" not in value:
        raise ValueError("Endpoint must use host:port format.")
    host, port_text = value.rsplit(":", 1)
    if not host or "://" in host:
        raise ValueError("Endpoint must include a valid host.")
    if host.count(":") > 1 and not host.startswith("["):
        raise ValueError("IPv6 endpoints must use [address]:port format.")
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise ValueError("Endpoint port must be between 1 and 65535.")
    return value


def validate_product_public_key(value: str) -> str:
    value = value.strip()
    try:
        if len(base64.b64decode(value, validate=True)) != 32:
            raise ValueError
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Invalid WireGuard public key.") from exc
    return value


async def _discover_mikrotik_server(runtime, provisioner=None):
    if runtime.provisioner.lower() != "mikrotik":
        return None
    try:
        if provisioner is None:
            provisioner = get_provisioner(runtime)
        if not hasattr(provisioner, "read_server_spec"):
            return None
        return await asyncio.to_thread(provisioner.read_server_spec)
    except Exception as exc:
        logger.warning(
            "MikroTik server discovery failed (%s)", type(exc).__name__
        )
        raise BusinessError(
            "دریافت Endpoint و Public Key از MikroTik ناموفق بود؛ تنظیمات شبکه "
            "را بررسی کنید یا از پنل MikroTik دکمهٔ «تست اتصال» را بزنید."
        ) from exc


async def check_mikrotik_connection(runtime, use_ssl: bool | None = None) -> None:
    """Run a read-only check without saving any SSL/port overrides.

    ``use_ssl`` is an in-memory test override. The API test uses the modern
    login path already used by the provisioner; it never switches the saved
    production setting or sends a plaintext password deliberately.
    """
    if use_ssl is not None:
        runtime = runtime.model_copy(update={"mikrotik_use_ssl": use_ssl})
    if runtime.provisioner.lower() != "mikrotik":
        raise BusinessError(
            "Provisioner روی MikroTik تنظیم نشده است؛ ابتدا حالت MikroTik را انتخاب کنید."
        )
    try:
        provisioner = get_provisioner(runtime)
        if not hasattr(provisioner, "read_server_spec"):
            raise BusinessError(
                "Provisioner فعلی امکان خواندن تنظیمات MikroTik را ندارد."
            )
        # read_server_spec deliberately reads only public server metadata. The
        # result is discarded here so neither keys nor endpoint data are sent
        # to Telegram by the connection-test button.
        await asyncio.to_thread(provisioner.read_server_spec)
    except BusinessError:
        raise
    except Exception as exc:
        # routeros-api exceptions can contain the complete login command. Log
        # only the exception class and return a fixed, non-sensitive message.
        logger.warning(
            "MikroTik connection test failed (%s)", type(exc).__name__
        )
        raise BusinessError(
            "تست اتصال MikroTik ناموفق بود؛ Host، Port، SSL، نام کاربری/رمز، "
            "دسترسی API و نام interface را بررسی کنید."
        ) from exc


async def check_mikrotik_server_connection(server, use_ssl: bool) -> None:
    """Test one stored server without changing its saved configuration."""
    label = "API-SSL" if use_ssl else "API"
    try:
        from .wireguard import get_mikrotik_server_provisioner

        provisioner = get_mikrotik_server_provisioner(server, use_ssl=use_ssl)
        if not hasattr(provisioner, "read_server_spec"):
            raise BusinessError("این سرور امکان خواندن تنظیمات MikroTik را ندارد.")
        await asyncio.to_thread(provisioner.read_server_spec)
    except BusinessError:
        raise
    except Exception as exc:
        logger.warning(
            "MikroTik server connection test failed (%s)", type(exc).__name__
        )
        raise BusinessError(
            f"تست {label} ناموفق بود؛ Host، پورت، نام کاربری/رمز، "
            "دسترسی API و نام interface را بررسی کنید."
        ) from exc


async def create_mikrotik_server(
    session: AsyncSession,
    admin_id: int,
    *,
    host: str,
    api_port: int,
    api_ssl_port: int,
    username: str,
    password: str,
    wireguard_interface: str,
    address_pool: str | None = None,
) -> MikroTikServer:
    """Create an independent server with encrypted API credentials."""
    host = host.strip()
    username = username.strip()
    wireguard_interface = wireguard_interface.strip()
    if (
        not host
        or "://" in host
        or any(char in host for char in "/@?# \t\r\n")
        or (host.count(":") == 1 and not host.startswith("["))
    ):
        raise BusinessError("Host MikroTik معتبر نیست؛ port را جداگانه وارد کنید.")
    if not username or not password or not wireguard_interface:
        raise BusinessError("نام کاربری، رمز و interface MikroTik الزامی است.")
    for port in (api_port, api_ssl_port):
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise BusinessError("پورت API و API-SSL باید بین 1 تا 65535 باشد.")
    if address_pool is not None:
        address_pool = address_pool.strip()
        try:
            network = ipaddress.ip_network(address_pool, strict=False)
        except ValueError as exc:
            raise BusinessError("Address pool باید یک CIDR معتبر باشد.") from exc
        if network.num_addresses < 3:
            raise BusinessError("Address pool باید حداقل سه آدرس داشته باشد.")
        address_pool = str(network)
    server = MikroTikServer(
        name=host,
        host=host,
        api_port=api_port,
        api_ssl_port=api_ssl_port,
        username=username,
        password_encrypted=encrypt_secret(password),
        wireguard_interface=wireguard_interface,
        address_pool=address_pool,
        use_ssl=True,
        ssl_verify=True,
        is_active=True,
    )
    session.add(server)
    await session.flush()
    # New products use the newly added server automatically. Existing products
    # retain their original server association or legacy fallback.
    await set_runtime_setting(session, "mikrotik_server_id", str(server.id))
    await set_runtime_setting(session, "provisioner", "mikrotik")
    session.add(AuditLog(
        admin_id=admin_id,
        action="add_mikrotik_server",
        target=str(server.id),
        details=f"api_port={api_port}; api_ssl_port={api_ssl_port}",
    ))
    await session.commit()
    return server


async def automatic_product_defaults(session: AsyncSession) -> dict[str, object]:
    """Resolve product fields without asking for Endpoint or Public Key.

    A selected MikroTik server is authoritative for new products. Legacy
    products without a server association continue to use the old runtime
    settings and previous-product template behavior.
    """
    runtime = await get_runtime_settings(session)
    latest = await session.scalar(select(Product).order_by(Product.id.desc()).limit(1))

    if runtime.default_product_price is not None:
        price = runtime.default_product_price
    elif latest is not None:
        price = latest.price_toman
    else:
        price = 0

    server = await get_active_mikrotik_server(session, runtime=runtime)
    if server is None and latest is not None and latest.mikrotik_server_id is not None:
        server = await session.get(MikroTikServer, latest.mikrotik_server_id)

    endpoint = runtime.wireguard_endpoint
    server_key = runtime.wireguard_server_public_key
    if server is not None:
        from .wireguard import (
            get_mikrotik_server_provisioner,
            settings_for_mikrotik_server,
        )

        if latest is not None and latest.mikrotik_server_id == server.id:
            # Reuse a template only from the same router, and only for fields
            # the administrator has not explicitly overridden.
            endpoint = endpoint or latest.endpoint
            server_key = server_key or latest.server_public_key
        # A different server's template is never copied. Explicit global
        # overrides remain explicit administrator input; otherwise discovery
        # below obtains both values from the selected router.
        if not endpoint or not server_key:
            server_runtime = settings_for_mikrotik_server(server)
            provisioner = get_mikrotik_server_provisioner(server)
            discovered = await _discover_mikrotik_server(
                server_runtime, provisioner=provisioner
            )
            if discovered is not None:
                endpoint = endpoint or discovered.endpoint
                server_key = server_key or discovered.public_key
    elif not endpoint and not server_key and latest is not None:
        # Reuse a known-good legacy server template when no override exists.
        endpoint = latest.endpoint
        server_key = latest.server_public_key
    elif not endpoint or not server_key:
        # A partial explicit override, or a first product with no template, can
        # be completed from the configured MikroTik interface. Never mix two
        # unrelated server templates silently.
        discovered = await _discover_mikrotik_server(runtime)
        if discovered is not None:
            endpoint = endpoint or discovered.endpoint
            server_key = server_key or discovered.public_key
    if not endpoint or not server_key:
        raise BusinessError(
            "برای محصول اتوماتیک، Endpoint و Public Key را در تنظیمات شبکه وارد کنید "
            "یا MikroTik را پیکربندی کنید."
        )

    try:
        endpoint = validate_product_endpoint(endpoint)
        server_key = validate_product_public_key(server_key)
    except ValueError as exc:
        raise BusinessError(f"تنظیمات سرور محصول معتبر نیست: {exc}") from exc
    if price < 0:
        raise BusinessError("قیمت پیش‌فرض محصول نمی‌تواند منفی باشد.")
    return {
        "price_toman": price,
        "endpoint": endpoint,
        "server_public_key": server_key,
        "dns": runtime.wireguard_dns,
        "mikrotik_server_id": server.id if server is not None else None,
    }


async def create_automatic_product(
    session: AsyncSession,
    admin_id: int,
    days: int,
    traffic_mb: int,
) -> Product:
    """Create a product using only duration and traffic from the Telegram form."""
    if days <= 0:
        raise BusinessError("مدت اعتبار باید عدد صحیح مثبت باشد.")
    if traffic_mb < 0:
        raise BusinessError("حجم نمی‌تواند منفی باشد.")
    defaults = await automatic_product_defaults(session)
    traffic_label = "نامحدود" if traffic_mb == 0 else f"{traffic_mb:,} مگابایت"
    product = Product(
        mikrotik_server_id=defaults["mikrotik_server_id"],
        name=f"WireGuard · {days} روز",
        description=f"سرویس خودکار WireGuard\nمدت: {days} روز\nحجم: {traffic_label}",
        price_toman=defaults["price_toman"],
        days=days,
        traffic_mb=traffic_mb,
        endpoint=defaults["endpoint"],
        server_public_key=defaults["server_public_key"],
        allowed_ips="0.0.0.0/0, ::/0",
        dns=defaults["dns"],
        is_active=True,
    )
    session.add(product)
    await session.flush()
    session.add(AuditLog(
        admin_id=admin_id,
        action="create_product_automatic",
        target=str(product.id),
        details=f"days={days}; traffic_mb={traffic_mb}",
    ))
    await session.commit()
    return product


async def _allocate_address(session: AsyncSession, server_id: int | None = None) -> str:
    """Allocate a unique client address, reserving the first host as gateway.

    Server-backed products use their own pool when configured. The legacy
    global pool remains the fallback and is also used for old services.
    """
    runtime_settings = await get_runtime_settings(session)
    address_pool = runtime_settings.wireguard_address_pool
    if server_id is not None:
        server = await session.get(MikroTikServer, server_id)
        if server is None:
            raise BusinessError("MikroTik server not found.")
        address_pool = server.address_pool or address_pool
    network = ipaddress.ip_network(address_pool, strict=False)
    result = await session.execute(select(Service.address))
    used: set[str] = set()
    for value in result.scalars():
        try:
            used.add(str(ipaddress.ip_interface(value).ip))
        except ValueError:
            continue
    hosts = network.hosts()
    next(hosts, None)  # reserve the first address for the WireGuard gateway
    prefix = 32 if network.version == 4 else 128
    for host in hosts:
        candidate = f"{host}/{prefix}"
        if str(host) not in used:
            return candidate
    raise BusinessError("WireGuard address pool is exhausted.")


async def _new_service(session: AsyncSession, user: User, product: Product, order: Order) -> Service:
    public_key, private_key = generate_wireguard_keypair()
    server_id = getattr(product, "mikrotik_server_id", None)
    address = await _allocate_address(session, server_id)
    return Service(
        service_ref=new_reference("SVC"),
        user_id=user.telegram_id,
        product_id=product.id,
        mikrotik_server_id=server_id,
        order_id=order.id,
        username=new_username(),
        public_key=public_key,
        private_key_encrypted=encrypt_private_key(private_key),
        address=address,
        endpoint=product.endpoint,
        server_public_key=product.server_public_key,
        allowed_ips=product.allowed_ips,
        dns=product.dns,
        expires_at=utcnow() + timedelta(days=product.days),
        traffic_total_bytes=product.traffic_mb * 1024 * 1024,
        is_active=False,
    )


def _peer(service: Service) -> PeerSpec:
    return PeerSpec(
        username=service.username,
        public_key=service.public_key,
        address=service.address,
        service_ref=service.service_ref,
    )


def _initialize_traffic_state(session: AsyncSession, service: Service) -> None:
    """Start at zero for a newly provisioned peer, before its first poll."""
    session.add(ServiceTrafficState(
        service_id=service.id,
        baseline_rx=0,
        baseline_tx=0,
        last_rx=0,
        last_tx=0,
        last_sync_at=utcnow(),
    ))


async def _rollback_and_revoke(session: AsyncSession, provisioner: Provisioner, peer: PeerSpec | None, provisioned: bool) -> None:
    await session.rollback()
    if provisioned and peer is not None:
        try:
            await asyncio.to_thread(provisioner.revoke, peer)
        except Exception as exc:  # noqa: BLE001 - preserve the original purchase error
            # The original error is more useful to the caller. The order remains
            # pending/failed and can be reviewed by an administrator.
            logger.warning("Could not revoke peer after rollback (%s)", type(exc).__name__)


async def _existing_order(session: AsyncSession, key: str | None) -> Order | None:
    if not key:
        return None
    if len(key) > 128:
        raise BusinessError("Order idempotency key is too long.")
    return await session.scalar(select(Order).where(Order.idempotency_key == key))


async def _reserve_coupon(
    session: AsyncSession, code: str | None, original_amount: int
) -> tuple[Coupon | None, int, int]:
    if not code or not code.strip():
        return None, original_amount, 0
    coupon = await session.scalar(
        select(Coupon).where(Coupon.code == code.strip().upper())
    )
    if coupon is None or not coupon.is_active:
        raise BusinessError("Invalid or inactive coupon code.")
    if coupon.expires_at is not None and _as_utc(coupon.expires_at) <= utcnow():
        raise BusinessError("This coupon has expired.")
    if original_amount < (coupon.min_amount_toman or 0):
        raise BusinessError("The order does not meet the coupon minimum amount.")
    percent = float(coupon.percent or 0)
    fixed = int(coupon.fixed_toman or 0)
    if not 0 <= percent <= 100 or fixed < 0:
        raise BusinessError("Coupon configuration is invalid.")
    discount = int(original_amount * percent / 100) if percent else fixed
    discount = min(max(0, discount), original_amount)
    conditions = [Coupon.id == coupon.id, Coupon.is_active.is_(True)]
    if coupon.max_uses > 0:
        conditions.append(Coupon.used + Coupon.reserved_uses < Coupon.max_uses)
    # Reserving at order creation prevents two pending card orders from
    # consuming the same last use.  Rejection releases the reservation.
    result = await session.execute(
        update(Coupon)
        .where(*conditions)
        .values(reserved_uses=Coupon.reserved_uses + 1)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        raise BusinessError("This coupon has reached its usage limit.")
    await session.refresh(coupon)
    return coupon, original_amount - discount, discount


async def _new_product_order(
    session: AsyncSession,
    user: User,
    product: Product,
    *,
    kind: str,
    payment_method: str,
    coupon_code: str | None = None,
    idempotency_key: str | None = None,
    status: str = "pending",
) -> Order:
    original = int(product.price_toman)
    coupon, amount, discount = await _reserve_coupon(
        session, coupon_code, original
    )
    referrer_id = await get_referrer_id(session, user.telegram_id)
    rates = await referral_rates(session)
    reward_percent = float(rates["reward_percent"]) if referrer_id else 0.0
    discount_percent = float(rates["discount_percent"]) if referrer_id else 0.0
    referral_discount = min(
        int(amount * discount_percent / 100), amount
    ) if discount_percent else 0
    snapshot = {
        "original_price": original,
        "discount": discount,
        "coupon_code": coupon.code if coupon else None,
        "referrer_id": referrer_id,
        "referral_reward_percent": reward_percent,
        "referral_discount_percent": discount_percent,
        "referral_discount_amount": referral_discount,
        "is_renewal": kind == "renewal",
    }
    order = Order(
        order_ref=new_reference("ORD" if kind == "purchase" else "REN"),
        user_id=user.telegram_id,
        product_id=product.id,
        original_amount_toman=original,
        discount_amount_toman=discount,
        coupon_id=coupon.id if coupon else None,
        referrer_id=referrer_id,
        commission_snapshot=snapshot,
        idempotency_key=idempotency_key,
        wallet_used_amount_toman=0,
        kind=kind,
        payment_method=payment_method,
        amount_toman=amount,
        status=status,
    )
    session.add(order)
    await session.flush()
    if referrer_id and reward_percent > 0 and amount > 0:
        session.add(Commission(
            order_id=order.id,
            beneficiary_user_id=referrer_id,
            type="referrer",
            rate=reward_percent,
            amount_toman=int(amount * reward_percent / 100),
            status="pending",
        ))
    await session.flush()
    return order


async def _finalize_coupon(session: AsyncSession, order: Order) -> None:
    if order.coupon_id is None:
        return
    result = await session.execute(
        update(Coupon)
        .where(Coupon.id == order.coupon_id, Coupon.reserved_uses > 0)
        .values(
            reserved_uses=Coupon.reserved_uses - 1,
            used=Coupon.used + 1,
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        raise BusinessError("Coupon reservation is invalid; order was not paid.")
    coupon = await session.get(Coupon, order.coupon_id)
    if coupon is not None:
        await session.refresh(coupon)


async def _release_coupon(session: AsyncSession, order: Order) -> None:
    if order.coupon_id is None:
        return
    result = await session.execute(
        update(Coupon)
        .where(Coupon.id == order.coupon_id, Coupon.reserved_uses > 0)
        .values(reserved_uses=Coupon.reserved_uses - 1)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount == 1:
        coupon = await session.get(Coupon, order.coupon_id)
        if coupon is not None:
            await session.refresh(coupon)


async def _settle_rewards(session: AsyncSession, order: Order) -> None:
    """Credit buyer cashback and pay snapshotted referral commissions once."""
    snapshot = order.commission_snapshot or {}
    discount = int(snapshot.get("referral_discount_amount") or 0)
    if discount > 0:
        await change_wallet(
            session,
            order.user_id,
            discount,
            kind="referral_discount",
            ref_type="referral",
            ref_id=order.id,
            order_id=order.id,
            note="Referral wallet cashback after successful payment",
            idempotency_key=f"referral_discount:{order.id}:{order.user_id}",
        )
    result = await session.execute(
        select(Commission).where(
            Commission.order_id == order.id,
            Commission.status == "pending",
        )
    )
    for commission in result.scalars():
        if commission.amount_toman <= 0:
            commission.status = "paid"
            commission.paid_at = utcnow()
            continue
        entry = await change_wallet(
            session,
            commission.beneficiary_user_id,
            commission.amount_toman,
            kind="referral_commission",
            ref_type="commission",
            ref_id=order.id,
            order_id=order.id,
            note="Referral commission from a paid order",
            idempotency_key=f"commission:{commission.id}",
        )
        commission.status = "paid"
        commission.paid_at = utcnow()
        commission.wallet_transaction_id = entry.id
    await session.flush()


async def create_coupon(
    session: AsyncSession,
    admin_id: int,
    code: str,
    *,
    percent: float = 0,
    fixed_toman: int = 0,
    max_uses: int = 0,
    min_amount_toman: int = 0,
    expires_at: datetime | None = None,
) -> Coupon:
    code = code.strip().upper()
    if not 3 <= len(code) <= 40 or not code.replace("-", "").replace("_", "").isalnum():
        raise BusinessError("Coupon code must contain 3 to 40 letters, numbers, - or _.")
    percent = float(percent)
    fixed_toman = int(fixed_toman)
    max_uses = int(max_uses)
    min_amount_toman = int(min_amount_toman)
    if not 0 <= percent <= 100 or fixed_toman < 0:
        raise BusinessError("Coupon percent/fixed amount is invalid.")
    if percent and fixed_toman:
        raise BusinessError("Choose either percent or fixed discount, not both.")
    if max_uses < 0 or min_amount_toman < 0:
        raise BusinessError("Coupon limits cannot be negative.")
    if expires_at is not None and _as_utc(expires_at) <= utcnow():
        raise BusinessError("Coupon expiry must be in the future.")
    coupon = Coupon(
        code=code,
        percent=percent,
        fixed_toman=fixed_toman,
        max_uses=max_uses,
        min_amount_toman=min_amount_toman,
        expires_at=expires_at,
        is_active=True,
    )
    try:
        session.add(coupon)
        await session.flush()
        session.add(AuditLog(
            admin_id=admin_id,
            action="create_coupon",
            target=str(coupon.id),
            details=f"code={code}; percent={percent}; fixed={fixed_toman}",
        ))
        await session.commit()
        return coupon
    except Exception:
        await session.rollback()
        raise


async def create_card_order(
    session: AsyncSession,
    user_id: int,
    product_id: int,
    coupon_code: str | None = None,
    idempotency_key: str | None = None,
) -> Order:
    existing = await _existing_order(session, idempotency_key)
    if existing is not None:
        if existing.user_id != user_id:
            raise BusinessError("Order idempotency key belongs to another user.")
        if (
            existing.kind != "purchase"
            or existing.payment_method != "card"
            or existing.product_id != product_id
        ):
            raise BusinessError("Order idempotency key does not match this request.")
        return existing
    user = _validate_user(await session.get(User, user_id))
    product = _validate_product(await session.get(Product, product_id))
    try:
        order = await _new_product_order(
            session,
            user,
            product,
            kind="purchase",
            payment_method="card",
            coupon_code=coupon_code,
            idempotency_key=idempotency_key,
        )
        await session.commit()
        return order
    except IntegrityError:
        await session.rollback()
        if idempotency_key:
            existing = await _existing_order(session, idempotency_key)
            if (
                existing is not None
                and existing.user_id == user_id
                and existing.kind == "purchase"
                and existing.payment_method == "card"
                and existing.product_id == product_id
            ):
                return existing
        raise
    except Exception:
        await session.rollback()
        raise


async def create_topup_order(
    session: AsyncSession,
    user_id: int,
    amount_toman: int,
    idempotency_key: str | None = None,
) -> Order:
    existing = await _existing_order(session, idempotency_key)
    if existing is not None:
        if existing.user_id != user_id:
            raise BusinessError("Order idempotency key belongs to another user.")
        if existing.kind != "topup":
            raise BusinessError("Order idempotency key does not match this request.")
        return existing
    user = _validate_user(await session.get(User, user_id))
    if amount_toman <= 0:
        raise BusinessError("Amount must be positive.")
    order = Order(
        order_ref=new_reference("TOP"),
        user_id=user.telegram_id,
        product_id=None,
        original_amount_toman=amount_toman,
        discount_amount_toman=0,
        commission_snapshot={},
        idempotency_key=idempotency_key,
        wallet_used_amount_toman=0,
        kind="topup",
        payment_method="card",
        amount_toman=amount_toman,
        status="pending",
    )
    try:
        session.add(order)
        await session.commit()
        return order
    except IntegrityError:
        await session.rollback()
        if idempotency_key:
            existing = await _existing_order(session, idempotency_key)
            if (
                existing is not None
                and existing.user_id == user_id
                and existing.kind == "topup"
            ):
                return existing
        raise
    except Exception:
        await session.rollback()
        raise


async def wallet_purchase(
    session: AsyncSession,
    user_id: int,
    product_id: int,
    provisioner: Provisioner | None = None,
    coupon_code: str | None = None,
    idempotency_key: str | None = None,
) -> Service:
    existing = await _existing_order(session, idempotency_key)
    if existing is not None:
        if existing.user_id != user_id:
            raise BusinessError("Order idempotency key belongs to another user.")
        if (
            existing.kind != "purchase"
            or existing.payment_method != "wallet"
            or existing.product_id != product_id
            or existing.status != "paid"
        ):
            raise BusinessError("Wallet order idempotency key does not match this request.")
        service = await session.scalar(
            select(Service).where(Service.order_id == existing.id)
        )
        if service is not None:
            return service
        raise BusinessError("The idempotent order has no provisioned service.")
    user = _validate_user(await session.get(User, user_id))
    product = _validate_product(await session.get(Product, product_id))
    if provisioner is None:
        provisioner = await get_provisioner_for_product(session, product)
    peer: PeerSpec | None = None
    provisioned = False
    try:
        await ensure_opening_balance(session, user)
        order = await _new_product_order(
            session,
            user,
            product,
            kind="purchase",
            payment_method="wallet",
            coupon_code=coupon_code,
            idempotency_key=idempotency_key,
        )
        if order.amount_toman > 0:
            await change_wallet(
                session,
                user_id,
                -order.amount_toman,
                kind="wallet_purchase",
                ref_type="order",
                ref_id=order.order_ref,
                order_id=order.id,
                note=order.order_ref,
                idempotency_key=f"wallet_purchase:{order.id}",
            )
        service = await _new_service(session, user, product, order)
        session.add(service)
        await session.flush()
        _initialize_traffic_state(session, service)
        peer = _peer(service)
        await asyncio.to_thread(provisioner.provision, peer)
        provisioned = True
        order.status = "paid"
        order.paid_at = utcnow()
        service.is_active = True
        await _finalize_coupon(session, order)
        await _settle_rewards(session, order)
        await session.commit()
        return service
    except IntegrityError:
        await _rollback_and_revoke(session, provisioner, peer, provisioned)
        if idempotency_key:
            existing = await _existing_order(session, idempotency_key)
            if (
                existing is not None
                and existing.user_id == user_id
                and existing.kind == "purchase"
                and existing.payment_method == "wallet"
                and existing.product_id == product_id
                and existing.status == "paid"
            ):
                service = await session.scalar(
                    select(Service).where(Service.order_id == existing.id)
                )
                if service is not None:
                    return service
        raise
    except Exception:
        await _rollback_and_revoke(session, provisioner, peer, provisioned)
        raise


async def approve_order(
    session: AsyncSession,
    order_id: int,
    admin_id: int,
    provisioner: Provisioner | None = None,
) -> Order:
    # Claim the order atomically so two admin callbacks cannot credit or
    # provision the same order twice.
    claim = await session.execute(
        update(Order)
        .where(Order.id == order_id, Order.status == "pending")
        .values(status="processing")
        .execution_options(synchronize_session=False)
    )
    if claim.rowcount != 1:
        await session.rollback()
        raise BusinessError("Order is not pending.")
    order = await session.get(Order, order_id)
    if order is None:
        await session.rollback()
        raise BusinessError("Order not found.")
    await session.refresh(order)
    peer: PeerSpec | None = None
    provisioned = False
    try:
        user = _validate_user(await session.get(User, order.user_id))
        await ensure_opening_balance(session, user)
        if order.kind == "topup":
            await change_wallet(
                session,
                user.telegram_id,
                order.amount_toman,
                kind="topup",
                ref_type="order",
                ref_id=order.order_ref,
                order_id=order.id,
                created_by=admin_id,
                note="Approved by administrator",
                idempotency_key=f"topup:{order.id}",
            )
        elif order.kind == "purchase":
            product = _validate_product(await session.get(Product, order.product_id))
            if provisioner is None:
                provisioner = await get_provisioner_for_product(session, product)
            service = await _new_service(session, user, product, order)
            session.add(service)
            await session.flush()
            _initialize_traffic_state(session, service)
            peer = _peer(service)
            await asyncio.to_thread(provisioner.provision, peer)
            provisioned = True
            service.is_active = True
            # This legacy projection records the card portion; wallet deductions
            # already have their own immutable WalletTransaction entries.
            session.add(Transaction(
                user_id=user.telegram_id,
                order_id=order.id,
                kind="card_purchase",
                amount_toman=order.card_amount_toman,
                status="paid",
                note="Card payment approved by administrator",
            ))
        else:
            raise BusinessError("Unsupported order type.")

        order.status = "paid"
        order.paid_at = utcnow()
        await _finalize_coupon(session, order)
        await _settle_rewards(session, order)
        session.add(AuditLog(
            admin_id=admin_id,
            action="approve_order",
            target=str(order.id),
            details=order.order_ref,
        ))
        await session.commit()
        return order
    except Exception:
        await _rollback_and_revoke(session, provisioner, peer, provisioned)
        raise


async def reject_order(session: AsyncSession, order_id: int, admin_id: int, note: str | None = None) -> Order:
    claim = await session.execute(
        update(Order)
        .where(Order.id == order_id, Order.status == "pending")
        .values(status="processing")
        .execution_options(synchronize_session=False)
    )
    if claim.rowcount != 1:
        await session.rollback()
        raise BusinessError("Order is not pending.")
    try:
        order = await session.get(Order, order_id)
        await session.refresh(order)
        if (order.wallet_used_amount_toman or 0) > 0:
            await change_wallet(
                session,
                order.user_id,
                order.wallet_used_amount_toman,
                kind="wallet_refund",
                ref_type="refund",
                ref_id=order.id,
                order_id=order.id,
                created_by=admin_id,
                note="Wallet deduction refunded after receipt rejection",
                idempotency_key=f"wallet_refund:{order.id}",
            )
        await _release_coupon(session, order)
        await session.execute(
            update(Commission)
            .where(Commission.order_id == order.id, Commission.status == "pending")
            .values(status="canceled")
        )
        order.status = "rejected"
        order.admin_note = note
        session.add(AuditLog(
            admin_id=admin_id,
            action="reject_order",
            target=str(order.id),
            details=note,
        ))
        await session.commit()
        return order
    except Exception:
        await session.rollback()
        raise


async def apply_wallet_deduction(
    session: AsyncSession, order_id: int, amount: int, user_id: int | None = None
) -> Order:
    """Optionally pay part of a pending card order from the buyer's wallet."""
    order = await session.get(Order, order_id)
    if order is None or order.status != "pending" or order.payment_method != "card":
        raise BusinessError("Order is not pending for card payment.")
    if user_id is not None and order.user_id != user_id:
        raise BusinessError("You do not own this order.")
    if order.kind != "purchase":
        raise BusinessError("Wallet deduction is only available for product orders.")
    if (order.wallet_used_amount_toman or 0) > 0:
        raise BusinessError("Wallet deduction has already been applied to this order.")
    amount = int(amount)
    if amount <= 0 or amount > order.card_amount_toman:
        raise BusinessError("Wallet deduction amount is invalid.")
    key = f"wallet_order_payment:{order.id}"
    existing = await session.scalar(
        select(WalletTransaction).where(WalletTransaction.idempotency_key == key)
    )
    if existing is not None:
        return order
    try:
        await change_wallet(
            session,
            order.user_id,
            -amount,
            kind="wallet_order_payment",
            ref_type="order",
            ref_id=order.order_ref,
            order_id=order.id,
            note="Partial wallet payment for card order",
            idempotency_key=key,
        )
        order.wallet_used_amount_toman = amount
        snapshot = dict(order.commission_snapshot or {})
        snapshot["wallet_used_amount"] = amount
        order.commission_snapshot = snapshot
        await session.commit()
        return order
    except Exception:
        await session.rollback()
        raise


async def _reset_traffic_accounting(
    session: AsyncSession,
    service: Service,
    provisioner: Provisioner | None,
) -> None:
    """Start a fresh quota epoch after a paid renewal.

    If the provisioner can read counters, snapshot them immediately. Otherwise
    the next controller poll establishes the baseline. In either case old
    cumulative counters are never added to the new quota.
    """
    service.traffic_used_bytes = 0
    state = await session.get(ServiceTrafficState, service.id)
    if state is not None:
        await session.delete(state)
        # Flush the deletion before inserting a new row with the same primary
        # key when a fresh counter snapshot is available below.
        await session.flush()
    if provisioner is None or not hasattr(provisioner, "read_peer_stats"):
        return
    try:
        stats = await asyncio.to_thread(provisioner.read_peer_stats, _peer(service))
    except Exception as exc:  # noqa: BLE001 - renewal must not be lost due to stats
        logger.warning("Could not snapshot counters during renewal (%s)", type(exc).__name__)
        return
    session.add(ServiceTrafficState(
        service_id=service.id,
        baseline_rx=stats.rx,
        baseline_tx=stats.tx,
        last_rx=stats.rx,
        last_tx=stats.tx,
        last_sync_at=utcnow(),
    ))


async def renew_service(
    session: AsyncSession,
    user_id: int,
    service_ref: str,
    provisioner: Provisioner | None = None,
    coupon_code: str | None = None,
    idempotency_key: str | None = None,
) -> Service:
    user = _validate_user(await session.get(User, user_id))
    result = await session.execute(
        select(Service).where(Service.service_ref == service_ref, Service.user_id == user_id)
    )
    service = result.scalar_one_or_none()
    if service is None:
        raise BusinessError("Service not found.")
    service_id = service.id
    service_order_id = service.order_id
    existing = await _existing_order(session, idempotency_key)
    if existing is not None:
        if (
            existing.user_id != user_id
            or existing.kind != "renewal"
            or existing.payment_method != "wallet"
            or existing.status != "paid"
            or existing.id != service_order_id
        ):
            raise BusinessError("Renewal idempotency key is invalid.")
        return service
    product = _validate_product(await session.get(Product, service.product_id))
    if provisioner is None:
        # Renewal must use the server captured when this service was created,
        # not the product's current server assignment.
        provisioner = await get_provisioner_for_service(session, service)
    if not service.is_active and provisioner is None:
        raise BusinessError("A provisioner is required to restore an inactive service.")
    peer = _peer(service)
    provisioned = False
    try:
        await ensure_opening_balance(session, user)
        order = await _new_product_order(
            session,
            user,
            product,
            kind="renewal",
            payment_method="wallet",
            coupon_code=coupon_code,
            idempotency_key=idempotency_key,
            status="pending",
        )
        if order.amount_toman > 0:
            await change_wallet(
                session,
                user_id,
                -order.amount_toman,
                kind="renewal",
                ref_type="order",
                ref_id=order.order_ref,
                order_id=order.id,
                note=service.service_ref,
                idempotency_key=f"renewal:{order.id}",
            )
        if not service.is_active:
            # Quota/expiry enforcement removes the peer. Recreate it before
            # marking the renewed service active again.
            await asyncio.to_thread(provisioner.provision, peer)
            provisioned = True
        service.is_active = True
        start = max(_as_utc(service.expires_at), utcnow())
        service.expires_at = start + timedelta(days=product.days)
        await _reset_traffic_accounting(session, service, provisioner)
        order.status = "paid"
        order.paid_at = utcnow()
        await _finalize_coupon(session, order)
        await _settle_rewards(session, order)
        await session.commit()
        return service
    except IntegrityError:
        await _rollback_and_revoke(session, provisioner, peer, provisioned)
        if idempotency_key:
            existing = await _existing_order(session, idempotency_key)
            if (
                existing is not None
                and existing.user_id == user_id
                and existing.kind == "renewal"
                and existing.payment_method == "wallet"
                and existing.status == "paid"
                and existing.id == service_order_id
            ):
                restored = await session.get(Service, service_id)
                if restored is not None:
                    return restored
        raise
    except Exception:
        await _rollback_and_revoke(session, provisioner, peer, provisioned)
        raise


async def adjust_wallet(
    session: AsyncSession,
    admin_id: int,
    user_id: int,
    amount: int,
    reason: str,
    idempotency_key: str | None = None,
) -> User:
    if amount == 0 or not reason.strip():
        raise BusinessError("Amount and reason are required.")
    user = await session.get(User, user_id)
    if user is None:
        raise BusinessError("User not found.")
    await ensure_opening_balance(session, user)
    if idempotency_key:
        existing = await session.scalar(
            select(WalletTransaction).where(
                WalletTransaction.idempotency_key == idempotency_key
            )
        )
        if existing is not None:
            if existing.user_id != user_id or existing.kind != "admin_adjustment":
                raise BusinessError("Wallet adjustment idempotency key is invalid.")
            return user
    try:
        entry = await change_wallet(
            session,
            user_id,
            amount,
            kind="admin_adjustment",
            ref_type="adjustment",
            ref_id=user_id,
            created_by=admin_id,
            note=reason,
            idempotency_key=idempotency_key,
        )
        session.add(AuditLog(
            admin_id=admin_id,
            action="adjust_wallet",
            target=str(user_id),
            details=(
                f"from={entry.balance_after - amount}; to={entry.balance_after}; "
                f"amount={amount}; reason={reason}"
            ),
        ))
        await session.commit()
        return user
    except Exception:
        await session.rollback()
        raise


async def set_user_blocked(session: AsyncSession, admin_id: int, user_id: int, blocked: bool) -> User:
    user = await session.get(User, user_id)
    if user is None:
        raise BusinessError("User not found.")
    user.is_blocked = blocked
    session.add(AuditLog(
        admin_id=admin_id,
        action="block_user" if blocked else "unblock_user",
        target=str(user_id),
    ))
    await session.commit()
    return user


async def create_ticket(
    session: AsyncSession,
    user_id: int,
    subject: str,
    body: str,
) -> Ticket:
    user = _validate_user(await session.get(User, user_id))
    subject = subject.strip()
    body = body.strip()
    if not subject or not body:
        raise BusinessError("Subject and message are required.")
    if len(subject) > 255:
        raise BusinessError("Subject is too long.")
    ticket = Ticket(
        ticket_ref=new_reference("TCK"),
        user_id=user.telegram_id,
        subject=subject,
        status="open",
    )
    session.add(ticket)
    await session.flush()
    session.add(TicketMessage(
        ticket_id=ticket.id,
        sender_id=user.telegram_id,
        body=body,
        is_admin=False,
    ))
    await session.commit()
    return ticket


async def reply_ticket(
    session: AsyncSession,
    ticket_id: int,
    sender_id: int,
    body: str,
    is_admin: bool,
) -> Ticket:
    ticket = await session.get(Ticket, ticket_id)
    if ticket is None:
        raise BusinessError("Ticket not found.")
    body = body.strip()
    if not body:
        raise BusinessError("Message is required.")
    if not is_admin:
        _validate_user(await session.get(User, sender_id))
        if ticket.user_id != sender_id:
            raise BusinessError("You do not own this ticket.")
        if ticket.status == "closed":
            raise BusinessError("This ticket is closed.")
    ticket.status = "answered" if is_admin else "open"
    ticket.updated_at = utcnow()
    session.add(TicketMessage(
        ticket_id=ticket.id,
        sender_id=sender_id,
        body=body,
        is_admin=is_admin,
    ))
    if is_admin:
        session.add(AuditLog(
            admin_id=sender_id,
            action="reply_ticket",
            target=ticket.ticket_ref,
        ))
    await session.commit()
    return ticket


async def close_ticket(session: AsyncSession, ticket_id: int, admin_id: int) -> Ticket:
    ticket = await session.get(Ticket, ticket_id)
    if ticket is None:
        raise BusinessError("Ticket not found.")
    ticket.status = "closed"
    ticket.updated_at = utcnow()
    session.add(AuditLog(
        admin_id=admin_id,
        action="close_ticket",
        target=ticket.ticket_ref,
    ))
    await session.commit()
    return ticket

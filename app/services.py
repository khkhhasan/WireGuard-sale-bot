import asyncio
import base64
import binascii
import ipaddress
import logging
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .compat import UTC
from .models import (
    AuditLog,
    MikroTikServer,
    Order,
    Product,
    Service,
    ServiceTrafficState,
    Ticket,
    TicketMessage,
    Transaction,
    User,
    utcnow,
)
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


class BusinessError(RuntimeError):
    pass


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


async def create_card_order(session: AsyncSession, user_id: int, product_id: int) -> Order:
    user = _validate_user(await session.get(User, user_id))
    product = _validate_product(await session.get(Product, product_id))
    order = Order(
        order_ref=new_reference("ORD"),
        user_id=user.telegram_id,
        product_id=product.id,
        kind="purchase",
        payment_method="card",
        amount_toman=product.price_toman,
        status="pending",
    )
    session.add(order)
    await session.commit()
    return order


async def create_topup_order(session: AsyncSession, user_id: int, amount_toman: int) -> Order:
    user = _validate_user(await session.get(User, user_id))
    if amount_toman <= 0:
        raise BusinessError("Amount must be positive.")
    order = Order(
        order_ref=new_reference("TOP"),
        user_id=user.telegram_id,
        product_id=None,
        kind="topup",
        payment_method="card",
        amount_toman=amount_toman,
        status="pending",
    )
    session.add(order)
    await session.commit()
    return order


async def wallet_purchase(
    session: AsyncSession,
    user_id: int,
    product_id: int,
    provisioner: Provisioner | None = None,
) -> Service:
    user = _validate_user(await session.get(User, user_id))
    product = _validate_product(await session.get(Product, product_id))
    if provisioner is None:
        provisioner = await get_provisioner_for_product(session, product)
    peer: PeerSpec | None = None
    provisioned = False
    try:
        # Atomically reserve the funds so concurrent purchases cannot spend
        # the same wallet balance twice.
        debit = await session.execute(
            update(User)
            .where(
                User.telegram_id == user_id,
                User.is_blocked.is_(False),
                User.wallet_balance >= product.price_toman,
            )
            .values(wallet_balance=User.wallet_balance - product.price_toman)
            .execution_options(synchronize_session=False)
        )
        if debit.rowcount != 1:
            raise BusinessError("Insufficient wallet balance.")
        await session.refresh(user)

        order = Order(
            order_ref=new_reference("ORD"),
            user_id=user.telegram_id,
            product_id=product.id,
            kind="purchase",
            payment_method="wallet",
            amount_toman=product.price_toman,
            status="pending",
        )
        session.add(order)
        await session.flush()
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
        session.add(Transaction(
            user_id=user.telegram_id,
            order_id=order.id,
            kind="wallet_purchase",
            amount_toman=-product.price_toman,
            status="paid",
            note=order.order_ref,
        ))
        await session.commit()
        return service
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
        if order.kind == "topup":
            await session.execute(
                update(User)
                .where(User.telegram_id == user.telegram_id)
                .values(wallet_balance=User.wallet_balance + order.amount_toman)
                .execution_options(synchronize_session=False)
            )
            await session.refresh(user)
            session.add(Transaction(
                user_id=user.telegram_id,
                order_id=order.id,
                kind="topup",
                amount_toman=order.amount_toman,
                status="paid",
                note="Approved by administrator",
            ))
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
            session.add(Transaction(
                user_id=user.telegram_id,
                order_id=order.id,
                kind="card_purchase",
                amount_toman=order.amount_toman,
                status="paid",
                note="Card payment approved by administrator",
            ))
        else:
            raise BusinessError("Unsupported order type.")

        order.status = "paid"
        order.paid_at = utcnow()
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
) -> Service:
    user = _validate_user(await session.get(User, user_id))
    result = await session.execute(
        select(Service).where(Service.service_ref == service_ref, Service.user_id == user_id)
    )
    service = result.scalar_one_or_none()
    if service is None:
        raise BusinessError("Service not found.")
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
        debit = await session.execute(
            update(User)
            .where(
                User.telegram_id == user_id,
                User.is_blocked.is_(False),
                User.wallet_balance >= product.price_toman,
            )
            .values(wallet_balance=User.wallet_balance - product.price_toman)
            .execution_options(synchronize_session=False)
        )
        if debit.rowcount != 1:
            raise BusinessError("Insufficient wallet balance.")
        await session.refresh(user)
        order = Order(
            order_ref=new_reference("REN"),
            user_id=user.telegram_id,
            product_id=product.id,
            kind="renewal",
            payment_method="wallet",
            amount_toman=product.price_toman,
            status="paid",
            paid_at=utcnow(),
        )
        session.add(order)
        await session.flush()
        if not service.is_active:
            # Quota/expiry enforcement removes the peer. Recreate it before
            # marking the renewed service active again.
            await asyncio.to_thread(provisioner.provision, peer)
            provisioned = True
        service.is_active = True
        start = max(_as_utc(service.expires_at), utcnow())
        service.expires_at = start + timedelta(days=product.days)
        await _reset_traffic_accounting(session, service, provisioner)
        session.add(Transaction(
            user_id=user.telegram_id,
            order_id=order.id,
            kind="renewal",
            amount_toman=-product.price_toman,
            status="paid",
            note=service.service_ref,
        ))
        await session.commit()
        return service
    except Exception:
        await _rollback_and_revoke(session, provisioner, peer, provisioned)
        raise


async def adjust_wallet(session: AsyncSession, admin_id: int, user_id: int, amount: int, reason: str) -> User:
    if amount == 0 or not reason.strip():
        raise BusinessError("Amount and reason are required.")
    user = await session.get(User, user_id)
    if user is None:
        raise BusinessError("User not found.")
    if user.wallet_balance + amount < 0:
        raise BusinessError("Resulting balance cannot be negative.")
    user.wallet_balance += amount
    session.add(Transaction(
        user_id=user_id,
        kind="admin_adjustment",
        amount_toman=amount,
        status="paid",
        note=reason,
    ))
    session.add(AuditLog(
        admin_id=admin_id,
        action="adjust_wallet",
        target=str(user_id),
        details=f"amount={amount}; reason={reason}",
    ))
    await session.commit()
    return user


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

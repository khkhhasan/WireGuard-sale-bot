import asyncio
import ipaddress
import logging
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .compat import UTC
from .models import AuditLog, Order, Product, Service, Transaction, User, utcnow
from .runtime import get_runtime_settings
from .security import (
    encrypt_private_key,
    generate_wireguard_keypair,
    new_reference,
    new_username,
)
from .wireguard import PeerSpec, Provisioner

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


async def _allocate_address(session: AsyncSession) -> str:
    """Allocate a unique client address, reserving the first host as gateway."""
    runtime_settings = await get_runtime_settings(session)
    network = ipaddress.ip_network(runtime_settings.wireguard_address_pool, strict=False)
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
    address = await _allocate_address(session)
    return Service(
        service_ref=new_reference("SVC"),
        user_id=user.telegram_id,
        product_id=product.id,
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


async def _rollback_and_revoke(session: AsyncSession, provisioner: Provisioner, peer: PeerSpec | None, provisioned: bool) -> None:
    await session.rollback()
    if provisioned and peer is not None:
        try:
            await asyncio.to_thread(provisioner.revoke, peer)
        except Exception as exc:  # noqa: BLE001 - preserve the original purchase error
            # The original error is more useful to the caller. The order remains
            # pending/failed and can be reviewed by an administrator.
            logger.warning("Could not revoke peer after rollback: %s", exc)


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
    provisioner: Provisioner,
) -> Service:
    user = _validate_user(await session.get(User, user_id))
    product = _validate_product(await session.get(Product, product_id))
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
    provisioner: Provisioner,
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
            service = await _new_service(session, user, product, order)
            session.add(service)
            await session.flush()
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


async def renew_service(session: AsyncSession, user_id: int, service_ref: str) -> Service:
    user = _validate_user(await session.get(User, user_id))
    result = await session.execute(
        select(Service).where(Service.service_ref == service_ref, Service.user_id == user_id)
    )
    service = result.scalar_one_or_none()
    if service is None or not service.is_active:
        raise BusinessError("Service not found or inactive.")
    product = _validate_product(await session.get(Product, service.product_id))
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
        start = max(_as_utc(service.expires_at), utcnow())
        service.expires_at = start + timedelta(days=product.days)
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
        await session.rollback()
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

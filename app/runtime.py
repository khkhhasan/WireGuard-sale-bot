"""Database-backed runtime settings editable from the Telegram admin panel."""

from sqlalchemy.ext.asyncio import AsyncSession

from .config import Settings
from .models import MikroTikServer, Product, Service, Setting
from .security import decrypt_secret, encrypt_secret

RUNTIME_FIELDS = (
    "provisioner",
    "wireguard_interface",
    "wireguard_address_pool",
    "wireguard_dns",
    "mikrotik_host",
    "mikrotik_port",
    "mikrotik_ssl_port",
    "mikrotik_server_id",
    "mikrotik_username",
    "mikrotik_password",
    "mikrotik_wireguard_interface",
    "mikrotik_use_ssl",
    "mikrotik_ssl_verify",
    "default_product_price",
    "wireguard_endpoint",
    "wireguard_server_public_key",
    "bank_card_number",
    "bank_account_name",
    "bank_description",
    "referral_enabled",
    "referral_reward_percent",
    "referral_discount_percent",
    "reminder_enabled",
    "reminder_days",
    "backup_enabled",
    "backup_time",
    "backup_directory",
    "backup_channel_id",
    "backup_retention",
)

BOOLEAN_RUNTIME_FIELDS = frozenset({
    "referral_enabled", "reminder_enabled", "backup_enabled",
})

SENSITIVE_FIELDS = frozenset({"mikrotik_password", "bank_card_number"})

# The provisioner and SSL switch have dedicated Telegram buttons. Other
# fields use the generic setting editor.
EDITABLE_RUNTIME_FIELDS = frozenset(
    {
        "wireguard_interface",
        "wireguard_address_pool",
        "wireguard_dns",
        "mikrotik_host",
        "mikrotik_port",
        "mikrotik_ssl_port",
        "mikrotik_username",
        "mikrotik_password",
        "mikrotik_wireguard_interface",
        "default_product_price",
        "wireguard_endpoint",
        "wireguard_server_public_key",
        "bank_card_number",
        "bank_account_name",
        "bank_description",
        "referral_enabled",
        "referral_reward_percent",
        "referral_discount_percent",
        "reminder_enabled",
        "reminder_days",
        "backup_enabled",
        "backup_time",
        "backup_directory",
        "backup_channel_id",
        "backup_retention",
    }
)


def encrypt_setting_value(key: str, value: str) -> str:
    if key in SENSITIVE_FIELDS and value:
        return encrypt_secret(value)
    return value


def decrypt_setting_value(key: str, value: str) -> str:
    # Values written by older versions may be plaintext. New sensitive values
    # are Fernet tokens and are decrypted before being returned to the app.
    if key in SENSITIVE_FIELDS and value.startswith("gAAAA"):
        return decrypt_secret(value)
    return value


async def get_runtime_settings(session: AsyncSession) -> Settings:
    overrides: dict[str, str] = {}
    for field in RUNTIME_FIELDS:
        row = await session.get(Setting, field)
        if row is not None:
            value = decrypt_setting_value(field, row.value)
            # Empty optional numeric settings mean "not set", rather than
            # being passed to Pydantic as invalid integers.
            if field in {
                "default_product_price", "mikrotik_server_id",
                "referral_reward_percent", "referral_discount_percent",
                "referral_enabled", "reminder_enabled", "reminder_days",
                "backup_enabled", "backup_time", "backup_directory",
                "backup_channel_id", "backup_retention",
            } and value == "":
                continue
            overrides[field] = value
    # Init values take precedence over .env; unset fields keep their environment
    # defaults. bot_token, admin IDs, database URL and APP_SECRET_KEY are never
    # editable through this runtime settings mechanism.
    return Settings(**overrides)


async def set_runtime_setting(session: AsyncSession, key: str, value: str) -> Setting:
    if key not in RUNTIME_FIELDS and key != "maintenance":
        raise ValueError("این تنظیم قابل ویرایش نیست.")
    if key in BOOLEAN_RUNTIME_FIELDS and value:
        normalized = value.lower()
        if normalized not in {"true", "false", "1", "0", "yes", "no", "on", "off"}:
            raise ValueError("مقدار بولین معتبر نیست.")
        value = "true" if normalized in {"true", "1", "yes", "on"} else "false"
    row = await session.get(Setting, key)
    stored_value = encrypt_setting_value(key, value)
    if row is None:
        row = Setting(key=key, value=stored_value)
        session.add(row)
    else:
        row.value = stored_value
    return row


async def get_active_mikrotik_server(
    session: AsyncSession, runtime: Settings | None = None
) -> MikroTikServer | None:
    """Return the explicitly selected active server, if one is selected.

    There is deliberately no "first server" fallback: with multiple routers,
    silently choosing one could provision a peer on the wrong RouterOS. The
    server manager sets ``mikrotik_server_id`` when an administrator selects a
    server. Legacy installations have no selected ID and retain their old
    global-settings behavior.
    """
    runtime = runtime or await get_runtime_settings(session)
    if runtime.mikrotik_server_id is None:
        return None
    server = await session.get(MikroTikServer, runtime.mikrotik_server_id)
    if server is None or not server.is_active:
        raise ValueError("The selected MikroTik server is missing or inactive.")
    return server


async def get_provisioner_for_server_id(
    session: AsyncSession, server_id: int, *, require_active: bool = False
):
    server = await session.get(MikroTikServer, server_id)
    if server is None:
        raise ValueError("MikroTik server not found.")
    if require_active and not server.is_active:
        raise ValueError("MikroTik server is inactive.")
    # Imported lazily to avoid a module cycle.
    from .wireguard import get_mikrotik_server_provisioner

    return get_mikrotik_server_provisioner(server)


async def get_provisioner_for_product(
    session: AsyncSession, product: Product, *, require_active: bool = True
):
    server_id = getattr(product, "mikrotik_server_id", None)
    if server_id is not None:
        return await get_provisioner_for_server_id(
            session, server_id, require_active=require_active
        )
    # Products created before server management keep their legacy behavior.
    from .wireguard import get_provisioner

    return get_provisioner(await get_runtime_settings(session))


async def get_provisioner_for_service(session: AsyncSession, service: Service):
    # Use the snapshot, not the product's current server. Reassigning a product
    # for future purchases must never reroute an existing service.
    server_id = getattr(service, "mikrotik_server_id", None)
    if server_id is not None:
        return await get_provisioner_for_server_id(session, server_id)
    from .wireguard import get_provisioner

    return get_provisioner(await get_runtime_settings(session))


async def get_provisioner_for_session(session: AsyncSession):
    """Compatibility helper for callers that do not have a product/service."""
    from .wireguard import get_mikrotik_server_provisioner, get_provisioner

    runtime = await get_runtime_settings(session)
    server = await get_active_mikrotik_server(session, runtime=runtime)
    if server is not None:
        return get_mikrotik_server_provisioner(server)
    return get_provisioner(runtime)

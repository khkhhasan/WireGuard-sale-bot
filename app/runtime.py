"""Database-backed runtime settings editable from the Telegram admin panel."""

from sqlalchemy.ext.asyncio import AsyncSession

from .config import Settings
from .models import Setting
from .security import decrypt_secret, encrypt_secret

RUNTIME_FIELDS = (
    "provisioner",
    "wireguard_interface",
    "wireguard_address_pool",
    "wireguard_dns",
    "mikrotik_host",
    "mikrotik_port",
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
)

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
        "mikrotik_username",
        "mikrotik_password",
        "mikrotik_wireguard_interface",
        "default_product_price",
        "wireguard_endpoint",
        "wireguard_server_public_key",
        "bank_card_number",
        "bank_account_name",
        "bank_description",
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
            # An empty optional numeric setting means "not set", rather than
            # being passed to Pydantic as an invalid integer.
            if field == "default_product_price" and value == "":
                continue
            overrides[field] = value
    # Init values take precedence over .env; unset fields keep their environment
    # defaults. bot_token, admin IDs, database URL and APP_SECRET_KEY are never
    # editable through this runtime settings mechanism.
    return Settings(**overrides)


async def set_runtime_setting(session: AsyncSession, key: str, value: str) -> Setting:
    if key not in RUNTIME_FIELDS and key != "maintenance":
        raise ValueError("این تنظیم قابل ویرایش نیست.")
    row = await session.get(Setting, key)
    stored_value = encrypt_setting_value(key, value)
    if row is None:
        row = Setting(key=key, value=stored_value)
        session.add(row)
    else:
        row.value = stored_value
    return row


async def get_provisioner_for_session(session: AsyncSession):
    # Imported lazily to avoid a module cycle: wireguard -> models/security,
    # while services -> runtime -> (lazily) wireguard.
    from .wireguard import get_provisioner

    return get_provisioner(await get_runtime_settings(session))

import base64
import hashlib
import os
import secrets
from datetime import datetime

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .compat import UTC
from .config import get_settings


def _fernet() -> Fernet:
    settings = get_settings()
    secret = settings.app_secret_key
    if not secret:
        # A stable local fallback; production deployments should set APP_SECRET_KEY.
        material = ("wireguard-sale-bot:" + settings.bot_token).encode()
        secret = base64.urlsafe_b64encode(hashlib.sha256(material).digest()).decode()
    return Fernet(secret)


def generate_wireguard_keypair() -> tuple[str, str]:
    """Return (public_key, private_key) in WireGuard base64 format."""
    raw = bytearray(os.urandom(32))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    private = X25519PrivateKey.from_private_bytes(bytes(raw))
    private_raw = private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public_raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return (
        base64.b64encode(public_raw).decode(),
        base64.b64encode(private_raw).decode(),
    )


def encrypt_secret(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt_secret(encrypted: str) -> str:
    return _fernet().decrypt(encrypted.encode()).decode()


def encrypt_private_key(private_key: str) -> str:
    return encrypt_secret(private_key)


def decrypt_private_key(encrypted: str) -> str:
    return decrypt_secret(encrypted)


def new_reference(prefix: str) -> str:
    stamp = datetime.now(UTC).strftime("%y%m%d%H%M%S")
    return f"{prefix}-{stamp}-{secrets.token_hex(3).upper()}"


def new_username() -> str:
    return "wg_" + secrets.token_hex(5)

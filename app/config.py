from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables or .env."""

    bot_token: str = ""
    admin_telegram_ids: str = ""
    database_url: str = "sqlite+aiosqlite:///./wireguard_sale.db"
    app_secret_key: str = ""

    # none = purchases are blocked until a real provisioner is configured.
    # local = use the wg command on the bot host.
    # mikrotik = use RouterOS API (RouterOS v7 WireGuard peers).
    provisioner: str = "none"
    wireguard_interface: str = "wg0"
    wireguard_address_pool: str = "10.8.0.0/24"
    wireguard_dns: str = "1.1.1.1"

    mikrotik_host: str = ""
    mikrotik_port: int = 8728
    mikrotik_ssl_port: int = 8729
    mikrotik_server_id: int | None = None
    mikrotik_username: str = ""
    mikrotik_password: str = ""
    mikrotik_wireguard_interface: str = "wireguard1"
    mikrotik_use_ssl: bool = False
    # Certificate and hostname verification stay enabled by default. Disabling
    # them is an explicit, temporary-testing option only.
    mikrotik_ssl_verify: bool = True

    # Automatic product creation defaults. The Telegram product form asks only
    # for duration and traffic; these values fill the remaining required fields.
    default_product_price: int | None = None
    wireguard_endpoint: str = ""
    wireguard_server_public_key: str = ""

    bank_card_number: str = ""
    bank_account_name: str = ""
    bank_description: str = ""

    referral_enabled: bool = True
    referral_reward_percent: float = 5.0
    referral_discount_percent: float = 0.0

    reminder_enabled: bool = True
    reminder_days: int = 3
    backup_enabled: bool = False
    backup_time: str = "03:00"
    backup_directory: str = "backups"
    backup_channel_id: int | None = None
    backup_retention: int = 30

    @field_validator("reminder_days", "backup_retention", mode="before")
    @classmethod
    def scheduler_number_bounds(cls, value, info):
        if value in (None, ""):
            value = 3 if info.field_name == "reminder_days" else 30
        value = int(value)
        maximum = 30 if info.field_name == "reminder_days" else 365
        minimum = 1 if info.field_name == "backup_retention" else 0
        return min(max(value, minimum), maximum)

    @field_validator("backup_time")
    @classmethod
    def backup_time_format(cls, value):
        try:
            hour, minute = map(int, value.split(":"))
            if 0 <= hour <= 23 and 0 <= minute <= 59:
                return f"{hour:02d}:{minute:02d}"
        except (ValueError, AttributeError):
            pass
        raise ValueError("backup_time must use HH:MM (24-hour)")

    @field_validator(
        "default_product_price", "mikrotik_server_id", "backup_channel_id", mode="before"
    )
    @classmethod
    def empty_optional_number_is_unset(cls, value):
        return None if value in (None, "") else value

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def admin_ids(self) -> set[int]:
        result: set[int] = set()
        for value in self.admin_telegram_ids.replace("،", ",").replace("؛", ",").split(","):
            value = value.strip()
            if value:
                try:
                    result.add(int(value))
                except ValueError:
                    continue
        return result


@lru_cache
def get_settings() -> Settings:
    return Settings()

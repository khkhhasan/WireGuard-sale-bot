import io

from cryptography.fernet import Fernet
from dotenv import dotenv_values

import install


def test_installer_env_values_round_trip_special_characters():
    values = {
        "BOT_TOKEN": "123:abc:def",
        "MIKROTIK_PASSWORD": "p @ss#\"\\$ Persian",
        "BANK_DESCRIPTION": "توضیح با فاصله و # و \"کوتیشن\"",
    }
    text = "\n".join(f"{key}={install.env_value(value)}" for key, value in values.items())
    parsed = dotenv_values(stream=io.StringIO(text))
    for key, value in values.items():
        assert parsed[key] == value


def test_installer_accepts_persian_admin_separators():
    assert install.parse_admin_ids("1، 2؛3") == "1,2,3"


def test_installer_only_asks_for_bot_token_and_admin_ids(monkeypatch):
    prompts = []

    def fake_ask(label, default="", **kwargs):
        prompts.append(label)
        return "test-token" if label == "Telegram BOT_TOKEN" else "123"

    monkeypatch.setattr(install, "ask", fake_ask)
    values = install.prompt_basic_configuration({})
    assert len(prompts) == 2
    assert values["BOT_TOKEN"] == "test-token"
    assert values["ADMIN_TELEGRAM_IDS"] == "123"
    assert values["DATABASE_URL"].startswith("sqlite+aiosqlite:")
    assert values["PROVISIONER"] == "none"
    assert values["APP_SECRET_KEY"]


def test_installer_generates_valid_fernet_key_and_network_values():
    key = install.new_fernet_key()
    Fernet(key.encode())
    assert install.parse_fernet_key(key) == key
    assert install.parse_address_pool("10.8.0.0/24") == "10.8.0.0/24"
    assert install.parse_port("8728") == "8728"

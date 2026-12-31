import os

# These are test-only values. The application never stores real credentials in
# the repository; deployments provide them through environment variables.
os.environ.setdefault("BOT_TOKEN", "test-token")
os.environ.setdefault("ADMIN_TELEGRAM_IDS", "1")
os.environ.setdefault("APP_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("WIREGUARD_ADDRESS_POOL", "10.8.0.0/29")
os.environ.setdefault("PROVISIONER", "none")

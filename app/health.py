"""Status-only health information safe to show to administrators."""

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Order, Service, User
from .runtime import get_runtime_settings
from .version import APP_VERSION


async def collect_health(
    session: AsyncSession,
    controller_running: bool = False,
    scheduler_running: bool = False,
) -> dict:
    """Return non-secret status; never return tokens, passwords or key material."""
    await session.execute(text("SELECT 1"))
    runtime = await get_runtime_settings(session)
    users = await session.scalar(select(func.count()).select_from(User))
    services = await session.scalar(
        select(func.count()).select_from(Service).where(Service.is_active.is_(True))
    )
    pending = await session.scalar(
        select(func.count()).select_from(Order).where(Order.status == "pending")
    )
    return {
        "version": APP_VERSION,
        "database": "ok",
        "database_engine": runtime.database_url.split(":", 1)[0].split("+", 1)[0],
        "provisioner": runtime.provisioner,
        "mikrotik_configured": bool(
            runtime.mikrotik_host and runtime.mikrotik_username
        ),
        "traffic_controller": "running" if controller_running else "stopped",
        "scheduler": "running" if scheduler_running else "stopped",
        "users": users or 0,
        "active_services": services or 0,
        "pending_orders": pending or 0,
    }

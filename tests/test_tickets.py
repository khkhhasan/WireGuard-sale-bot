import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.models import AuditLog, Base, Ticket, TicketMessage, User
from app.services import (
    BusinessError,
    close_ticket,
    create_ticket,
    reply_ticket,
)


@pytest.fixture
async def session_factory():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:", poolclass=StaticPool
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        session.add_all([
            User(telegram_id=42, username="owner"),
            User(telegram_id=99, username="other"),
        ])
        await session.commit()
    yield factory
    await engine.dispose()


async def test_ticket_create_and_owner_reply(session_factory):
    async with session_factory() as session:
        ticket = await create_ticket(session, 42, "مشکل اتصال", "لطفاً راهنمایی کنید")
        assert ticket.status == "open"
        assert ticket.ticket_ref.startswith("TCK-")
        await reply_ticket(session, ticket.id, 42, "اطلاعات بیشتری ارسال شد", False)
        messages = list((await session.execute(
            select(TicketMessage).where(TicketMessage.ticket_id == ticket.id)
        )).scalars())
        assert len(messages) == 2
        assert messages[-1].body == "اطلاعات بیشتری ارسال شد"
        assert not messages[-1].is_admin


async def test_ticket_permissions_admin_reply_and_close(session_factory):
    async with session_factory() as session:
        ticket = await create_ticket(session, 42, "سوال", "متن")
        with pytest.raises(BusinessError):
            await reply_ticket(session, ticket.id, 99, "تلاش غیرمجاز", False)
        await reply_ticket(session, ticket.id, 1, "پاسخ مدیر", True)
        assert ticket.status == "answered"
        assert await session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == "reply_ticket")
        ) == 1
        await close_ticket(session, ticket.id, 1)
        assert ticket.status == "closed"
        with pytest.raises(BusinessError):
            await reply_ticket(session, ticket.id, 42, "پاسخ بعد از بستن", False)
        # Administrators can reopen a closed thread with a reply.
        await reply_ticket(session, ticket.id, 1, "باز شد", True)
        assert ticket.status == "answered"


async def test_blocked_user_cannot_create_ticket(session_factory):
    async with session_factory() as session:
        user = await session.get(User, 42)
        user.is_blocked = True
        await session.commit()
        with pytest.raises(BusinessError):
            await create_ticket(session, 42, "subject", "body")
        assert await session.scalar(select(func.count()).select_from(Ticket)) == 0

"""Administrative financial/operations reports with no credential fields."""

import csv
import io
from collections.abc import Iterable
from datetime import datetime

from openpyxl import Workbook
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Order, Product, Service, Transaction, User, utcnow


class ReportError(RuntimeError):
    pass


def _present(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        # Prevent spreadsheet formula execution when an administrator opens
        # a report containing user-controlled text.
        return "'" + value
    return value


async def _fetch(session: AsyncSession, columns: Iterable, order_by: Iterable) -> list[dict]:
    result = await session.execute(select(*columns).order_by(*order_by))
    return [
        {key: _present(value) for key, value in row.items()}
        for row in result.mappings()
    ]


async def load_report_data(session: AsyncSession) -> dict[str, list[dict]]:
    """Load only fields needed by the reports; never select secret key material."""
    orders = await _fetch(
        session,
        [
            Order.id,
            Order.order_ref,
            Order.user_id,
            Order.product_id,
            Order.kind,
            Order.payment_method,
            Order.amount_toman,
            Order.status,
            Order.created_at,
            Order.paid_at,
        ],
        [Order.id],
    )
    services = await _fetch(
        session,
        [
            Service.id,
            Service.service_ref,
            Service.user_id,
            Service.username,
            Service.address,
            Service.endpoint,
            Service.expires_at,
            Service.traffic_used_bytes,
            Service.traffic_total_bytes,
            Service.is_active,
            Service.created_at,
        ],
        [Service.id],
    )
    transactions = await _fetch(
        session,
        [
            Transaction.id,
            Transaction.user_id,
            Transaction.order_id,
            Transaction.kind,
            Transaction.amount_toman,
            Transaction.status,
            Transaction.created_at,
        ],
        [Transaction.id],
    )
    users = await _fetch(
        session,
        [
            User.telegram_id,
            User.username,
            User.full_name,
            User.is_blocked,
            User.wallet_balance,
            User.created_at,
        ],
        [User.telegram_id],
    )
    products = await _fetch(
        session,
        [
            Product.id,
            Product.name,
            Product.price_toman,
            Product.days,
            Product.traffic_mb,
            Product.is_active,
            Product.created_at,
        ],
        [Product.id],
    )
    return {
        "Orders": orders,
        "Services": services,
        "Transactions": transactions,
        "Users": users,
        "Products": products,
    }


def _csv_report(rows: list[dict]) -> bytes:
    if not rows:
        columns = [
            "id", "order_ref", "user_id", "product_id", "kind",
            "payment_method", "amount_toman", "status", "created_at", "paid_at",
        ]
    else:
        columns = list(rows[0])
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=columns)
    writer.writeheader()
    writer.writerows(rows)
    # UTF-8 BOM makes Persian text open correctly in common spreadsheet tools.
    return output.getvalue().encode("utf-8-sig")


def _xlsx_report(data: dict[str, list[dict]]) -> bytes:
    workbook = Workbook()
    first = True
    for sheet_name, rows in data.items():
        sheet = workbook.active if first else workbook.create_sheet()
        sheet.title = sheet_name
        first = False
        if rows:
            headers = list(rows[0])
        else:
            headers = {
                "Orders": ["id", "order_ref", "user_id", "amount_toman", "status"],
                "Services": ["id", "service_ref", "user_id", "expires_at", "is_active"],
                "Transactions": ["id", "user_id", "kind", "amount_toman", "status"],
                "Users": ["telegram_id", "username", "wallet_balance", "is_blocked"],
                "Products": ["id", "name", "price_toman", "days", "is_active"],
            }[sheet_name]
        sheet.append(headers)
        for row in rows:
            sheet.append([row.get(header) for header in headers])
        sheet.freeze_panes = "A2"
        if rows:
            sheet.auto_filter.ref = sheet.dimensions
        for column in sheet.columns:
            width = min(40, max(12, max(len(str(cell.value or "")) for cell in column) + 2))
            sheet.column_dimensions[column[0].column_letter].width = width
    output = io.BytesIO()
    workbook.save(output)
    return output.getvalue()


async def build_report(session: AsyncSession, format: str = "xlsx") -> tuple[bytes, str]:
    format = format.lower()
    if format not in {"xlsx", "csv"}:
        raise ReportError("Unsupported report format.")
    data = await load_report_data(session)
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    if format == "csv":
        return _csv_report(data["Orders"]), f"wireguard-orders-{stamp}.csv"
    return _xlsx_report(data), f"wireguard-report-{stamp}.xlsx"

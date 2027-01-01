from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup


def button(text: str, callback_data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text=text, callback_data=callback_data)


def markup(rows: list[list[InlineKeyboardButton]]) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=rows)


def back_row(callback_data: str = "menu:main") -> list[InlineKeyboardButton]:
    return [button("↩️ بازگشت", callback_data)]


def main_menu(is_admin: bool = False) -> InlineKeyboardMarkup:
    rows = [
        [button("🛒 خرید سرویس", "buy:list")],
        [button("📡 سرویس‌های من", "services:list")],
        [button("👛 کیف پول من", "wallet:show")],
        [button("🎁 معرف و پورسانت", "referral:show")],
        [button("💳 افزایش موجودی", "wallet:topup_help")],
        [button("📄 دریافت کانفیگ", "services:list")],
        [button("🎫 پشتیبانی", "tickets:list")],
        [button("❓ راهنما", "help:show")],
    ]
    if is_admin:
        rows.append([button("🛠️ پنل مدیریت", "admin:open")])
    return markup(rows)


def admin_menu() -> InlineKeyboardMarkup:
    return markup([
        [button("📦 محصولات", "admin:products")],
        [button("🖧 سرورهای MikroTik", "admin:mikrotik_servers")],
        [button("🧾 سفارش‌ها", "admin:orders")],
        [button("🎫 تیکت‌ها", "admin:tickets")],
        [button("👥 کاربران", "admin:users")],
        [button("⚙️ تنظیمات", "admin:settings")],
        [button("🔄 به‌روزرسانی داده‌ها و راه‌اندازی ربات", "admin:refresh")],
        [button("🩺 وضعیت سامانه", "admin:health")],
        [button("📊 گزارش‌ها", "admin:reports")],
        [button("🎟 کوپن‌های تخفیف", "admin:coupons")],
        [button("📣 پیام همگانی", "admin:broadcast:start")],
        [button("📋 گزارش فعالیت", "admin:audit")],
        back_row(),
    ])


def products_keyboard(products, admin: bool = False) -> InlineKeyboardMarkup:
    prefix = "admin:product:" if admin else "buy:product:"
    rows = [[button(product.name, f"{prefix}{product.id}")] for product in products]
    if admin:
        rows.append([button("➕ افزودن محصول", "admin:add_product")])
    rows.append(back_row("admin:open" if admin else "menu:main"))
    return markup(rows)


def mikrotik_servers_keyboard(servers, selected_id: int | None = None):
    rows = []
    for server in servers:
        marker = " ✅" if server.id == selected_id else ""
        rows.extend([
            button(
                f"{marker} {server.host} · API {server.api_port} · SSL {server.api_ssl_port}",
                f"admin:mikrotik_server:{server.id}",
            ),
            [
                button("تست API", f"admin:mikrotik_server_test:{server.id}:api"),
                button("تست API-SSL", f"admin:mikrotik_server_test:{server.id}:ssl"),
            ],
            [
                button(
                    ("✅ " if not server.use_ssl else "") + "API",
                    f"admin:mikrotik_server_protocol:{server.id}:api",
                ),
                button(
                    ("✅ " if server.use_ssl else "") + "API-SSL",
                    f"admin:mikrotik_server_protocol:{server.id}:ssl",
                ),
            ],
        ])
    rows.append([button("➕ افزودن سرور", "admin:mikrotik_server_add:start")])
    rows.append(back_row("admin:open"))
    return markup(rows)


def services_keyboard(services) -> InlineKeyboardMarkup:
    rows = [[button(service.service_ref, f"service:open:{service.id}")] for service in services]
    rows.append(back_row())
    return markup(rows)


def orders_keyboard(orders) -> InlineKeyboardMarkup:
    rows = [[button(f"#{order.id} · {order.status}", f"admin:order:{order.id}")] for order in orders]
    rows.append(back_row("admin:open"))
    return markup(rows)


def users_keyboard(users) -> InlineKeyboardMarkup:
    rows = [[button(f"{user.telegram_id} · {user.username or 'بدون یوزرنیم'}", f"admin:user:{user.telegram_id}")] for user in users]
    rows.append(back_row("admin:open"))
    return markup(rows)


def tickets_keyboard(tickets, admin: bool = False) -> InlineKeyboardMarkup:
    prefix = "admin:ticket:" if admin else "tickets:open:"
    labels = {"open": "باز", "answered": "پاسخ داده شد", "closed": "بسته"}
    rows = [
        [button(f"{ticket.ticket_ref} · {labels.get(ticket.status, ticket.status)}", f"{prefix}{ticket.id}")]
        for ticket in tickets
    ]
    if not admin:
        rows.append([button("➕ تیکت جدید", "tickets:new")])
    rows.append(back_row("admin:open" if admin else "menu:main"))
    return markup(rows)


def ticket_detail_keyboard(ticket, admin: bool = False) -> InlineKeyboardMarkup:
    prefix = "admin:ticket:reply:" if admin else "tickets:reply:"
    rows = []
    if admin or ticket.status != "closed":
        rows.append([button("✏️ پاسخ", f"{prefix}{ticket.id}")])
    if admin and ticket.status != "closed":
        rows.append([button("🔒 بستن تیکت", f"admin:ticket:close:{ticket.id}")])
    rows.append(back_row("admin:tickets" if admin else "tickets:list"))
    return markup(rows)

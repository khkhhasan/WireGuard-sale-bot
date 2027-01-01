# WireGuard Sale Bot

ربات تلگرام برای فروش و مدیریت سرویس‌های WireGuard، با پنل مدیر داخل خود تلگرام.

## وضعیت فعلی

این مخزن یک **هستهٔ عملیاتی توسعه‌یافته** است؛ موارد پیاده‌شده:

- ربات تلگرام با `aiogram 3` و منوهای Inline Keyboard فارسی
- ثبت کاربر، محصولات، سفارش‌ها، سرویس‌ها، تراکنش‌ها و لاگ فعالیت مدیر
- پنل `/admin` داخل تلگرام برای:
  - ساخت محصول فقط با مدت و حجم؛ نام، توضیح، قیمت، DNS و سرور به‌صورت خودکار پر می‌شوند
  - فعال/غیرفعال کردن محصول و مشاهده آن
  - به‌روزرسانی داده‌ها/تنظیمات و راه‌اندازی مجدد ربات بدون SSH
  - مشاهده و تأیید/رد سفارش و رسید
  - مشاهده کاربر، مسدود/رفع مسدودی و اصلاح موجودی با دلیل
  - تنظیم اطلاعات کارت، حالت تعمیرات، پیام همگانی و گزارش فعالیت
  - وضعیت غیرحساس سامانه (`/health`) و گزارش‌های واقعی XLSX/CSV (`/reports`)
- خرید با کیف پول، تمدید با کیف پول، درخواست کارت-to-کارت و شارژ کیف پول
- تیکت پشتیبانی persistent با ایجاد، reply، بستن و پنل پاسخگویی مدیر
- تولید کلید مستقل X25519/WireGuard برای هر سرویس و رمزنگاری Private Key با Fernet
- ساخت فایل `.conf` سازگار با اپلیکیشن رسمی WireGuard و ارسال آن در تلگرام
- تخصیص IP host route یکتا (`/32` برای IPv4 و `/128` برای IPv6) از pool
- Provisioner واقعی برای:
  - `local`: دستور `wg` روی همان میزبان با interface از پیش ساخته‌شده
  - `mikrotik`: RouterOS API v7 برای ایجاد/حذف Peer و خواندن `rx`/`tx`
- حسابداری پایدار مصرف هر Peer با `rx + tx`، enforcement حجم و انقضا، و ساخت دوباره Peer هنگام renewal
- SQLite برای توسعه و PostgreSQL برای Docker Compose
- initialization نسخه‌دار و idempotent schema با جدول `schema_migrations`
- backup/restore رمزنگاری‌شده و قابل استفاده برای SQLite و PostgreSQL
- یادآوری انقضا با dedupe پایدار و بکاپ روزانه رمزنگاری‌شده با زمان Asia/Tehran و ارسال اختیاری به کانال
- کسر اتمیک موجودی و claim اتمیک سفارش برای کاهش ریسک پرداخت تکراری
- دفترکل append-only با `WalletTransaction`، موجودی پس از هر سند و کلید idempotency برای جلوگیری از پرداخت تکراری
- معرف با لینک `/start`، یافتن با `@username` یا شماره موبایل، پاداش معرف و بازگشت به کیف پول خریدار با Snapshot نرخ‌ها
- کوپن درصد/مبلغ ثابت با رزرو اتمیک ظرفیت، آزادسازی هنگام رد رسید و گزارش مصرف
- کسر اختیاری کیف پول از سفارش کارت-to-کارت و refund هنگام رد رسید
- تست‌های خودکار هسته مالی، کلیدها، rollback، reports و backup

## مهم: مواردی که هنوز کامل نشده‌اند

قبل از استفادهٔ تجاری Production این موارد باید تکمیل و آزمون شوند:

1. اعمال واقعی محدودیت سه اتصال هم‌زمان؛ WireGuard به‌تنهایی چنین شمارشی ندارد
2. مدیریت چند MikroTik، انتقال کاربر، مانیتورینگ ظرفیت و صف شبکه
3. درگاه پرداخت آنلاین، reconciliation بانکی و outbox مقاوم در برابر crash
4. مانیتورینگ پیشرفته، امنیت چندسطحی مدیران و outbox مقاوم در برابر crash
5. آموزش و سایر ماژول‌های بازاریابی؛ trial accounts، auto-renew و schedulerهای پیشرفته هنوز در فاز بعدی هستند
6. آزمون lab روی RouterOS واقعی و verification سرویس systemd در VPS هدف

بنابراین فعلاً خرید با `PROVISIONER=none` عمداً مسدود می‌شود؛ هیچ Peer ساختگی یا کانفیگ تقلبی تحویل داده نمی‌شود.

## نصب تعاملی (VPS و کانتینر)

نصب‌کنندهٔ `install.sh` فقط **BOT_TOKEN** و **ADMIN_TELEGRAM_IDS** را از کاربر می‌پرسد و `.env` را با دسترسی `600` می‌سازد. رمز توکن در ورودی مخفی می‌ماند. سایر تنظیمات با مقادیر امن پیش‌فرض ساخته می‌شوند و تنظیمات موجود در `.env` نیز هنگام بازنصب حفظ و backup می‌شوند.

```bash
chmod +x install.sh
./install.sh
# برای نصب سرویس systemd روی VPS معمولاً با sudo/root اجرا کن:
sudo ./install.sh
```

حالت پیش‌فرض ورودی توکن مخفی است. اگر هنگام paste کردن می‌خواهی مقداری که وارد می‌کنی در terminal دیده شود، می‌توانی از حالت صریح استفاده کنی:

```bash
./install.sh --show-token
```

**هشدار:** در این حالت توکن در terminal و احتمالا logهای SSH دیده می‌شود؛ خروجی را در چت یا جاهای عمومی منتشر نکن. مقدار قبلی توکن در prompt نمایش داده نمی‌شود و با Enter نگه داشته می‌شود.

دو حالت پشتیبانی می‌شوند:

- **Ubuntu VPS معمولی:** در صورت اجرای واقعی systemd، سرویس `wireguard-sale-bot.service` ساخته و فعال می‌شود.
- **Ubuntu داخل کانتینر MikroTik:** اگر PID 1 systemd نباشد، systemd نصب نمی‌شود و دستور اجرای foreground نمایش داده می‌شود. SQLite به‌صورت پیش‌فرض انتخاب می‌شود.

بعد از نصب، مدیر از مسیر **`/admin` → تنظیمات** می‌تواند Provisioner، WireGuard، MikroTik، SSL، مقادیر پیش‌فرض محصول و اطلاعات پرداخت را از داخل تلگرام ویرایش کند. رمز MikroTik و شماره کارت در دیتابیس رمزنگاری و در پنل ماسک می‌شوند. برای امنیت، `DATABASE_URL` و `APP_SECRET_KEY` از تلگرام editable نیستند و به‌صورت خودکار ساخته/حفظ می‌شوند؛ در صورت نیاز به PostgreSQL، آن را قبل از نصب یا به‌صورت دستی در environment تنظیم کن.

فرم **افزودن محصول** فقط مدت (روز) و حجم (مگابایت؛ `0` یعنی نامحدود) را می‌پرسد. قیمت پیش‌فرض، Endpoint و Public Key از تنظیمات شبکه یا محصول قبلی گرفته می‌شوند؛ اگر موجود نباشند و MikroTik پیکربندی شده باشد، public-key و listen-port interface سرور از RouterOS خوانده می‌شوند. Endpoint باید برای کاربران قابل دسترس باشد؛ اگر host API با endpoint عمومی فرق دارد، آن را در `WIREGUARD_ENDPOINT` تنظیم کنید. دکمهٔ **به‌روزرسانی داده‌ها و راه‌اندازی ربات** تنظیمات را دوباره از دیتابیس می‌خواند و polling/session ربات را با یک generation تازه restart می‌کند.

Python 3.10+ و `python3-venv` لازم است. کانتینر MikroTik باید اجازهٔ نصب dependencies و دسترسی شبکه/API موردنظر را داشته باشد؛ اگر container منابع یا دسترسی شبکه محدودی دارد، اجرای ربات روی Ubuntu VPS مستقل توصیه می‌شود. Provisioner `local` برای تغییر Peer به امتیازهای شبکه (root یا `CAP_NET_ADMIN`) نیاز دارد.

## راه‌اندازی دستی محلی

### ۱. ساخت ربات تلگرام

از `@BotFather` یک ربات بسازید و توکن را دریافت کنید. شناسهٔ عددی تلگرام مدیر را در `ADMIN_TELEGRAM_IDS` قرار دهید (چند ID با کاما جدا شوند).

### ۲. تنظیمات

```bash
cp .env.example .env
```

حداقل این مقادیر را پر کنید:

```dotenv
BOT_TOKEN=your_telegram_bot_token
ADMIN_TELEGRAM_IDS=123456789
APP_SECRET_KEY=your_stable_fernet_key
PROVISIONER=none
```

برای ساخت کلید Fernet:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

`APP_SECRET_KEY` را از دست ندهید؛ بدون آن Private Keyهای ذخیره‌شده قابل رمزگشایی نیستند. مقدار پیش‌فرض محلی براساس توکن ربات ساخته می‌شود، اما برای Production حتماً کلید مستقل و پایدار تنظیم کنید.

### ۳. اجرا با SQLite

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m app.bot
```

سپس ربات را با `/start` باز کنید و مدیر با `/admin` وارد پنل شود.

### ۴. اجرا با Docker و PostgreSQL

```bash
cp .env.example .env
# BOT_TOKEN، ADMIN_TELEGRAM_IDS، APP_SECRET_KEY و POSTGRES_PASSWORD را تنظیم کنید
docker compose up --build -d
docker compose logs -f bot
```

 Compose دیتابیس PostgreSQL و volume پایدار می‌سازد. `init_db` جدول‌های missing را به‌صورت additive و idempotent می‌سازد و نسخهٔ baseline را در `schema_migrations` ثبت می‌کند؛ داده‌های موجود حذف یا بازنویسی نمی‌شوند.

## به‌روزرسانی نصب موجود

شمارهٔ هر release در `app/version.py` با `APP_VERSION` ذخیره می‌شود و با دستور `/version` یا `/health` قابل دیدن است. نسخهٔ فعلی `1.0.1` است؛ برای هر update بعدی patch را یک عدد بالا ببرید (مثلاً `1.0.2`) و برای feature جدید minor را بالا ببرید. بعد از update می‌توانید نسخه را بررسی کنید:

```bash
.venv/bin/python -c "from app.version import APP_VERSION; print(APP_VERSION)"
# یا در Docker:
docker compose exec bot python -c "from app.version import APP_VERSION; print(APP_VERSION)"
```

قبل از به‌روزرسانی، backup رمزنگاری‌شده بسازید. فایل `.env` و دیتابیس در Git نیستند و با `git pull` حذف نمی‌شوند؛ با این حال `git clean -fdx` یا حذف volume را اجرا نکنید.

برای نصب systemd در مسیر معمول `/opt/wireguard-sale-bot`:

```bash
cd /opt/wireguard-sale-bot
.venv/bin/python -m app.backup create /secure/backups/wireguard-sale-$(date +%Y%m%d-%H%M%S).bin
sudo systemctl stop wireguard-sale-bot
git pull --ff-only origin master
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -c "import asyncio; from app.database import init_db; asyncio.run(init_db())"
.venv/bin/python -c "from app.version import APP_VERSION; print(APP_VERSION)"
sudo systemctl start wireguard-sale-bot
sudo systemctl status --no-pager wireguard-sale-bot
```

برای Docker Compose، از همان دایرکتوری:

```bash
git pull --ff-only origin master
docker compose up -d --build
docker compose exec bot python -c "from app.version import APP_VERSION; print(APP_VERSION)"
docker compose ps
docker compose logs --tail=100 bot
```

اگر سرویس systemd ساخته نشده یا مسیر نصب متفاوت است، مسیر `cd` را با محل واقعی repository جایگزین کنید. به‌روزرسانی کد، آزمون واقعی RouterOS، Telegram، پرداخت آنلاین و سرویس target VPS را جایگزین نمی‌کند.

### به‌روزرسانی tarball/nohup داخل کانتینر

این بخش فقط برای نصب موجود در `/opt/wireguard-sale-bot` است که با tarball و `nohup` اجرا می‌شود. در این حالت `systemctl` و `git pull` را اجرا نکن. ابتدا ربات را با همان PID‌ای که `pgrep -af 'app.bot'` نشان می‌دهد متوقف کن؛ PID 1 کانتینر را stop نکن.

```bash
cd /opt/wireguard-sale-bot
STAMP=$(date +%Y%m%d-%H%M%S)
cp -a .env ".env.backup-$STAMP"
.venv/bin/python -m app.backup create "/root/wireguard-sale-bot-backup-$STAMP.bin"

# بعد از متوقف‌کردن فقط process ربات:
curl -fL https://github.com/khkhhasan/WireGuard-sale-bot/archive/refs/heads/master.tar.gz \
  -o /tmp/wireguard-sale-bot-master.tar.gz
mkdir -p /tmp/wireguard-sale-bot-update
tar -xzf /tmp/wireguard-sale-bot-master.tar.gz \
  -C /tmp/wireguard-sale-bot-update --strip-components=1

# فقط کد و requirements را جایگزین می‌کند؛ .env و دیتابیس را نمی‌نویسد.
cp -a /tmp/wireguard-sale-bot-update/app/. /opt/wireguard-sale-bot/app/
cp /tmp/wireguard-sale-bot-update/requirements.txt /opt/wireguard-sale-bot/requirements.txt
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -c "import asyncio; from app.database import init_db; asyncio.run(init_db())"
nohup .venv/bin/python -m app.bot >> /opt/wireguard-sale-bot/bot.log 2>&1 &
tail -100 /opt/wireguard-sale-bot/bot.log
```

فایل `.env` و backup دیتابیس را در chat یا storage عمومی ارسال نکن. اگر `curl` در کانتینر نصب نیست، فایل tarball را با مرورگر دانلود و سپس با `tar` استخراج کن. این دستورها deployment هدف را در workspace اجرا یا تأیید نکرده‌اند.

## Ledger، معرف و کوپن (schema v4)

`User.wallet_balance` فقط یک کش سریع است؛ هر واریز، برداشت، پاداش و refund یک رکورد `WalletTransaction` با `balance_after` و کلید idempotency می‌سازد. موجودی قدیمی هنگام migration به‌صورت `opening_balance` ثبت می‌شود و تاریخچهٔ قدیمی بازنویسی نمی‌شود. خرید، renewal، تأیید رسید، کسر جزئی کارت و refund همه در همان تراکنش با سفارش ثبت می‌شوند.

معرف با `/start REFERRER_ID` یا `/referral @username` ثبت می‌شود. شمارهٔ موبایل با `/my_phone` برای یافتن معرف قابل استفاده است. نرخ پاداش و بازگشت به کیف پول در زمان سفارش snapshot می‌شوند؛ بازگشت buyer یک credit جدید در کیف پول اوست، نه تخفیف مستقیم روی همان سفارش. مدیر می‌تواند نرخ‌ها را در پنل تنظیمات و رابط معرف کاربر را با `/admin_referral` تغییر دهد.

کوپن درصد یا مبلغ ثابت با `/coupon` ساخته می‌شود. ظرفیت کوپن هنگام ساخت سفارش رزرو و هنگام پرداخت قطعی به `used` تبدیل می‌شود؛ رد رسید رزرو را آزاد و refund لازم را ثبت می‌کند. گزارش XLSX شامل برگه‌های `WalletTransactions`، `Referrals`، `Coupons` و `Commissions` است.

## scheduler، یادآوری و بکاپ روزانه

scheduler در همان process ربات اجرا می‌شود و polling یا traffic accounting را متوقف نمی‌کند. یادآوری برای سرویس‌های active در پنجرهٔ `REMINDER_DAYS` (پیش‌فرض ۳ روز) ارسال می‌شود. کلید claim اتمیک در `settings` و رکورد `AuditLog` از ارسال تکراری پس از restart یا اجرای چند worker جلوگیری می‌کند؛ در صورت خطای عادی ارسال تلگرام، claim برای retry آزاد می‌شود.

بکاپ روزانه به‌صورت پیش‌فرض خاموش است. با `BACKUP_ENABLED=true` و `BACKUP_TIME=HH:MM` (به وقت Asia/Tehran) فایل رمزنگاری‌شده با permissions `600` در `BACKUP_DIRECTORY` ساخته می‌شود. `BACKUP_CHANNEL_ID` اختیاری است؛ در صورت تنظیم، bot باید administrator کانال باشد و فایل به آن ارسال شود. `BACKUP_RETENTION` تعداد فایل‌های نگه‌داشته‌شده را محدود می‌کند. اگر ربات پس از ساعت زمان‌بندی روشن شود، همان روز یک بار catch-up انجام می‌دهد. این scheduler auto-renew یا trial account نیست.

تنظیمات یادآوری و بکاپ از مسیر **`/admin` → تنظیمات → یادآوری انقضا و بکاپ روزانه** نیز قابل ویرایش‌اند. وضعیت scheduler در `/health` نمایش داده می‌شود.

## backup و restore رمزنگاری‌شده

قبل از restore، ربات را متوقف کنید. فایل backup شامل اطلاعات تجاری و تنظیمات حساس است، اما کل payload با `APP_SECRET_KEY` و Fernet رمز می‌شود؛ آن را در chat یا storage عمومی ارسال نکنید.

```bash
# ایجاد backup با permissions 600
python -m app.backup create /secure/backups/wireguard-sale.bin

# restore پس از توقف ربات و با همان APP_SECRET_KEY
python -m app.backup restore /secure/backups/wireguard-sale.bin
```

Backup برای SQLite و PostgreSQL یکسان است و تمام جداول تجاری از جمله تیکت‌ها، Ledger، معرف‌ها، کوپن‌ها و کمیسیون‌ها را شامل می‌شود. فرمت فعلی ۴ است و backupهای فرمت ۱ تا ۳ نیز با جداول/ستون‌های جدید خالی یا مقدار پیش‌فرض قابل restore هستند. برای backupهای قدیمی، موجودی کش‌شده کاربر یک opening balance در Ledger ثبت می‌شود. restore ابتدا format و ساختار همهٔ جداول را اعتبارسنجی می‌کند و در خطا rollback می‌شود.

## فعال‌سازی Provisioner

### حالت Local

ابتدا interface WireGuard و کلیدهای سرور را روی میزبان بسازید، سپس:

```dotenv
PROVISIONER=local
WIREGUARD_INTERFACE=wg0
WIREGUARD_ADDRESS_POOL=10.8.0.0/24
```

ربات Peer را با `wg set` اضافه/حذف می‌کند. ساخته‌نشدن interface یا نبودن `wg` خطای صریح می‌دهد و خرید rollback می‌شود.

### حالت MikroTik

یک WireGuard interface در RouterOS v7 بسازید، کاربر API با دسترسی کافی بسازید و مقادیر زیر را تنظیم کنید:

```dotenv
PROVISIONER=mikrotik
MIKROTIK_HOST=192.0.2.10
MIKROTIK_PORT=8728
MIKROTIK_SSL_PORT=8729
MIKROTIK_USERNAME=api_user
MIKROTIK_PASSWORD=secret
MIKROTIK_WIREGUARD_INTERFACE=wireguard1
MIKROTIK_USE_SSL=false
MIKROTIK_SSL_VERIFY=true
```

Endpoint و Public Key سرور می‌توانند در تنظیمات شبکه وارد شوند یا برای محصول اول از interface MikroTik خوانده شوند. برای RouterOS v7 جدید از API-SSL با گواهی معتبر استفاده کنید؛ ربات در این حالت رمز API را فقط داخل تونل TLS و با روش plaintext login ارسال می‌کند. در API غیررمز شده از legacy challenge-response استفاده می‌شود و رمز clear-text هرگز روی آن پورت ارسال نمی‌شود؛ روی RouterOS جدید ممکن است API غیررمز شده با legacy auth کار نکند و باید API-SSL را فعال کنید. `MIKROTIK_SSL_VERIFY=false` فقط برای تست موقت است و برای production باید certificate verification و hostname verification فعال باشد. Endpoint باید برای کاربران قابل دسترس باشد؛ اگر host API با endpoint عمومی فرق دارد، آن را در `WIREGUARD_ENDPOINT` تنظیم کنید. اتصال واقعی MikroTik در این workspace آزمایش نشده است؛ قبل از Production با یک router تست شده در lab بررسی کنید. کنترلر هر ۶۰ ثانیه counters را می‌خواند و در صورت اتمام حجم یا انقضا Peer را حذف و سرویس را غیرفعال می‌کند؛ renewal Peer را دوباره می‌سازد و quota را ریست می‌کند.

#### سرورهای چندگانه و Address pool

از مسیر **`/admin` → سرورهای MikroTik** می‌توان چند RouterOS اضافه کرد. برای هر سرور Host، پورت جداگانه API و API-SSL، نام کاربری، رمز، interface و Address pool مستقل ذخیره می‌شود. دکمه‌های «تست API» و «تست API-SSL» اتصال را بدون تغییر تنظیمات ذخیره‌شده بررسی می‌کنند و دکمه‌های پروتکل، روش اتصال تولیدی آن سرور را تعیین می‌کنند. سرور انتخاب‌شده برای محصولات جدید مشخص است؛ ربات به‌صورت خودکار اولین سرور را انتخاب نمی‌کند.

Address pool هر سرور برای تخصیص IP مشتریان همان سرور استفاده می‌شود. هنگام ساخت سرویس، `mikrotik_server_id` روی محصول و snapshot سرویس ثبت می‌شود؛ بنابراین تغییر سرور محصول برای محصولات آینده، سرویس‌های موجود، renewal یا polling ترافیک را به سرور دیگر reroute نمی‌کند. سرویس‌های legacy که snapshot ندارند از تنظیمات سراسری قدیمی استفاده می‌کنند. migration schema v3 این associationها و backup format 3 را به‌صورت additive مدیریت می‌کند و backupهای قدیمی همچنان قابل restore هستند.

## دستورهای تلگرام

| دستور | عملکرد |
|---|---|
| `/start` | منوی اصلی |
| `/buy` | مشاهده و خرید محصول |
| `/my_services` | سرویس‌های کاربر |
| `/config SERVICE_REF` | دریافت مجدد فایل کانفیگ |
| `/renew SERVICE_REF` | تمدید با کیف پول |
| `/wallet` | موجودی و دسترسی به تاریخچهٔ Ledger |
| `/wallet_history` | ۲۰ تراکنش آخر کیف پول |
| `/topup AMOUNT` | درخواست شارژ دستی |
| `/wallet_buy PRODUCT_ID [CODE]` | خرید با کیف پول و کوپن اختیاری |
| `/card_buy PRODUCT_ID [CODE]` | سفارش کارت-to-کارت با کوپن اختیاری |
| `/wallet_pay ORDER_ID AMOUNT` | کسر جزئی کیف پول از سفارش کارت |
| `/referral REFERRER` | ثبت معرف با آیدی، @username یا شماره |
| `/my_phone NUMBER` | ثبت شمارهٔ موبایل برای یافتن معرف |
| `/referrals` | آمار معرفی‌ها و نرخ پاداش |
| `/receipt ORDER_ID توضیح` | ارسال رسید |
| `/ticket` | ایجاد تیکت پشتیبانی |
| `/tickets` | مشاهدهٔ تیکت‌های کاربر |
| `/admin` | پنل مدیر (فقط IDهای مجاز) |
| `/coupon CODE PERCENT [MAX_USES] [MIN_AMOUNT] [DAYS]` | ساخت کوپن (فقط مدیر) |
| `/admin_referral USER_ID REFERRER یا clear` | تغییر/حذف رابط معرف (فقط مدیر) |
| `/health` | وضعیت غیرحساس دیتابیس، controller و نسخه (فقط مدیر) |
| `/version` | نمایش شمارهٔ نسخهٔ ربات |
| `/reports` | دانلود گزارش XLSX/CSV (فقط مدیر) |
| `/broadcast` | پیام همگانی برای مدیر |
| `/cancel` | لغو فرم جاری |

## تست

```bash
pip install -r requirements-dev.txt
pytest -q
```

## انتشار به GitHub

ریپازیتوری مقصد در ابتدای کار خالی بود. پس از بررسی نهایی:

```bash
git add .
git commit -m "Add Telegram WireGuard sale bot MVP"
git push -u origin master
```

برای push به دسترسی نوشتن GitHub نیاز است. توکن یا رمز عبور را در chat یا فایل `.env` ارسال نکنید؛ از GitHub CLI/credential manager یا اتصال رسمی GitHub استفاده کنید.

# OnWebs Panel — پنل میزبانی آنوبز

A small, security-first hosting control panel (cPanel-style) for a single Ubuntu server, in Persian (RTL).
Owner panel on one hostname, client panel on another; every privileged action goes through a narrow, audited root helper.

پنل میزبانی سبک و امن برای یک سرور اوبونتو، فارسی و راست‌به‌چپ. پنل مدیر و پنل مشتری روی دو آدرس جدا؛ هر کار نیازمند دسترسی root فقط از راه یک سرویس کمکی محدود و ثبت‌شده انجام می‌شود.

| ورود مدیر | ورود مشتری |
|---|---|
| ![](docs/screenshots/01-login-admin.png) | ![](docs/screenshots/02-login-client.png) |

## امکانات / Features

**پنل مدیر (Owner):** فهرست اکانت‌ها با مصرف دیسک و سلامت سرویس‌ها؛ ساخت اکانت ایزوله (کاربر لینوکس جدا، دیسک با سقف، pool جدای PHP)، افزایش فضا، انتخاب نسخه‌ی PHP برای هر دامنه، صدور SSL با certbot، دامنه‌ی جانبی، تعلیق/رفع تعلیق، حذف غیرمخرب، کاربران پنل، بکاپ‌ها، مرکز امنیت (fail2ban، لاگ ورود، لاگ عملیات)، تنظیم برند و لوگو.

**پنل مشتری (Client):** فقط سایت خودش — مدیر فایل (آپلود، ویرایش، فشرده‌سازی، دسترسی‌ها)، دیتابیس و کاربر دیتابیس (ساخت، رمز، خروجی و ورودی SQL)، ایمیل (از راه API سرور ایمیل)، کرون با کاربر خود سایت، لاگ‌ها، دانلود بکاپ، وضعیت SSL و PHP.

**Owner:** accounts with disk usage, service health, isolated accounts (own Linux user, quota'd loop volume, own PHP-FPM pool), resize, per-domain PHP version, certbot SSL, addon domains, suspend, non-destructive delete, panel users, backups, security center, branding.
**Client:** file manager jailed to the home, databases/users with import/export, email (via the mail API), cron as the site user, logs, backup download.

### نسخه‌ی ۱.۱ / Version 1.1
- **گزارش‌ها و پیش‌بینی:** نمودار CPU، رم، شبکه، دیسک و بار سیستم (۲۴ ساعت تا یک سال، هر دقیقه)، مصرف هر اکانت و هر سرویس، پیش‌بینی پر شدن دیسک و جمع‌بندی «آیا سرور کافی است؟».
- **بازدید هر دامنه:** بازدید صفحه، بازدیدکننده‌ی یکتا، ترافیک، خطاها، صفحه‌های پربازدید، ارجاع‌دهنده‌ها، مرورگرها و ۴۰۴ها (از لاگ nginx، بدون اسکریپت ردیاب).
- **پکیج‌های میزبانی:** دیسک، رم، CPU، تعداد دامنه/دیتابیس/ایمیل/اپ Node، ترافیک و ترمینال؛ سقف‌ها با systemd slice و در خود پنل اعمال می‌شوند.
- **URL Manager:** همه‌ی دامنه‌ها، سایت‌ها و سرویس‌ها در یک جدول با وضعیت DNS و SSL و کارهای سریع.
- **سطل زباله:** حذف فایل و دامنه دومرحله‌ای است؛ اول به سطل زباله، بعد حذف همیشگی (پاک‌سازی خودکار بعد از ۳۰ روز).
- **اپ‌های Node.js:** ساخت سرویس Node با دامنه، پورت خودکار، env، لاگ، npm و ری‌استارت؛ با کاربر خود اکانت و سقف رم پکیج.
- **مدیریت کش:** پاک کردن کش وردپرس/Laravel/Next.js و تازه کردن OPcache.
- **ترمینال وب:** فقط برای مدیر، روی هر اکانت با کاربر خود همان اکانت (هرگز root)؛ مشتری فقط اگر مدیر برای اکانتش باز کند (بستن دسترسی، ترمینال باز مشتری را فوراً می‌بندد). کد دومرحله‌ای تازه، بلیت یک‌بارمصرف، بسته شدن بعد از بیکاری و ثبت کامل جلسه.

- **زیرسرویس‌ها:** اپ‌های جدایی که در زیرپوشه‌ی یک دامنه هستند (مثل `example.com/app/login`) خودکار پیدا می‌شوند و در URL Manager کارت جدا، لینک صفحه‌ی ورود، بازدید و ترافیک جدا دارند؛ می‌شود اسم و صفحه‌ی ورود را عوض کرد، مخفی کرد یا زیرپوشه را دستی ثبت کرد.

- **ترافیک کل سرور:** ورودی و خروجی کارت شبکه‌ی عمومی (نه فقط سایت‌ها) با نمودار ۲۴ ساعت، ۷ روز و ۳۰ روز، جمع هر بازه، و جمع هر ماه شمسی از روز ۱ ماه (مرز ماه نیمه‌شب تهران). شمارنده‌ها بعد از ری‌استارت سرور هم درست ادامه می‌دهند.

**v1.5 (English):** whole-server network traffic on the dashboard: RX/TX of the public interfaces (lo, docker, veth, tun… skipped) sampled every minute from /proc/net/dev byte counters (reboot/counter-reset safe), 24h/7d/30d charts with totals, Jalali-month totals counted from day 1 at Tehran midnight; collection start date is shown, nothing before it is invented. Disk-full forecast now uses the median daily change, so one-off jumps don't set the trend.

**v1.4 (English):** sub-folder services: separate apps living in sub-folders of a container domain are detected (index/login page, front-controller probe), listed in the URL Manager as their own cards with entry link, visits and traffic (back-filled from rotated logs, never double-counted in totals); rename, change entry page, hide, or register a folder by hand.

**v1.3 (English):** passkey (WebAuthn) sign-in: password-less login, passkey as the second step after the password, passkey to unlock the web terminal; up to 3 named passkeys per user on the security page (adding one needs the current password); passkey failures feed the fail2ban jail.

**v1.1 (English):** usage charts and capacity forecast; per-domain visit analytics from nginx logs; hosting plans enforced with systemd slices; URL Manager; two-step delete with Trash; Node.js apps as hardened systemd units; cache management; web terminal (xterm.js; owner-only by default, opened per account for a client by the owner; runs as the account user behind a fresh TOTP code, one-time ticket, idle timeout, recorded).

### نسخه‌ی ۱.۲ / Version 1.2
- نمای کارتی URL Manager با نمودار کوچک بازدید جلوی هر دامنه، بنر خلاصه (بازدید، ترافیک، موارد نیازمند توجه)، مرتب‌سازی و جستجو.
- نمودار رم و بازدید جلوی هر اکانت و هر سرویس در داشبورد و گزارش‌ها.
- خروجی CSV (سازگار با اکسل): کل سرور، سایت‌ها، سرویس‌ها، سری زمانی سرور، و جدا برای هر اکانت و هر دامنه.
- سوییچر اکانت در منوی کناری: مدیر با یک کلیک وارد پنل هر مشتری می‌شود و برمی‌گردد.

**v1.2 (English):** card-style URL Manager with a per-domain sparkline, per-account and per-service charts, CSV export (whole server / per account / per domain), and a sidebar workspace switcher for jumping into any client's panel.

### نسخه‌ی ۱.۶ / Version 1.6
- **نصب کنار سایت‌های دیگر روی پورت دلخواه:** پنل می‌تواند فقط روی یک پورت (مثلاً ۱۰۰۰۰) با گواهی موجود سرور گوش بدهد، بدون پورت ۸۰، بدون دست زدن به سایت پیش‌فرض ۴۴۳ و بدون ویرایش vhost سایت‌های دیگر. نام‌های ناشناس روی همان پورت رد می‌شوند.
- **بررسی‌های امنیتی با پورت:** Origin در CSRF، Passkey (RP id بدون پورت، origin با پورت) و ترمینال وب حالا نشانی کامل (پروتکل، دامنه و پورت) را مقایسه می‌کنند؛ روی ۴۴۳ همه‌چیز مثل قبل است. میزبان نامعتبر به‌جای خطای ۵۰۰ پیام تمیز می‌گیرد.
- **کلید میزبانی (`HOSTING=0`):** برای سرورهایی که اکانت میزبانی نمی‌فروشند. خاموشی در خود سرویس root اعمال می‌شود، نه فقط در منو: ساخت و تغییر اکانت، دامنه، سایت PHP، SSL، دیتابیس، فایل، کرون، اپ Node (و راه‌اندازی دوباره‌ی سرویس اکانت‌ها)، پکیج، ترمینال، کش، سطل زباله، URL Manager، ایمیل و بکاپ اکانت‌ها رد می‌شود؛ پنل مشتری وجود ندارد و داشبورد و گزارش‌ها فقط وضعیت خود سرور را نشان می‌دهند. ایمیل را PHP مستقیم با توکن API ایمیل صدا می‌زند (نه از راه سرویس root)؛ پنل آن را هم خاموش می‌کند، ولی بهتر است روی چنین سروری فایل توکن ایمیل اصلاً نباشد. اگر `panel.json` خراب باشد (JSON نامعتبر)، کارهای میزبانی با پیام جدای «panel.json خراب است» رد می‌شوند.
- **فقط عامل (`AGENT_ONLY=1`):** روی سروری که پنل وب نمی‌خواهد فقط سرویس root، جمع‌آورنده‌ی آمار و عامل راه دور نصب می‌شود؛ بدون PHP، nginx، fail2ban و ترمینال.
- **نگهداری (`HOUSEKEEPING=1`):** فایل‌های نشست پنل بعد از یک روز پاک می‌شوند و لاگ ورود و لاگ عملیات چرخش (logrotate) دارند؛ مرکز امنیت بعد از هر چرخش، آخر فایل قبلی را هم نشان می‌دهد. این فقط با `HOUSEKEEPING=1` نصب می‌شود که روی سرورهای نوع ۱.۶ (`AGENT_ONLY=1`، `HOSTING=0` یا `PANEL_PORT`) خودکار روشن است؛ نصب ساده‌ی سرور میزبانی هیچ فایلی برای آن نمی‌سازد. ضبط جلسه‌های ترمینال هرگز خودکار پاک نمی‌شود.
- **شمارش شبکه روی سرور ۱.۶:** وقتی `server.json` هست یا میزبانی خاموش است، کارت‌های پل کانتینرها (incusbr، lxdbr) در جمع ترافیک حساب نمی‌شوند و نرخ دقیقه‌ای شبکه هم همان کارت‌های جمع ترافیک را می‌شمارد (ترافیک کانتینرها دوبار شمرده نمی‌شود). بدون این دو، شمارش مثل ۱.۵ است.
- **صفحه‌ی «سرور»:** با فایل `/etc/onwebs-panel/server.json` (بخش «صفحه‌ی سرور و چند سرور» پایین‌تر) پنل سرویس‌ها و تایمرهای دلخواه را گروه‌بندی‌شده نشان می‌دهد (وضعیت، از کی، رم، CPU، تعداد ری‌استارت خودکار، اجرای بعدی و قبلی تایمر)، لاگ هر کدام را باز می‌کند و فقط کارهایی را که در فایل مجاز شده (راه‌اندازی دوباره، روشن، خاموش) با تایپ نام برای تأیید انجام می‌دهد؛ هیچ‌وقت enable یا disable نمی‌کند. کانتینرهای Incus (روشن/خاموش، CPU، رم، IP) و دیسک‌ها (فضا و inode، با پیش‌بینی پر شدن) هم آنجا هستند. داشبورد و گزارش‌ها همین سرویس‌ها، کانتینرها و دیسک‌ها را هم نشان می‌دهند.
- **چند سرور:** پنل یک سرور می‌تواند سرور دیگری را هم مدیریت کند: روی سرور دوم فقط عامل راه دور (`onwebs-agent`، HTTPS با امضای HMAC، بدون PHP) نصب می‌شود و در داشبورد، گزارش‌ها و صفحه‌ی سرور با یک کلید بین دو سرور جابه‌جا می‌شوید. اکانت‌ها، کاربران و تنظیمات همیشه مال همان پنل است. هر فرم کار نام سروری را که برایش باز شده با خود می‌برد؛ اگر در این فاصله سرور در زبانه‌ی دیگری عوض شده باشد، کاری انجام نمی‌شود.

- **سایت‌ها (آمار بازدید سایت‌های موجود):** با بخش `"sites"` در `server.json` پنل بازدید سایت‌هایی را که اکانت میزبانی نیستند (مثلاً اپ‌هایی که پشت nginx هستند) می‌شمارد: صفحه‌ی «سایت‌ها» با کارت هر سایت (نمودار کوچک بازدید، امروز/۷/۳۰ روز، بازدیدکننده‌ی یکتا، ترافیک، درصد خطای ۵xx) و صفحه‌ی جزئیات هر سایت (صفحه‌های پربازدید، ارجاع‌دهنده‌ها، مرورگرها، ۴۰۴ها، ساعت‌های شلوغ، خروجی CSV). لاگ ترافیک جدید (`TRAFFIC_LOG=noq`) هیچ query string ای ثبت نمی‌کند (برای سرورهایی که کلید در `?k=` می‌آید) و اتصال هر سایت به آن فقط با `onwebs-panelctl site.wire` از خط فرمان root انجام می‌شود (هیچ‌وقت از پنل یا عامل).
- **همه‌ی سرورها:** وقتی سرور دیگری در `remotes` باشد، کلید سرور گزینه‌ی «همه» هم دارد: داشبورد با کارت هر سرور (CPU، بار، رم، هر دیسک با درصد فضا و inode، سرویس‌های فعال و نام خراب‌ها، کانتینرها، شبکه‌ی امروز و ماه شمسی، بازدید امروز)، جمع کل، فهرست یکجای هشدارها با پیوند به صفحه‌ی همان سرور و نمودارهای مشترک (CPU، رم، شبکه و بازدید هر سرور با یک رنگ)؛ گزارش‌ها با جدول سرویس‌ها و سایت‌های همه‌ی سرورها؛ صفحه‌ی سرور و صفحه‌ی سایت‌ها هم به همین شکل. از هر سرور فقط یک درخواست امضاشده گرفته می‌شود و سروری که جواب ندهد کارت قرمز می‌گیرد و صفحه را خراب نمی‌کند.

**v1.6 (English):** install beside other sites on a custom port (`PANEL_PORT`, existing certificate, no port 80, no 443 default server, no edits to other vhosts, unknown names rejected on that port); CSRF Origin, passkeys and the web terminal compare scheme + host + port (unchanged on 443; a bad Host gets a clean passkey error instead of a 500); a hosting switch (`HOSTING=0`) enforced in the root helper, which then refuses every account/domain/site/database/file/cron/app/plan/terminal/cache/trash/URL/mail/account-backup operation, with no client panel and a server-only dashboard; `AGENT_ONLY=1` installs only the root helper, the collector and the remote agent (no PHP, nginx, fail2ban jail or terminal). With `HOUSEKEEPING=1` (on by default only with `AGENT_ONLY=1`, `HOSTING=0` or a `PANEL_PORT`) session files are cleaned after a day and the panel logs are rotated (the security center then also reads the end of the previous file); terminal recordings are never deleted automatically. On a server with `server.json` or with hosting off, container bridges (incusbr/lxdbr) are left out of the traffic totals and the minute network rate counts the same interfaces. With hosting off, account units (Node apps) are not listed or restarted either, and the mail tab is off (PHP calls the mail API itself, so best install no mail token there); a broken `panel.json` stops hosting work with its own message. A **server page** driven by `/etc/onwebs-panel/server.json`: chosen services and timers by group (state, since, memory, CPU, automatic restarts, next/last timer run), their logs, and only the actions the file allows (restart, start, stop) behind a typed-name confirmation (never enable/disable); Incus containers and disks (bytes and inodes with a fill-up forecast); the dashboard and reports include them. **Multi-server**: one panel manages other servers through a small signed-HTTPS agent (`onwebs-agent`, installed with `AGENT_ONLY=1`), with a server switch on the dashboard, reports and server page (accounts, users and settings stay local). Every action form carries the server it was shown for; if the session switched server in another tab meanwhile, nothing is done. Everything new is opt-in: without the new variables and without `server.json` the installer and the panel behave as in v1.5 (same files, same vhost), except the now complete origin checks and the clear refusal of hosting work while `panel.json` is not valid JSON.
**Sites** (`"sites"` in `server.json`): visit statistics of existing sites that are not hosting accounts, counted by the same collector into the same tables as account domains: a «سایت‌ها» page with a card per site (visits sparkline, today/7/30 days, unique visitors, traffic, 5xx share, how it is wired in nginx) and a per-site page (top pages, referrers, browsers, 404s, busy hours, CSV). A query-free traffic log (`TRAFFIC_LOG=noq`: no query string, fragment or referer query is ever written) and `onwebs-panelctl site.wire` / `site.unwire` to add it to a site's nginx server blocks — root shell only, never from the panel or the agent. **All servers**: with remotes, the server switch has «همه»: one card per server (CPU, load, RAM, every disk's bytes and inodes, services up/total and the failed ones by name, containers, network today and this Jalali month, visits today), totals, one alert list linking to the right server's page and combined charts (CPU %, RAM %, network, visits; one color per server); the reports, server and sites pages list services and sites of every server with a server column. One signed call per remote (`srv.overview`), all in parallel with a timeout; a server that does not answer is a red card and never breaks the page.

## امنیت / Security model
- The PHP app runs as its own unprivileged user in its own PHP-FPM pool (`open_basedir`, `exec`-family disabled, no URL fopen). It never runs as root.
- Privileged work goes to `helper/paneld.py` over a Unix socket (systemd socket activation, `SO_PEERCRED` check). Strict allowlist of operations, regex validation of every argument, a global lock, audit log with secrets redacted, and every config file is copied to `/root/rollback/panel/<time>/` before it is changed.
- File and cron operations run in a child process that drops to the site user's uid/gid; paths are confined with `realpath`, symlinks are not followed for delete/rename.
- Argon2id passwords, passkeys (WebAuthn, up to 3 per user, user verification required, own verifier with no third-party code: ES256/RS256, origin + RP id + signature counter checks) for password-less sign-in or as the second step, TOTP 2FA (replay-protected); owners must have a passkey or TOTP, CSRF token + Origin check, `__Host-` cookies (Secure, HttpOnly, SameSite=Strict), strict CSP with no inline code, no external CDN or fonts, rate limits in the app plus nginx, and a fail2ban jail on panel logins.

## نیازمندی‌ها / Requirements
- Ubuntu 24.04, root access
- nginx in front; Apache 2 on `127.0.0.1:8080` for PHP sites (PHP-FPM per account); `php8.3-fpm`, `php8.3-cli`, `php8.3-mbstring` and `php8.3-sqlite3` (installed by the installer when missing; + optional `php7.4-fpm`)
- MariaDB, certbot, fail2ban, `qrencode`, rsync, Python 3 (stdlib only)
- Account disks are ext4 loop images under `/var/lib/volumes` (created by the panel)
- Optional: a nightly backup job writing to `/var/backups/onwebs/<date>/` (shown in the Backups pages)
- Optional: the OnWebs Mail API for the Email tab (see the `onwebs-mail` repository); without it the tab is hidden behind a notice

## نصب / Install
```bash
git clone https://github.com/sepehrfathi/onwebs-panel.git
cd onwebs-panel
sudo ADMIN_HOST=admin.example.com CLIENT_HOST=panel.example.com ADMIN_EMAIL=you@example.com \
     WEBMAIL_URL=https://webmail.example.com ./install/install.sh
```
The installer is idempotent (re-run it to upgrade). It creates the `onwebs-panel` user, the PHP-FPM pool, the socket-activated root helper, nginx vhosts for both hostnames (self-signed certificate until DNS points to the server), the fail2ban jail, and the first owner. The owner's temporary password is written to `/root/.secrets/onwebs-panel-owner.txt` (mode 600) and is never printed.

After DNS points at the server:
```bash
sudo certbot --nginx -d admin.example.com -d panel.example.com
```

First login: open `https://ADMIN_HOST`, sign in as `admin` with the temporary password, choose a new password, then scan the QR code with an authenticator app (2FA is mandatory for owners).

### گزینه‌های نصب (نسخه‌ی ۱.۶) / Install options (v1.6)
همه اختیاری‌اند؛ بدون آن‌ها نصب مثل نسخه‌ی ۱.۵ است (همان فایل‌ها و همان vhost). گزینه‌ای که یک بار داده شود در `panel.json` می‌ماند و اجرای دوباره‌ی ساده‌ی نصب آن را نگه می‌دارد (مقدار داده‌شده در محیط همیشه برنده است).
All optional; without them the installer behaves as in v1.5 (same files, same vhost). An option given once is kept in `panel.json`, so a plain re-run keeps it (a value set in the environment always wins).

| متغیر / Variable | پیش‌فرض / Default | کار / Effect |
|---|---|---|
| `PANEL_PORT` | `443` | پنل فقط روی این پورت (IPv4 و IPv6)، بدون بلاک پورت ۸۰ و بدون default_server روی ۴۴۳؛ نام‌های ناشناس روی همین پورت رد می‌شوند. اگر vhost پنل را certbot مدیریت می‌کند و روی این پورت نیست، نصب پیش از هر تغییری متوقف می‌شود. Only this port, no port-80 block, no 443 default server; unknown names on it are refused. Stored as `admin_port`. The installer stops if another program (e.g. Webmin) holds the port, or if a certbot-managed panel vhost (always kept as it is) does not listen on it. |
| `PANEL_CERT`, `PANEL_KEY` | snakeoil | گواهی vhost پنل (مثلاً Let's Encrypt موجود). Certificate of the panel vhost. |
| `PANEL_DEFAULT_SERVER=0` | `1` | بلاک default_server (رد نام ناشناس) ساخته نمی‌شود، نه روی ۴۴۳ و نه روی `PANEL_PORT`؛ برای سروری که سایت پیش‌فرض دیگری دارد. No default_server block, neither on 443 nor on `PANEL_PORT`. |
| `ADMIN_ONLY=1` | `0` | فقط پنل مدیر؛ vhost نقش را admin ثابت می‌کند و `CLIENT_HOST` لازم نیست. Owner panel only (`CLIENT_HOST` optional). |
| `TRAFFIC_LOG=0` | `1` | مرحله‌ی لاگ ترافیک سایت‌ها اجرا نمی‌شود و هیچ vhost دیگری ویرایش نمی‌شود. Skips the per-site traffic log; no other vhost is edited. |
| `TRAFFIC_LOG=noq` | `1` | فقط قالب لاگ بدون query (`conf.d/00-onwebs-traffic-noq.conf`) و اسنیپت آن (`snippets/onwebs-traffic-noq.conf`) نصب می‌شود؛ هیچ vhost ای ویرایش نمی‌شود. روی سرور «فقط عامل» هم کار می‌کند. هر سایت را بعداً با `site.wire` وصل کنید (بخش «سایت‌ها»). اکانت‌ها و اپ‌های Node تازه هم از این به بعد همین اسنیپت را می‌گیرند (با `TRAFFIC_LOG=0` هیچ include ای، با `1` اسنیپت نسخه‌ی ۱.۱). Installs only the query-free log format and its snippet, edits no vhost (agent-only servers too); wire each site with `site.wire` (see «Sites»). New hosting accounts and Node apps then include this snippet (with `TRAFFIC_LOG=0` no include at all, with `1` the v1.1 one). اگر `nginx -t` در این مرحله خطا بدهد (حتی خطای قبلی nginx)، دو فایل برمی‌گردند و نصب با یک هشدار ادامه می‌یابد (عامل و بقیه‌ی مرحله‌ها نصب می‌شوند). If `nginx -t` fails at this step (also an nginx error that was there before), the two files are put back and the install goes on with a warning (the agent and later steps are still installed). |
| `F2B_PORT` | `http,https` (یا `PANEL_PORT`) | پورت jail ورود پنل در fail2ban. Port of the panel login jail. |
| `HOSTING=0` | `1` | `"hosting": false` در `panel.json`: همه‌ی امکانات میزبانی در سرویس root بسته است و ترمینال وب نصب نمی‌شود. All hosting features refused by the root helper; no web terminal. |
| `HOUSEKEEPING=1` | `0` (`1` با `AGENT_ONLY=1`، `HOSTING=0` یا `PANEL_PORT`) | پاک کردن نشست‌های کهنه‌ی پنل (`/etc/tmpfiles.d/onwebs-panel.conf`) و چرخش لاگ ورود و لاگ عملیات (`/etc/logrotate.d/onwebs-panel`؛ اگر قاعده‌ی دیگری از قبل این پوشه را بچرخاند اضافه نمی‌شود). مقدار `0` فایل‌های قبلی را پاک نمی‌کند. Session cleanup and log rotation files (not added when another logrotate rule already covers the folder); `0` never removes files installed before. |
| `AGENT_ONLY=1` | `0` | فقط سرویس root، جمع‌آورنده‌ی آمار و عامل راه دور؛ بدون PHP، nginx، jail و ترمینال (میزبانی خاموش). Root helper, collector and remote agent only. Needs `AGENT_CERT`, `AGENT_KEY` and `AGENT_ALLOW`. |
| `AGENT_PORT` | `10000` | پورت HTTPS عامل راه دور (۱۰۲۴ تا ۶۵۵۳۵؛ اگر برنامه‌ی دیگری مثل Webmin آن را گرفته باشد نصب متوقف می‌شود). HTTPS port of the agent; the installer stops if another program holds it. |
| `AGENT_CERT`, `AGENT_KEY` | — | گواهی و کلید HTTPS عامل (مثلاً Let's Encrypt همان سرور). Certificate chain and key of the agent. |
| `AGENT_ALLOW` | — (لازم / required) | فقط این IPها یا شبکه‌ها (با کاما) به عامل وصل شوند، هم در خود عامل و هم با فیلتر IP خود systemd، کنار دیوار آتش. بدون آن نصب انجام نمی‌شود؛ برای باز گذاشتن برای همه صریحاً `0.0.0.0/0,::/0` بدهید. Only these IPs/networks (comma-separated) may connect, checked by the agent and by systemd's IP filter, on top of the firewall. Required; `0.0.0.0/0,::/0` opens it explicitly. |

نصب کنار سایت‌های دیگر روی پورت دلخواه / Install beside other sites on a custom port:
```bash
sudo systemctl disable --now webmin    # if something else holds the port
sudo ADMIN_HOST=server.example.com ADMIN_ONLY=1 HOSTING=0 PANEL_PORT=10000 TRAFFIC_LOG=0 \
     PANEL_CERT=/etc/letsencrypt/live/server.example.com/fullchain.pem \
     PANEL_KEY=/etc/letsencrypt/live/server.example.com/privkey.pem \
     ADMIN_EMAIL=you@example.com ./install/install.sh
```
Then open `https://server.example.com:10000`.

**کوکی نشست روی نام مشترک / Session cookie on a shared host name:** مرورگرها کوکی‌های یک نام را به همه‌ی پورت‌های آن نام می‌فرستند. اگر روی همان نام (مثلاً `server.example.com:443`) سایت دیگری هست، آن سایت هم کوکی نشست پنل را می‌گیرد. برای همین: (۱) بهتر است پنل نام جدای خودش را داشته باشد (مثلاً `panel.server.example.com` با گواهی خودش)؛ نصب وقتی `ADMIN_HOST` نام سایت دیگری روی همین سرور باشد هشدار می‌دهد؛ (۲) وقتی پنل پورت جدا دارد، نشست به IP مرورگر هم بسته می‌شود (`"session_bind_ip"` در `panel.json`؛ پیش‌فرض روی پورت جدا روشن و روی ۴۴۳ خاموش است، مثل قبل)؛ (۳) در صورت امکان، در vhost آن سایت‌ها کوکی `__Host-owp_admin` را پیش از رسیدن به برنامه‌ها حذف کنید.
Browsers send a host name's cookies to every port of that name, so another site on the same name (e.g. `server.example.com:443`) receives the panel's session cookie. Prefer a host name of the panel's own (the installer warns when `ADMIN_HOST` is also another site on the server); while the panel has its own port its session is also tied to the browser's IP address (`"session_bind_ip"` in `panel.json`: on by default with a custom port, off on 443 as before); if you can, strip the `__Host-owp_admin` cookie in those sites' proxied locations.

The `onwebs_app` / `onwebs_conn` nginx limit zones are added in `/etc/nginx/conf.d/onwebs-zones.conf` only when the server does not define them already. All `apt-get` calls run with `NEEDRESTART_SUSPEND=1`, so no other service is restarted by the install.

سروری که فقط از پنل یک سرور دیگر مدیریت می‌شود / A server managed from another server's panel: `sudo AGENT_ONLY=1 AGENT_ALLOW=<panel server IP> AGENT_CERT=… AGENT_KEY=… ./install/install.sh` (see «صفحه‌ی سرور و چند سرور / Server page and multi-server» below).

Root CLI: `sudo onwebs-panelctl <op> '<json args>'` calls the helper directly; `sudo -u onwebs-panel php /opt/onwebs-panel/bin/cli.php reset-2fa <user>` resets a lost 2FA (TOTP and all passkeys of that user).

## پیکربندی / Configuration
- `/etc/onwebs-panel/panel.json` — hostnames, admin email, `webmail_url`; v1.6: `admin_port` (panel port when not 443), `"hosting": false` (hosting switched off, enforced by the root helper), `"session_bind_ip"` (true/false: the owner/client session is also tied to the browser's IP; default true when `admin_port` is set, false on 443), `install` (remembered install options)
- v1.6, optional: `/etc/onwebs-panel/server.json` (root, 0644, no secrets) — the server page, see below; `/etc/onwebs-panel/agent.secret` (root, 0600) — the agent's shared secret, made by the installer; `/etc/onwebs-panel/remotes/<name>.secret` (root, 0600) — the copy of another server's agent secret on the panel server
- `/etc/onwebs-panel/accounts.json` (600) — account registry. Accounts created in the panel are added automatically. To bring existing sites under the panel, add them by hand; see `install/accounts.example.json`.
- Email tab: put the mail API token at `/etc/onwebs-mail/api/onwebs-panel.token` (root:onwebs-panel 0640). Each client call is scoped to that account's `mail_domains`. The panel calls the mail API itself (not through the root helper); with `"hosting": false` it refuses to, and such a server should have no token file at all.

## صفحه‌ی سرور و چند سرور / Server page and multi-server
### server.json
پنل فقط چیزهایی را نشان می‌دهد و فقط کارهایی را انجام می‌دهد که در `/etc/onwebs-panel/server.json` آمده است. فایل مال root با دسترسی 0644 است و رمزی در آن نیست. نبودن فایل یعنی رفتار قبلی پنل (بدون منوی «سرور»). فایل هر بار سخت‌گیرانه بررسی می‌شود؛ هر اشتباه کل فایل را نامعتبر می‌کند و پیامش بالای داشبورد و صفحه‌ی سرور می‌آید (چیزی حدس زده یا نادیده گرفته نمی‌شود). سرویس root آن را می‌خواند، نه PHP.
The panel shows, and acts on, only what `/etc/onwebs-panel/server.json` lists (root-owned, 0644, no secrets). No file = no server page and the old behaviour. The file is validated strictly on every read; any mistake invalidates the whole file and the reason is shown on the dashboard and the server page. Only the root helper reads it.

```json
{
  "name": "app1",
  "label": "سرور اصلی",
  "services": [
    {"unit": "nginx.service", "label": "nginx", "group": "پایه", "restart": true, "logs": true},
    {"unit": "my-api.service", "label": "API", "group": "برنامه", "restart": true, "stop": false, "logs": true},
    {"unit": "my-worker.service", "label": "صف کارها", "group": "برنامه", "restart": true, "stop": true, "logs": true},
    {"unit": "my-export.timer", "label": "خروجی شبانه", "group": "تایمرها", "restart": true, "logs": true},
    {"unit": "certbot.timer", "label": "تمدید گواهی", "group": "تایمرها", "logs": true}
  ],
  "containers": {"incus": true, "actions": ["restart", "start"], "allow": ["*"]},
  "disks": ["/", "/data"],
  "sites": [
    {"host": "app.example.com", "label": "اپ اصلی"},
    {"host": "example.com", "label": "سایت", "aliases": ["www.example.com"], "url": "https://example.com/fa/"}
  ],
  "remotes": [
    {"name": "db1", "label": "سرور داده", "url": "https://db1.example.com:10000",
     "secret_file": "/etc/onwebs-panel/remotes/db1.secret", "ca_file": null}
  ]
}
```

| کلید / Key | معنی / Meaning |
|---|---|
| `name` | نام کوتاه این سرور: حروف کوچک انگلیسی، عدد و `-` (حداکثر ۳۲). Short name: `[a-z0-9-]`, max 32. |
| `label` | نام نمایشی (حداکثر ۶۰ نویسه، بدون `<>"'` و بک‌تیک). Display name, max 60 characters. |
| `services[]` | تا ۲۰۰ مورد. `unit` باید به `.service` یا `.timer` ختم شود؛ `label` و `group` نمایشی‌اند؛ `restart` (روشن کردن و راه‌اندازی دوباره)، `stop` (خاموش کردن) و `logs` (نمایش لاگ) همه پیش‌فرض `false`. برای تایمر، لاگ و رم و CPU مال سرویسی است که تایمر اجرا می‌کند و خطای آخرین اجرای آن تایمر را «ناموفق» نشان می‌دهد. nginx همیشه اول با `nginx -t` آزمایش و بعد reload می‌شود. Up to 200; `unit` ends in `.service` or `.timer`; `restart` (start + restart), `stop` and `logs` default to false; a timer shows the logs, memory and CPU of the service it triggers and turns "failed" when that run failed; nginx is always tested with `nginx -t` and reloaded. Never enable/disable. For a job run by a timer, list the `.timer` (its one-shot `.service` is "inactive" between runs and would look stopped). |
| `containers` | `incus: true` کانتینرهای Incus را نشان می‌دهد (نام، وضعیت، CPU، رم، IPv4؛ تنظیمات کانتینر هرگز خوانده نمی‌شود)؛ `actions` زیرمجموعه‌ای از `restart`, `start`, `stop`؛ `allow` فهرست نام‌ها یا `["*"]`. Incus containers; `actions` ⊆ restart/start/stop; `allow` names or `["*"]`. |
| `disks` | تا ۱۶ نقطه‌ی mount (مسیر مطلق). فقط statvfs خوانده می‌شود (فضا و inode)؛ هیچ پوشه‌ای پیمایش نمی‌شود. مسیری که mount نیست «وصل نیست» نشان داده می‌شود. Up to 16 mount points; statvfs only (bytes + inodes), never a walk; an unmounted path shows "not mounted". |
| `sites[]` | (اختیاری، v1.6) تا ۶۴ سایت موجود که اکانت میزبانی نیستند و بازدیدشان شمرده می‌شود: `host` نام کامل با حروف کوچک، `aliases` تا ۱۶ نام دیگر که در آمار همان سایت جمع می‌شوند، `label` نمایشی، `url` اختیاری (فقط http/https، پیش‌فرض `https://host/`). هیچ نامی دو بار نمی‌آید. وجود کلید `sites` (حتی خالی) منوی «سایت‌ها» را روشن می‌کند؛ برای دیدن سایت‌های سرورهای دیگر روی پنل اصلی هم این کلید لازم است. نامی که در اکانت‌ها هم هست همان آمار اکانت را نشان می‌دهد. Up to 64 existing sites (not hosting accounts) whose visits are counted: `host` lower-case, up to 16 `aliases` counted into the same site, `label`, optional http(s) `url`. No name twice. The key (even an empty list) turns the «سایت‌ها» page on — on the panel server too, to see the remotes' sites. |
| `remotes[]` | تا ۸ سرور دیگر: `name` یکتا، `url` فقط `https://host[:port]`، `secret_file` فایل root با دسترسی 0600، `ca_file` اختیاری (CA خصوصی، فایل root که فقط root در آن بنویسد؛ وگرنه CAهای سیستم) — نام سرور همیشه با گواهی چک می‌شود. Up to 8 other servers; `url` https only; `secret_file` root-owned 0600; optional `ca_file` (root-owned, writable only by root), otherwise the system CAs; the host name is always verified. |

The collector also records each listed service (for a timer: the service it starts), each Incus container (`ct:<name>`, from `/sys/fs/cgroup/lxc.payload.<name>`) and the listed disks' bytes and inodes every minute, for the reports and forecasts.

**لاگ‌ها / Logs:** در لاگی که صفحه‌ی سرور نشان می‌دهد، مقدارهایی که شبیه کلید و رمزند پوشانده می‌شوند (`?k=`، `key=`، `token=`، `password=`، سرآیند `Authorization` و `Bearer` و مانند آن‌ها). این فقط لایه‌ی دوم است: برای سرویسی که لاگ دسترسی با کلید در نشانی می‌نویسد (مثلاً یک API پشت uvicorn)، تا journal آن را بررسی نکرده‌اید `"logs": true` نگذارید؛ لاگ سرور دوم به پنل سرور اول هم می‌رسد.
In the logs shown on the server page, values that look like keys or passwords are masked (`?k=`, `key=`, `token=`, `password=`, `Authorization`/`Bearer`, …). That is a second layer only: do not set `"logs": true` for a service whose access log carries keys in URLs (e.g. an API behind uvicorn) before you have checked its journal; a remote server's logs reach the other server's panel too.

### سایت‌ها و لاگ ترافیک بدون query / Sites and the query-free traffic log
۱. یک بار نصب‌کننده را با `TRAFFIC_LOG=noq` اجرا کنید (گزینه در `panel.json` می‌ماند). فقط دو فایل اضافه می‌شود: قالب `ow_traffic_noq` در `/etc/nginx/conf.d/00-onwebs-traffic-noq.conf` (با پیشوند `00-` تا nginx آن را پیش از server block های فایل‌های دیگر conf.d بخواند؛ server block ای که در خود nginx.conf و بالاتر از include پوشه‌ی conf.d باشد نمی‌تواند این لاگ را بگیرد) و اسنیپت `access_log /var/log/nginx/ow-traffic.log ow_traffic_noq …` در `/etc/nginx/snippets/onwebs-traffic-noq.conf`. در این قالب مسیر، `$request_uri` بریده‌شده در اولین `?` (یا `?` کدشده: `%3F`) است (مسیری که مرورگر خواسته، قبل از هر rewrite) و ارجاع‌دهنده تا اولین `?`، `#` یا `%3F`؛ پس هیچ query string ای (مثلاً `?k=…`) هرگز در لاگ نوشته نمی‌شود.
Run the installer once with `TRAFFIC_LOG=noq`. It only adds the `ow_traffic_noq` format (`conf.d/00-…`, read before the server blocks of other conf.d files; a server block in nginx.conf above the conf.d include cannot use it) and the snippet; the path is `$request_uri` cut at the first `?` or encoded `%3F` (what the browser asked for, before any rewrite) and the referer is cut at the first `?`, `#` or `%3F`, so no query string is ever logged. The parser reads both this and the classic `ow_traffic` format.

۲. سایت را در `"sites"` بخش `server.json` بنویسید و بعد آن را وصل کنید (فقط root، از خط فرمان؛ پنل و عامل راه دور اجازه‌ی این کار را ندارند):
List the site in `"sites"`, then wire it (root shell only; the panel and the remote agent are refused):
```bash
sudo onwebs-panelctl site.wire '{"host": "app.example.com", "dry": true}'   # report only, nothing written
sudo onwebs-panelctl site.wire '{"host": "app.example.com"}'
sudo onwebs-panelctl site.unwire '{"host": "app.example.com"}'               # takes it out again
```
`site.wire` همه‌ی بلاک‌های `server` فعال (هر پورت، چند بلاک در یک فایل، فایل‌های symlink در sites-enabled) را که `server_name` آن‌ها این نام را دارد پیدا می‌کند (از روی `nginx -T`، فقط فایل‌های زیر `/etc/nginx`) و درست بعد از خط `server_name` یک خط `include snippets/onwebs-traffic-noq.conf;` می‌گذارد، اگر نباشد. هیچ خط دیگری عوض نمی‌شود. چون یک `access_log` در بلاک، لاگ‌های به‌ارث‌رسیده از سطح http را از کار می‌اندازد، بلاکی که `access_log` خودش را ندارد همان خط(های) سطح http را هم با برچسب `# onwebs-panel site.wire: inherited log kept` می‌گیرد تا لاگ قبلی سایت قطع نشود. بلاک دارای `access_log off`، و بلاکی که `{` یا `}` یا دستور نیمه‌تمامی روی خط `server_name` دارد دست نمی‌خورد (گزارش می‌شود). `access_log` ای که از فایل include‌شده‌ی داخل بلاک می‌آید هم لاگ خود بلاک حساب می‌شود (پس لاگ سطح http به آن اضافه نمی‌شود)؛ اگر فایل include‌شده در خروجی `nginx -T` نباشد بلاک دست نمی‌خورد. اگر نام در `sites` باشد، سایت با همه‌ی نام‌هایش (`host` و `aliases`) وصل می‌شود، هر کدام را که بدهید. خط `include` لاگ نسخه‌ی ۱.۱ (که query را می‌نویسد) با اسنیپت بدون query عوض می‌شود و `site.unwire` همان خط قبلی را برمی‌گرداند. server های داخل `stream {}` و `mail {}` دست نمی‌خورند. پیش از تغییر از هر فایل نسخه‌ای در پوشه‌ای تازه برای همان اجرا (`/root/rollback/panel/<time>.<µs>-<pid>-site.wire/`) گرفته می‌شود؛ بعد `nginx -t`؛ اگر خطا بدهد همه‌ی فایل‌ها برگردانده می‌شوند (و در هر پیام خطا مسیر نسخه‌ها هست)، وگرنه nginx فقط reload می‌شود؛ اگر reload خطا بدهد فایل‌ها عوض‌شده می‌مانند (از `nginx -t` گذشته‌اند) و پاسخ `reload_error` و مسیر نسخه‌ها را دارد. `site.unwire` دقیقاً همان خط‌ها را برمی‌دارد.
پیش از وصل کردن روی سروری که query در هیچ لاگی نباید نوشته شود، اول `dry` را بزنید و `inherited_log` و `kept_logs` هر بلاک را بخوانید: اگر لاگ سطح http همان پیش‌فرض nginx (`/var/log/nginx/access.log` با قالب combined که `$request` را با query می‌نویسد) باشد، بلاک‌های بدون `access_log` خودشان امروز هم query را آنجا می‌نویسند؛ `site.wire` آن را همان‌طور نگه می‌دارد (چیزی اضافه نمی‌کند) ولی بهتر است پیش از آن یک `access_log` بدون query برای آن بلاک‌ها یا سطح http گذاشته شود.
`site.wire` finds every enabled server block (all ports, several blocks per file, symlinked sites-enabled; read from `nginx -T`, files under `/etc/nginx` only) whose `server_name` has the name and adds `include snippets/onwebs-traffic-noq.conf;` right after the `server_name` line, if absent; no other line changes. A block-level `access_log` replaces the inherited http-level ones, so a block without its own `access_log` also gets those line(s), marked `# onwebs-panel site.wire: inherited log kept`, to keep the site's existing log. Blocks with `access_log off`, or with `{`/`}` or an unfinished directive on the `server_name` line are left alone and reported. An `access_log` from a file included inside the block counts as the block's own (so no http-level line is copied in); a block whose included file is not in the `nginx -T` output is left alone. A name listed in `sites` is wired with all the site's names (`host` and `aliases`), whichever is given. A v1.1 traffic include (it logs the query string) is swapped for the query-free snippet, and `site.unwire` puts it back. `server` blocks inside `stream {}`/`mail {}` are never touched. Every changed file is copied first, into a new folder per run (`/root/rollback/panel/<time>.<µs>-<pid>-site.wire/`); then `nginx -t` — on failure every file is restored (every error names the copies), on success nginx is reloaded; a failed reload leaves the files changed (they passed `nginx -t`) and the answer has `reload_error` and the copies. `site.unwire` removes exactly those lines. On a server where no query may be logged anywhere, run the dry run first and read `inherited_log` and each block's `kept_logs`: when the http level uses nginx's default `/var/log/nginx/access.log` (combined, which logs `$request` with the query), blocks without an `access_log` of their own already write queries there today; `site.wire` keeps that as it is, so give those blocks or the http level a query-free `access_log` first. A `location` with its own `access_log` keeps its own logging (those requests are not counted); a redirect (301/302/303/307/308) of a site is counted as a request, not as a page view.

### چند سرور با عامل راه دور / Multi-server with the remote agent
سرور A پنل کامل دارد؛ سرور B فقط عامل. عامل روی B با کاربر بی‌دسترسی `onwebs-panel` اجرا می‌شود، فقط HTTPS می‌پذیرد، هر درخواست را با HMAC-SHA256 (کلید مشترک، زمان ±۶۰ ثانیه، nonce یک‌بارمصرف) بررسی می‌کند و فقط این کارها را به سرویس root همان سرور می‌دهد: `sys.health`، `metrics.sys/net/spark/rows`، `f2b.status`، `srv.list`، `srv.logs`، `srv.action`، `ct.action` (هیچ کار اکانت، فایل یا دیتابیسی). اینکه کدام سرویس یا کانتینر روی B قابل دیدن و دستکاری است را `server.json` خود B تعیین می‌کند. هر فراخوانی در هر دو طرف در لاگ عملیات (audit) با نام `remote:<A>` ثبت می‌شود و عامل هر درخواست را در journal می‌نویسد (`journalctl -u onwebs-agent`).
عامل فقط از IPهای `AGENT_ALLOW` اتصال می‌پذیرد (در خود عامل و با فیلتر IP خود systemd)، از هر IP حداکثر ۴ اتصال هم‌زمان و از همه ۱۶، و هر اتصال باید دست‌دادن TLS و کل درخواست را در ۲۰ ثانیه تمام کند. درخواستی که پیش از آخرین شروع عامل امضا شده رد می‌شود (بعد از ری‌استارت هم تکرار درخواست ممکن نیست). پنل برای خواندن حداکثر ۲۰ ثانیه و برای کار (راه‌اندازی دوباره، روشن، خاموش) حداکثر ۶۰ ثانیه منتظر پاسخ می‌ماند؛ اگر کار طول بکشد، پیام می‌گوید ممکن است آنجا هنوز ادامه داشته باشد.
Server A runs the full panel; server B only the agent. The agent runs as the unprivileged `onwebs-panel` user under a hardened systemd unit, accepts HTTPS only from `AGENT_ALLOW` (in the agent and through systemd's IP filter), at most 4 connections at a time per address and 16 in all, each with 20 s for the TLS handshake and the whole request; it checks every request (HMAC-SHA256 over `ts|nonce|sha256(body)`, ±60 s, single-use nonce, refused when signed before the agent last started, 64 KB body limit, per-IP rate limit and lockout) and passes only the allowlisted ops above to B's root helper with the actor `remote:<A> <user>`. B's own `server.json` decides what can be seen and acted on there. Both sides audit every action; the agent logs each call to the journal. The panel gives a remote read 20 s and an action 60 s in all (a slow or dripping remote cannot hold a page), and its answers are checked for shape before the pages print them.

۱. روی B / On B (Webmin or anything else on the port must be stopped first):
```bash
sudo systemctl disable --now webmin          # only if it holds the port
sudo AGENT_ONLY=1 AGENT_PORT=10000 AGENT_ALLOW=<IP of A> \
     AGENT_CERT=/etc/letsencrypt/live/b.example.com/fullchain.pem \
     AGENT_KEY=/etc/letsencrypt/live/b.example.com/privkey.pem ./install/install.sh
sudo ufw allow from <IP of A> to any port 10000 proto tcp
```
نصب کلید مشترک را در `/etc/onwebs-panel/agent.secret` می‌سازد (root، 0600) و هرگز چاپ نمی‌کند. گواهی و کلید با `LoadCredential` به عامل داده می‌شوند؛ برای گواهی Let's Encrypt یک deploy hook عامل را بعد از تمدید دوباره راه می‌اندازد. یک `server.json` هم برای B بنویسید (بدون `remotes`).
The installer creates the shared secret in `/etc/onwebs-panel/agent.secret` (root, 0600) and never prints it. Certificate and key reach the agent through systemd `LoadCredential`; for a Let's Encrypt certificate a deploy hook restarts the agent after renewal. Write a `server.json` for B too (without `remotes`).

۲. روی A کلید را بدون نمایش روی صفحه کپی کنید / On A, copy the secret without showing it:
```bash
sudo install -d -m 700 /etc/onwebs-panel/remotes
sudo sh -c "umask 077; ssh root@b.example.com cat /etc/onwebs-panel/agent.secret > /etc/onwebs-panel/remotes/b.secret"
```
۳. در `server.json` سرور A بخش `remotes` را اضافه کنید (`"url": "https://b.example.com:10000"`, `"secret_file": "/etc/onwebs-panel/remotes/b.secret"`). کلید جابه‌جایی سرور در داشبورد، گزارش‌ها و صفحه‌ی سرور ظاهر می‌شود. ساعت دو سرور باید هماهنگ باشد (NTP).
Add the `remotes` entry to A's `server.json`; the server switch appears on the dashboard, reports and server page. Both clocks must be in sync (NTP).

v1.6، بخش سایت‌ها و «همه»: عامل سه کار فقط‌خواندنی دیگر هم می‌پذیرد: `srv.overview` (همه‌ی اعداد کارت آن سرور در یک فراخوانی)، `site.list` و `site.visits`؛ `site.wire`/`site.unwire` هرگز. برای نمای «همه»، پنل A با `srv.overall` از همه‌ی سرورها هم‌زمان می‌پرسد؛ پاسخ ۳۰ ثانیه نگه داشته می‌شود (همه‌ی صفحه‌های «همه» از همان استفاده می‌کنند)، سروری که جواب نداد تا یک دقیقه و سروری با عامل قدیمی تا ۵ دقیقه دوباره پرسیده نمی‌شود. اگر عامل B هنوز نسخه‌ی قبلی باشد کارتش قرمز می‌شود با پیام «نسخه‌ی قدیمی»؛ همین نسخه را با `AGENT_ONLY=1` روی B هم نصب کنید.
**ترتیب به‌روزرسانی: اول عامل‌ها (سرورهای B)، بعد پنل A.** عامل قدیمی هر کار ناشناخته را (حتی با امضای درست) یک «رد» حساب می‌کند و پس از ۲۰ رد در ۱۰ دقیقه IP پنل را ۱۰ دقیقه می‌بندد؛ عامل این نسخه کار ناشناخته‌ی امضاشده را با 403 رد می‌کند ولی نمی‌شمارد، و پنل این نسخه هم بعد از اولین «نسخه‌ی قدیمی» تا مدتی دوباره نمی‌پرسد.
v1.6 sites and «همه»: the agent also accepts three read-only ops, `srv.overview` (everything a server card needs, one call), `site.list` and `site.visits` — never `site.wire`/`site.unwire`. For «همه» the panel server asks all servers at once with `srv.overall`; the answer is kept 30 s (every «همه» page uses it), a server that did not answer is not asked again for a minute and one with an older agent for 5 minutes. An agent of an older version gives a red card saying so; update B with the same `AGENT_ONLY=1` install. **Update the agents (servers B) before the panel (A):** an older agent counts a signed but unknown op as a refusal and blocks the panel's address for 10 minutes after 20 of them in 10 minutes; this agent refuses it with 403 without counting it, and this panel stops asking a server with an older agent for a while after the first such answer.

## تست / Tests
`tests/e2e.py` is a full end-to-end test (about 195 checks: login, 2FA, passkeys with a software authenticator, CSRF, account lifecycle, isolation and escape attempts, files, trash, URL manager, plans and limits, Node apps, caches, reports, web terminal, databases, cron, email, rate limits). It creates a throwaway account and cleans up after itself. Run it as root on the server after copying `tests/e2e.local.example.json` to `tests/e2e.local.json` and filling in an existing account to test isolation against:
```bash
sudo python3 -I tests/e2e.py
```

`tests/server_test.py` (v1.6) checks the server page and the multi-server path and is **safe on a production server with hosting off**: it creates no accounts, users, volumes, vhosts or databases. It adds a temporary owner `owptest…` (`cli.php test-owner`, with a TOTP secret it computes), signs in over the panel's host and port, checks the Origin rules (another port or host → 400, the panel's own origin → OK), that the root helper refuses hosting operations when hosting is off, renders `/server`, calls `srv.list` / `srv.logs` / `f2b.status`, and for each remote server calls `sys.health`, `srv.list`, `srv.logs` and `f2b.status` through the helper and the agent directly with a good signature (OK) and with a bad signature, a replayed nonce, a stale timestamp and a non-allowlisted op (all refused); a server-page form shown for another server is refused. It starts and restarts a unit only if `server.json` lists one named `owp-test-*.service` (run as a throwaway transient unit, e.g. add `{"unit": "owp-test-dummy.service", "label": "test", "restart": true, "logs": true}` while testing). It deletes the temporary owner at the end.
`tests/server_test.py` صفحه‌ی سرور و ارتباط چند سرور را می‌آزماید و روی سرور اصلی با میزبانی خاموش بی‌خطر است (هیچ اکانت، کاربر سیستمی، دیسک، vhost یا دیتابیسی نمی‌سازد؛ فقط یک مدیر موقت که آخر کار پاک می‌شود):
```bash
sudo python3 -I tests/server_test.py            # options: --host, --port, --no-remote
```
هر اجرا به هر سرور دیگر چند درخواست عمداً نادرست می‌فرستد؛ عامل بعد از ۲۰ رد شمرده‌شده در ۱۰ دقیقه آن IP را ۱۰ دقیقه می‌بندد. عامل این نسخه از هر اجرا فقط ۳ رد می‌شمارد (تکرار nonce، امضای نادرست، زمان کهنه؛ کار ناشناخته با 403 رد می‌شود ولی شمرده نمی‌شود)، پس در ۱۰ دقیقه بیش از ۶ بار اجرا نکنید (یا `--no-remote`). عامل قدیمی‌تر هر کار ناشناخته را هم می‌شمارد: تست آن را با یک درخواست (`srv.overview`) می‌شناسد، گزارش می‌دهد و بقیه‌ی بررسی‌های آن سرور را انجام نمی‌دهد؛ پس اول عامل‌ها را به‌روز کنید.
Each run makes deliberately refused calls to every remote agent; the agent blocks an address for 10 minutes after 20 counted refusals in 10 minutes. An agent of this version counts 3 per run (replayed nonce, bad signature, stale time; an op it does not know is refused with 403 but not counted), so run it at most 6 times in 10 minutes (or use `--no-remote`). An older agent counts unknown ops too: the test finds it with one call (`srv.overview`), reports it and skips that server's other checks, so update the agents first.

Counting change in v1.6 part C, also without `"sites"`: when the collector finds a new sub-folder service of a domain, it reads the last 40 days of rotated traffic logs again for that service only; before, that back-fill counted the whole domain a second time (an old double count, now fixed).

v1.6 sites and all-servers checks in the same script: `site.list`, `/sites` and `/sites/view` show every site of `server.json`; `srv.overview` here and through each remote; `srv.overall` answers for every server and the «همه» dashboard, reports, server and sites pages render; `site.wire`/`site.unwire` are refused for the panel user (as PHP and the agent call) and by every agent, and run only as a dry run as root (nothing written); a synthetic `ow_traffic_noq` line is fed straight to the parser function in memory (the live log and the metrics database are never touched).

`tests/site_wire_test.py` needs no root and no server (runs on a laptop): `site.wire`/`site.unwire` on sample configs with several server blocks (exact insertions, idempotent, byte-for-byte restore, refusals, a site with its aliases, logs from included files, the v1.1 swap, lines never split, stream/mail servers, nginx's glob), the inherited http-level logs from a fake `nginx -T`, `site.wire` on real files in a temporary `/etc/nginx` with `nginx`/`systemctl` stubbed (rollback copies, restore after a failed `nginx -t`, a failed reload), `srv.overall`'s cache and pause, the parser on both log formats, `sites` validation, the op allowlists, and — when `nginx` is installed — `nginx -t` on the wired samples with the shipped format and snippet, plus a real nginx on 127.0.0.1 that must never write a query string or a referer query into the log (also `%3F`); and the answers of another server (`srv.overview`, `site.list`, `site.visits`) rebuilt with the types the pages read:
```bash
python3 tests/site_wire_test.py
```

## License
MIT — see `LICENSE`. Made by Vira Web Aria (OnWebs), https://onwebs.ir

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
- **اپ‌های Node.js:** ساخت سرویس Node با دامنه، پورت خودکار، env، لاگ، npm و ری‌استارت؛ با کاربر خود اکانت و سقف رم پکیج. با لمس فایل `tmp/restart.txt` داخل پوشه‌ی اپ، اپ خودکار ری‌استارت می‌شود (مثل Passenger).
- **مدیریت کش:** پاک کردن کش وردپرس/Laravel/Next.js و تازه کردن OPcache.
- **ترمینال وب:** فقط برای مدیر، روی هر اکانت با کاربر خود همان اکانت (هرگز root)؛ مشتری فقط اگر مدیر برای اکانتش باز کند (بستن دسترسی، ترمینال باز مشتری را فوراً می‌بندد). کد دومرحله‌ای تازه، بلیت یک‌بارمصرف، بسته شدن بعد از بیکاری و ثبت کامل جلسه.

- **زیرسرویس‌ها:** اپ‌های جدایی که در زیرپوشه‌ی یک دامنه هستند (مثل `example.com/app/login`) خودکار پیدا می‌شوند و در URL Manager کارت جدا، لینک صفحه‌ی ورود، بازدید و ترافیک جدا دارند؛ می‌شود اسم و صفحه‌ی ورود را عوض کرد، مخفی کرد یا زیرپوشه را دستی ثبت کرد.

- **ترافیک کل سرور:** ورودی و خروجی کارت شبکه‌ی عمومی (نه فقط سایت‌ها) با نمودار ۲۴ ساعت، ۷ روز و ۳۰ روز، جمع هر بازه، و جمع هر ماه شمسی از روز ۱ ماه (مرز ماه نیمه‌شب تهران). شمارنده‌ها بعد از ری‌استارت سرور هم درست ادامه می‌دهند.

**v1.5 (English):** whole-server network traffic on the dashboard: RX/TX of the public interfaces (lo, docker, veth, tun… skipped) sampled every minute from /proc/net/dev byte counters (reboot/counter-reset safe), 24h/7d/30d charts with totals, Jalali-month totals counted from day 1 at Tehran midnight; collection start date is shown, nothing before it is invented. Disk-full forecast now uses the median daily change, so one-off jumps don't set the trend.

**v1.4 (English):** sub-folder services: separate apps living in sub-folders of a container domain are detected (index/login page, front-controller probe), listed in the URL Manager as their own cards with entry link, visits and traffic (back-filled from rotated logs, never double-counted in totals); rename, change entry page, hide, or register a folder by hand.

**v1.3 (English):** passkey (WebAuthn) sign-in: password-less login, passkey as the second step after the password, passkey to unlock the web terminal; up to 3 named passkeys per user on the security page (adding one needs the current password); passkey failures feed the fail2ban jail.

**v1.1 (English):** usage charts and capacity forecast; per-domain visit analytics from nginx logs; hosting plans enforced with systemd slices; URL Manager; two-step delete with Trash; Node.js apps as hardened systemd units; cache management; web terminal (xterm.js; owner-only by default, opened per account for a client by the owner; runs as the account user behind a fresh TOTP code, one-time ticket, idle timeout, recorded).

**v1.7 (English):** isolated containers for reselling: tick "container" when creating an account and its Apache, PHP master, Node apps, cron jobs and shells all run as its own user in one systemd slice (hard RAM/CPU/process caps) inside a sandbox (`helper/box-sandbox.conf`: private /tmp, /dev, IPC and user namespace, read-only system, no other home folder or process visible). One space cap covers files + databases; an nftables rule set limits what a container may reach on the server and blocks outgoing port 25. nginx, MariaDB and the kernel stay shared; this is not a VM. Command line: `sudo ow-box` (shell, run, put, domain, node, db, import, ssl, logs). Isolation test: `tests/box.py`.

**Security fix in v1.7 — please upgrade:** SQL import ran the `mariadb` client as root, so a panel client could run shell commands as root with `\!` in an uploaded SQL file. The client now runs with `--sandbox` as the account's own user (needs a MariaDB client with `--sandbox`, e.g. 10.11.8+). Site logs in an account's home are now read as that account's user.

**v1.6 (English):** a Node app restarts when `<app dir>/tmp/restart.txt` is touched (debounced, one restart per burst; stopped or suspended apps are not started); system accounts can live outside `/home` (`"system": true` with an absolute `"home"` in accounts.json, e.g. `/srv/<user>`), and disk and file views use that folder.

### نسخه‌ی ۱.۲ / Version 1.2
- نمای کارتی URL Manager با نمودار کوچک بازدید جلوی هر دامنه، بنر خلاصه (بازدید، ترافیک، موارد نیازمند توجه)، مرتب‌سازی و جستجو.
- نمودار رم و بازدید جلوی هر اکانت و هر سرویس در داشبورد و گزارش‌ها.
- خروجی CSV (سازگار با اکسل): کل سرور، سایت‌ها، سرویس‌ها، سری زمانی سرور، و جدا برای هر اکانت و هر دامنه.
- سوییچر اکانت در منوی کناری: مدیر با یک کلیک وارد پنل هر مشتری می‌شود و برمی‌گردد.

**v1.2 (English):** card-style URL Manager with a per-domain sparkline, per-account and per-service charts, CSV export (whole server / per account / per domain), and a sidebar workspace switcher for jumping into any client's panel.

## امنیت / Security model
- The PHP app runs as its own unprivileged user in its own PHP-FPM pool (`open_basedir`, `exec`-family disabled, no URL fopen). It never runs as root.
- Privileged work goes to `helper/paneld.py` over a Unix socket (systemd socket activation, `SO_PEERCRED` check). Strict allowlist of operations, regex validation of every argument, a global lock, audit log with secrets redacted, and every config file is copied to `/root/rollback/panel/<time>/` before it is changed.
- File and cron operations run in a child process that drops to the site user's uid/gid; paths are confined with `realpath`, symlinks are not followed for delete/rename.
- Argon2id passwords, passkeys (WebAuthn, up to 3 per user, user verification required, own verifier with no third-party code: ES256/RS256, origin + RP id + signature counter checks) for password-less sign-in or as the second step, TOTP 2FA (replay-protected); owners must have a passkey or TOTP, CSRF token + Origin check, `__Host-` cookies (Secure, HttpOnly, SameSite=Strict), strict CSP with no inline code, no external CDN or fonts, rate limits in the app plus nginx, and a fail2ban jail on panel logins.

## نیازمندی‌ها / Requirements
- Ubuntu 24.04, root access
- nginx in front; Apache 2 on `127.0.0.1:8080` for PHP sites (PHP-FPM per account); `php8.3-fpm` (+ optional `php7.4-fpm`) with `php8.3-sqlite3`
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

Root CLI: `sudo onwebs-panelctl <op> '<json args>'` calls the helper directly; `sudo -u onwebs-panel php /opt/onwebs-panel/bin/cli.php reset-2fa <user>` resets a lost 2FA (TOTP and all passkeys of that user).

## پیکربندی / Configuration
- `/etc/onwebs-panel/panel.json` — hostnames, admin email, `webmail_url`
- `/etc/onwebs-panel/accounts.json` (600) — account registry. Accounts created in the panel are added automatically. To bring existing sites under the panel, add them by hand; see `install/accounts.example.json`.
- Email tab: put the mail API token at `/etc/onwebs-mail/api/onwebs-panel.token` (root:onwebs-panel 0640). Each client call is scoped to that account's `mail_domains`.

## تست / Tests
`tests/e2e.py` is a full end-to-end test (about 195 checks: login, 2FA, passkeys with a software authenticator, CSRF, account lifecycle, isolation and escape attempts, files, trash, URL manager, plans and limits, Node apps, caches, reports, web terminal, databases, cron, email, rate limits). It creates a throwaway account and cleans up after itself. Run it as root on the server after copying `tests/e2e.local.example.json` to `tests/e2e.local.json` and filling in an existing account to test isolation against:
```bash
sudo python3 -I tests/e2e.py
```

## License
MIT — see `LICENSE`. Made by Vira Web Aria (OnWebs), https://onwebs.ir

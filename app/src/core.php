<?php
// OnWebs Panel — core: config, storage, sessions, CSRF, auth, TOTP, root-helper client, formatting.
declare(strict_types=1);

const PANEL_VERSION = '1.7.0';
const PANEL_STATE = '/var/lib/onwebs-panel';
const PANEL_DB = PANEL_STATE . '/panel.db';
const PANEL_XFER = PANEL_STATE . '/xfer';
const PANEL_BRAND_DIR = '/var/lib/onwebs-panel-brand';
const PANEL_AUTH_LOG = '/var/log/onwebs-panel/auth.log';
const PANEL_CONF = '/etc/onwebs-panel/panel.json';
const HELPER_SOCK = '/run/onwebs-panel/helper.sock';

// ---------- config & storage ----------
function conf(): array {
    static $c = null;
    if ($c === null) {
        $c = is_readable(PANEL_CONF) ? (json_decode((string)file_get_contents(PANEL_CONF), true) ?: []) : [];
    }
    return $c;
}

function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    $pdo = new PDO('sqlite:' . PANEL_DB, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;');
    $pdo->exec("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, role TEXT NOT NULL, account TEXT,
        name TEXT, pass_hash TEXT NOT NULL, totp_secret TEXT, totp_enabled INTEGER DEFAULT 0, totp_last INTEGER DEFAULT 0,
        disabled INTEGER DEFAULT 0, must_change INTEGER DEFAULT 0, created TEXT, last_login TEXT, last_ip TEXT);
      CREATE TABLE IF NOT EXISTS attempts(ip TEXT, username TEXT, ts INTEGER);
      CREATE INDEX IF NOT EXISTS attempts_ts ON attempts(ts);
      CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
      CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY, ts TEXT, username TEXT, account TEXT, ip TEXT, action TEXT);
      CREATE TABLE IF NOT EXISTS passkeys(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        cred_id TEXT UNIQUE NOT NULL, pubkey TEXT NOT NULL, alg INTEGER, sign_count INTEGER DEFAULT 0, name TEXT, aaguid TEXT,
        created TEXT, last_used TEXT, last_ip TEXT);
      CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
      DELETE FROM passkeys WHERE user_id NOT IN (SELECT id FROM users);");   // never let a reused user id inherit passkeys
    return $pdo;
}

function setting(string $k, ?string $default = null): ?string {
    $st = db()->prepare('SELECT v FROM settings WHERE k=?');
    $st->execute([$k]);
    $v = $st->fetchColumn();
    return $v === false ? $default : (string)$v;
}

function set_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v')->execute([$k, $v]);
}

function brand(): array {
    return [
        'name' => setting('brand_name', 'پنل میزبانی آنوبز'),
        'company' => setting('brand_company', 'ویرا وب آریا'),
        'color' => setting('brand_color', '#10377a'),
        'logo' => setting('brand_logo', '/assets/logo.webp'),
        'mark' => setting('brand_mark', '/assets/mark.png'),
        'support' => setting('brand_support', ''),
    ];
}

// ---------- request context ----------
function role(): string {           // set by nginx per vhost: "admin" or "client"
    $r = $_SERVER['PANEL_ROLE'] ?? '';
    return $r === 'admin' ? 'admin' : 'client';
}

function client_ip(): string { return (string)($_SERVER['REMOTE_ADDR'] ?? '-'); }

function h(?string $s): string { return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }

function redirect(string $to): never {
    header('Location: ' . $to, true, 303);
    exit;
}

function flash(string $type, string $msg): void { $_SESSION['flash'][] = [$type, $msg]; }

function take_flash(): array { $f = $_SESSION['flash'] ?? []; unset($_SESSION['flash']); return $f; }

function security_headers(): void {
    header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self' " . (function_exists('webmail_url') ? webmail_url() : '') . "; base-uri 'none'; object-src 'none'");
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: same-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cache-Control: no-store');
}

// ---------- sessions ----------
function start_session(): void {
    session_name(role() === 'admin' ? '__Host-owp_admin' : '__Host-owp_panel');
    session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Strict']);
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.gc_maxlifetime', '43200');
    ini_set('session.sid_length', '48');
    ini_set('session.sid_bits_per_character', '6');
    session_start();
    $idle = role() === 'admin' ? 1800 : 3600;
    $now = time();
    if (!empty($_SESSION['uid'])) {
        $fp = hash('sha256', ($_SERVER['HTTP_USER_AGENT'] ?? '') . '|' . role());
        if (($_SESSION['fp'] ?? '') !== $fp || $now - ($_SESSION['seen'] ?? 0) > $idle || $now - ($_SESSION['born'] ?? 0) > 43200) {
            $_SESSION = [];
            session_regenerate_id(true);
            flash('warn', 'نشست شما منقضی شد؛ دوباره وارد شوید.');
        }
    }
    $_SESSION['seen'] = $now;
}

function csrf_token(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}

function csrf_field(): string { return '<input type="hidden" name="_csrf" value="' . h(csrf_token()) . '">'; }

function check_csrf(): void {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') return;
    $ok = isset($_POST['_csrf']) && is_string($_POST['_csrf']) && hash_equals(csrf_token(), $_POST['_csrf']);
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    if ($origin !== '' && parse_url($origin, PHP_URL_HOST) !== ($_SERVER['HTTP_HOST'] ?? '')) $ok = false;
    if (!$ok) {
        http_response_code(400);
        exit('درخواست نامعتبر (CSRF). صفحه را دوباره باز کنید.');
    }
}

// ---------- auth ----------
function current_user(): ?array {
    static $u = false;
    if ($u !== false) return $u;
    $u = null;
    if (!empty($_SESSION['uid']) && !empty($_SESSION['authed'])) {
        $st = db()->prepare('SELECT * FROM users WHERE id=? AND disabled=0');
        $st->execute([$_SESSION['uid']]);
        $u = $st->fetch() ?: null;
        if ($u && (($u['role'] === 'owner') !== (role() === 'admin'))) $u = null;
    }
    return $u;
}

function require_login(): array {
    $u = current_user();
    if (!$u) redirect('/login');
    $free = ['/security', '/security/password', '/security/2fa', '/security/passkey', '/logout'];
    if ($u['role'] === 'owner' && !has_second_factor($u) && !in_array(route_path(), $free, true)) {
        flash('warn', 'برای مدیر، ورود دومرحله‌ای اجباری است: یک Passkey بسازید یا کد Authenticator را فعال کنید.');
        redirect('/security');
    }
    if ($u['must_change'] && !in_array(route_path(), $free, true)) {
        flash('warn', 'لطفاً رمز عبور موقت را عوض کنید.');
        redirect('/security');
    }
    return $u;
}

/** TOTP or at least one passkey. */
function has_second_factor(array $u): bool {
    if ($u['totp_enabled']) return true;
    $st = db()->prepare('SELECT COUNT(*) FROM passkeys WHERE user_id=?');
    $st->execute([$u['id']]);
    return (int)$st->fetchColumn() > 0;
}

function auth_log(string $what, string $user): void {
    $line = sprintf("%s onwebs-panel %s ip=%s user=%s role=%s\n", date('Y-m-d H:i:s'), $what, client_ip(), preg_replace('/[^A-Za-z0-9._@-]/', '?', substr($user, 0, 64)), role());
    @file_put_contents(PANEL_AUTH_LOG, $line, FILE_APPEND | LOCK_EX);
}

function too_many_attempts(string $username): bool {
    $since = time() - 900;
    db()->prepare('DELETE FROM attempts WHERE ts<?')->execute([time() - 86400]);
    $st = db()->prepare('SELECT COUNT(*) FROM attempts WHERE ip=? AND ts>?');
    $st->execute([client_ip(), $since]);
    if ((int)$st->fetchColumn() >= 10) return true;
    $st = db()->prepare('SELECT COUNT(*) FROM attempts WHERE username=? AND ts>?');
    $st->execute([$username, $since]);
    return (int)$st->fetchColumn() >= 6;
}

function record_failure(string $username, string $what = 'auth failure'): void {
    db()->prepare('INSERT INTO attempts(ip,username,ts) VALUES(?,?,?)')->execute([client_ip(), $username, time()]);
    auth_log($what, $username);
}

function hash_pass(string $p): string { return password_hash($p, PASSWORD_ARGON2ID); }

function strong_password(string $p): ?string {
    if (mb_strlen($p) < 10) return 'رمز باید دست‌کم ۱۰ نویسه باشد.';
    if (!preg_match('/[A-Za-z]/', $p) || !preg_match('/\d/', $p)) return 'رمز باید هم حرف انگلیسی و هم عدد داشته باشد.';
    return null;
}

function gen_password(int $len = 16): string {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    $out = '';
    for ($i = 0; $i < $len - 2; $i++) $out .= $chars[random_int(0, strlen($chars) - 1)];
    return $out . random_int(10, 99);
}

function activity(string $action, ?string $account = null): void {
    $u = current_user();
    db()->prepare('INSERT INTO activity(ts,username,account,ip,action) VALUES(?,?,?,?,?)')
        ->execute([date('Y-m-d H:i:s'), $u['username'] ?? '-', $account, client_ip(), mb_substr($action, 0, 300)]);
}

// ---------- TOTP (RFC 6238, SHA1, 30s, 6 digits) ----------
function b32_encode(string $bin): string {
    $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($bin) as $c) $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
    $out = '';
    foreach (str_split($bits, 5) as $chunk) $out .= $alpha[bindec(str_pad($chunk, 5, '0'))];
    return $out;
}

function b32_decode(string $s): string {
    $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split(strtoupper($s)) as $c) {
        $p = strpos($alpha, $c);
        if ($p === false) continue;
        $bits .= str_pad(decbin($p), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) if (strlen($byte) === 8) $out .= chr(bindec($byte));
    return $out;
}

function totp_at(string $secret, int $step): string {
    $h = hash_hmac('sha1', pack('J', $step), b32_decode($secret), true);
    $o = ord($h[19]) & 0xf;
    $n = ((ord($h[$o]) & 0x7f) << 24) | (ord($h[$o + 1]) << 16) | (ord($h[$o + 2]) << 8) | ord($h[$o + 3]);
    return str_pad((string)($n % 1000000), 6, '0', STR_PAD_LEFT);
}

/** Returns the matched time-step, or 0. Rejects re-use of an already used step. */
function totp_verify(string $secret, string $code, int $last = 0): int {
    $code = fa_to_en(preg_replace('/\s+/', '', $code));
    if (!preg_match('/^\d{6}$/', $code)) return 0;
    $now = intdiv(time(), 30);
    for ($d = -1; $d <= 1; $d++) {
        $step = $now + $d;
        if ($step > $last && hash_equals(totp_at($secret, $step), $code)) return $step;
    }
    return 0;
}

// ---------- root helper ----------
class HelperError extends RuntimeException {}

function helper(string $op, array $args = []): mixed {
    $s = @stream_socket_client('unix://' . HELPER_SOCK, $en, $es, 5);
    if (!$s) throw new HelperError('سرویس مدیریت سرور در دسترس نیست.');
    stream_set_timeout($s, 3600);
    $u = current_user();
    $actor = $u ? ($u['username'] . '@' . role() . ' ' . client_ip()) : ('anon ' . client_ip());
    fwrite($s, json_encode(['op' => $op, 'args' => (object)$args, 'actor' => $actor], JSON_UNESCAPED_UNICODE) . "\n");
    $resp = stream_get_contents($s);
    fclose($s);
    $r = json_decode((string)$resp, true);
    if (!is_array($r)) throw new HelperError('پاسخ نامعتبر از سرویس مدیریت.');
    if (empty($r['ok'])) throw new HelperError(tr_error((string)($r['error'] ?? 'error')));
    return $r['data'];
}

function tr_error(string $e): string {
    $map = [
        'domain already served on this server' => 'این دامنه همین الان روی سرور تعریف شده است.',
        'domain already belongs to an account' => 'این دامنه متعلق به اکانت دیگری است.',
        'account exists' => 'اکانتی با این نام کاربری وجود دارد.',
        'system user exists' => 'کاربر سیستمی با این نام وجود دارد.',
        'not enough free disk on the server' => 'فضای خالی دیسک سرور کافی نیست.',
        'can only grow a volume (shrinking risks data loss)' => 'فقط افزایش فضا ممکن است؛ کاهش خطر از دست رفتن داده دارد.',
        'path outside home' => 'مسیر خارج از پوشه‌ی اکانت است.',
        'invalid path' => 'مسیر نامعتبر است.',
        'not found' => 'پیدا نشد.',
        'already exists' => 'از قبل وجود دارد.',
        'target exists' => 'مقصد از قبل وجود دارد.',
        'permission denied' => 'اجازه‌ی دسترسی نیست.',
        'file too large for the editor (max 2MB)' => 'فایل برای ویرایشگر بزرگ است (حداکثر ۲ مگابایت).',
        'system account cannot be suspended' => 'اکانت سیستمی (سایت‌های خود شرکت) تعلیق نمی‌شود.',
        'system account crons live in /etc/cron.d' => 'کرون‌های اکانت سیستمی در ‎/etc/cron.d‎ است، نه اینجا.',
        'account is suspended' => 'اکانت تعلیق است.',
        'confirmation does not match' => 'نام کاربری را برای تأیید درست تایپ نکردید.',
        'system account cannot be deleted' => 'اکانت سیستمی حذف نمی‌شود.',
        'invalid password' => 'رمز نامعتبر است.',
        'invalid value' => 'رمز فقط می‌تواند حروف انگلیسی، عدد و !@#%^*()_+=.,:~- باشد (۱۰ تا ۶۴ نویسه).',
        'archive contains unsafe paths' => 'فایل فشرده مسیرهای ناامن دارد و باز نشد.',
        'unsupported archive (zip, tar, tar.gz)' => 'فقط zip، tar و tar.gz پشتیبانی می‌شود.',
    ];
    $map += [
        'a container needs a plan' => 'کانتینر بدون پکیج ممکن نیست (سقف رم و CPU از پکیج می‌آید)؛ یک پکیج انتخاب کنید.',
        'container is full: free some space first' => 'فضای کانتینر پر است؛ اول کمی فضا خالی کنید (فایل‌ها یا دیتابیس).',
        'container did not start' => 'کانتینر بالا نیامد؛ لاگ سرویس‌ها را ببینید.',
        'plan in use' => 'این پکیج روی اکانت‌هایی فعال است؛ اول پکیج آن‌ها را عوض کنید.',
        'unknown plan' => 'پکیج پیدا نشد.',
        'not a Node app' => 'این دامنه اپ Node نیست.',
        'package.json not found in the app folder' => 'فایل package.json در پوشه‌ی اپ نیست.',
        'plan does not include terminal' => 'ترمینال برای این اکانت باز نیست.',
        'folder not found' => 'این پوشه داخل ریشه‌ی سایت پیدا نشد.',
        'invalid folder name' => 'نام پوشه نامعتبر است (فقط حروف انگلیسی، عدد، نقطه، - و _).',
        'entry must be a path inside this folder' => 'صفحه‌ی ورود باید مسیری داخل همین پوشه باشد؛ مثلاً /app/login.php',
        'only PHP or static sites have sub-folder services' => 'فقط سایت‌های PHP یا HTML زیرسرویس پوشه‌ای دارند.',
        'invalid label' => 'نام نمایشی نامعتبر است (حداکثر ۶۰ نویسه).',
        'terminal not enabled for this account' => 'ترمینال برای این اکانت باز نیست؛ فقط مدیر سرور می‌تواند آن را باز کند.',
        'plan does not include Node apps' => 'اپ Node در پکیج این اکانت نیست.',
        'just cleared, try again in a minute' => 'همین الان تازه شد؛ یک دقیقه‌ی دیگر دوباره امتحان کنید.',
        'already in trash' => 'این مورد در سطل زباله است.',
        'not a cache folder' => 'این پوشه، پوشه‌ی کش نیست.',
        'app set up by hand: change it on the server' => 'این اپ دستی روی سرور ساخته شده؛ تغییرش از روی سرور انجام می‌شود.',
        'this app has no editable env file' => 'این اپ فایل env قابل ویرایش ندارد.',
        'invalid entry' => 'فایل شروع نامعتبر است (مثل app.js یا npm start).',
        'no free port' => 'پورت خالی پیدا نشد.',
        'cannot delete home' => 'پوشه‌ی اصلی اکانت حذف نمی‌شود.',
        'invalid docroot' => 'نام پوشه نامعتبر است.',
        'invalid range' => 'بازه نامعتبر است.',
    ];
    if (isset($map[$e])) return $map[$e];
    if (str_starts_with($e, 'plan limit reached: ')) {
        $k = substr($e, 20);
        return 'به سقف پکیج رسیده‌اید: ' . (['domains' => 'تعداد دامنه', 'dbs' => 'تعداد دیتابیس', 'apps' => 'تعداد اپ Node'][$k] ?? $k) . '. برای بیشتر، پکیج را ارتقا دهید.';
    }
    if (str_starts_with($e, 'name must start with ') || str_starts_with($e, 'user must start with ')) return 'نام باید با ' . substr($e, strrpos($e, ' ') + 1) . ' شروع شود.';
    return 'خطا: ' . $e;
}

function account_info(string $user): array {
    static $cache = [];
    return $cache[$user] ??= helper('acct.get', ['user' => $user]);
}

// ---------- formatting ----------
function fa(string|int|float $s): string { return strtr((string)$s, ['0' => '۰', '1' => '۱', '2' => '۲', '3' => '۳', '4' => '۴', '5' => '۵', '6' => '۶', '7' => '۷', '8' => '۸', '9' => '۹']); }

function fa_to_en(string $s): string { return strtr($s, ['۰' => '0', '۱' => '1', '۲' => '2', '۳' => '3', '۴' => '4', '۵' => '5', '۶' => '6', '۷' => '7', '۸' => '8', '۹' => '9', '٠' => '0', '١' => '1', '٢' => '2', '٣' => '3', '٤' => '4', '٥' => '5', '٦' => '6', '٧' => '7', '٨' => '8', '٩' => '9']); }

function size_fa(?int $b): string {
    if ($b === null) return '—';
    $u = ['بایت', 'کیلوبایت', 'مگابایت', 'گیگابایت', 'ترابایت'];
    $i = 0;
    $v = (float)$b;
    while ($v >= 1024 && $i < 4) { $v /= 1024; $i++; }
    return fa($i ? number_format($v, $v < 10 ? 1 : 0) : (string)$b) . ' ' . $u[$i];
}

function g2j(int $gy, int $gm, int $gd): array {
    $g_d_m = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    $gy2 = ($gm > 2) ? ($gy + 1) : $gy;
    $days = 355666 + (365 * $gy) + intdiv($gy2 + 3, 4) - intdiv($gy2 + 99, 100) + intdiv($gy2 + 399, 400) + $gd + $g_d_m[$gm - 1];
    $jy = -1595 + (33 * intdiv($days, 12053));
    $days %= 12053;
    $jy += 4 * intdiv($days, 1461);
    $days %= 1461;
    if ($days > 365) { $jy += intdiv($days - 1, 365); $days = ($days - 1) % 365; }
    $jm = ($days < 186) ? 1 + intdiv($days, 31) : 7 + intdiv($days - 186, 30);
    $jd = 1 + (($days < 186) ? ($days % 31) : (($days - 186) % 30));
    return [$jy, $jm, $jd];
}

function jdate(int|string|null $t, bool $time = true): string {
    if ($t === null || $t === '') return '—';
    $ts = is_int($t) ? $t : strtotime($t);
    if (!$ts) return '—';
    [$y, $m, $d] = g2j((int)date('Y', $ts), (int)date('n', $ts), (int)date('j', $ts));
    return fa(sprintf('%04d/%02d/%02d', $y, $m, $d) . ($time ? date(' H:i', $ts) : ''));
}

function pct(?int $used, ?int $total): int { return ($used !== null && $total) ? (int)min(100, round($used * 100 / $total)) : 0; }

// ---------- routing helpers ----------
function route_path(): string {
    $p = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    $p = '/' . trim($p, '/');
    return $p;
}

function post(string $k, string $default = ''): string {
    $v = $_POST[$k] ?? $default;
    return is_string($v) ? trim($v) : $default;
}

function q(string $k, string $default = ''): string {
    $v = $_GET[$k] ?? $default;
    return is_string($v) ? $v : $default;
}

function render(string $view, array $vars = []): never {
    extract($vars, EXTR_SKIP);
    $brand = brand();
    $me = current_user();
    ob_start();
    require __DIR__ . '/../views/' . $view . '.php';
    $content = ob_get_clean();
    require __DIR__ . '/../views/layout.php';
    exit;
}

function stream_xfer(array $info, string $mime = 'application/octet-stream'): never {
    $name = basename((string)$info['xfer']);
    $path = PANEL_XFER . '/' . $name;
    if (!preg_match('/^[a-f0-9]{32}(\.[a-z0-9.]{1,12})?$/', $name) || !is_file($path)) { http_response_code(404); exit('not found'); }
    $fn = preg_replace('/[^\p{L}\p{N}._ -]/u', '_', (string)$info['name']);
    while (ob_get_level()) ob_end_clean();
    header('Content-Type: ' . $mime);
    header('Content-Length: ' . filesize($path));
    header("Content-Disposition: attachment; filename=\"download\"; filename*=UTF-8''" . rawurlencode($fn));
    header('X-Content-Type-Options: nosniff');
    $f = fopen($path, 'rb');
    @unlink($path);
    fpassthru($f);
    fclose($f);
    exit;
}

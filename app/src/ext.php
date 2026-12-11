<?php
// v1.1: reports & forecasts, hosting plans, URL manager + trash, Node apps, caches, terminal.
declare(strict_types=1);

// ---------- owner: server reports ----------
function cur_range(): string {
    $r = q('range', '24h');
    return in_array($r, ['24h', '7d', '30d', '365d'], true) ? $r : '24h';
}

function owner_reports(): never {
    $r = cur_range();
    $m = helper('metrics.sys', ['range' => $r]);
    render('owner_reports', ['title' => 'گزارش‌ها و پیش‌بینی مصرف', 'nav' => 'reports', 'm' => $m, 'range' => $r,
        'accounts' => helper('acct.list'), 'verdict' => capacity_verdict($m)]);
}

/** Plain-language capacity assessment from the collected numbers: [[level, text], ...] */
function capacity_verdict(array $m): array {
    $f = $m['forecast']; $out = [];
    $hist = (float)($f['history_h'] ?? 0);
    if ($hist < 24) $out[] = ['warn', 'گزارش‌گیری تازه شروع شده (' . fa(round($hist, 1)) . ' ساعت داده). پیش‌بینی‌ها بعد از چند روز دقیق‌تر می‌شوند.'];
    $cores = (int)($f['cpu']['cores'] ?? 1);
    $p95 = $f['cpu']['p95'] ?? null;
    if ($p95 !== null) {
        $lvl = $p95 > 75 ? 'bad' : ($p95 > 50 ? 'warn' : 'good');
        $out[] = [$lvl, 'پردازنده (' . fa($cores) . ' هسته): در ۹۵٪ زمان مصرف زیر ' . fmt_val((float)$p95, 'pct') . ' بوده'
            . ($lvl === 'good' ? '؛ جای خالی زیادی دارد.' : ($lvl === 'warn' ? '؛ برای سایت‌های جدید سنگین، به هسته‌ی بیشتر فکر کنید.' : '؛ پردازنده زیر فشار است، ارتقا لازم است.'))];
    }
    $mt = (int)($f['mem']['total'] ?? 0);
    $mp = $f['mem']['p95'] ?? null;
    if ($mt && $mp !== null) {
        $pc = $mp * 100 / $mt;
        $sw = (int)($f['mem']['swap_used'] ?? 0);
        $lvl = $pc > 85 || $sw > 512 * 1024 * 1024 ? 'bad' : ($pc > 70 || $sw > 128 * 1024 * 1024 ? 'warn' : 'good');
        $out[] = [$lvl, 'رم: ' . size_fa((int)$mp) . ' از ' . size_fa($mt) . ' (۹۵٪ زمان)، سواپ مصرف‌شده ' . size_fa($sw) . '. '
            . ($lvl === 'good' ? 'کافی است.' : ($lvl === 'warn' ? 'برای سایت‌های فعلی کافی است، ولی برای اپ‌های Node یا مشتری‌های جدید ارتقا به ۸ گیگ پیشنهاد می‌شود.' : 'رم کم است؛ ارتقا لازم است.'))];
    }
    $d = $f['disk'] ?? null;
    if ($d) {
        $pc = $d['used'] * 100 / max(1, $d['total']);
        $txt = 'دیسک: ' . size_fa((int)$d['used']) . ' از ' . size_fa((int)$d['total']) . ' (' . fa(round($pc)) . '٪). ';
        if (isset($d['days_left'])) $txt .= 'با رشد فعلی (روزانه ' . size_fa((int)$d['per_day']) . ') حدود ' . days_fa((int)$d['days_left']) . ' دیگر پر می‌شود.';
        else $txt .= 'رشد محسوسی ندارد.';
        $lvl = $pc > 85 || (($d['days_left'] ?? 9999) < 30) ? 'bad' : ($pc > 70 || (($d['days_left'] ?? 9999) < 90) ? 'warn' : 'good');
        $out[] = [$lvl, $txt];
    }
    $t = $f['traffic'] ?? [];
    if (!empty($t['this_week_pv']) && !empty($t['last_week_pv'])) {
        $ch = ($t['this_week_pv'] - $t['last_week_pv']) * 100 / max(1, $t['last_week_pv']);
        $out[] = ['good', 'بازدید ۷ روز اخیر ' . fa(number_format((int)$t['this_week_pv'])) . ' (' . ($ch >= 0 ? '+' : '−') . fa(round(abs($ch))) . '٪ نسبت به هفته‌ی قبل).'];
    }
    return $out;
}

// ---------- owner: hosting plans ----------
function owner_plans(): never {
    $edit = q('edit');
    $plans = helper('plan.list');
    render('owner_plans', ['title' => 'پکیج‌های میزبانی', 'nav' => 'plans', 'plans' => $plans, 'edit' => $plans[$edit] ?? null]);
}

function owner_plans_post(): never {
    if (post('do') === 'delete') {
        helper('plan.delete', ['slug' => post('slug')]);
        activity('حذف پکیج ' . post('slug'));
        flash('ok', 'پکیج حذف شد.');
        redirect('/plans');
    }
    $args = ['slug' => mb_strtolower(post('slug')), 'name' => post('name'), 'price' => post('price'), 'terminal' => post('terminal') === '1', 'node' => post('node') === '1'];
    foreach (['disk_gb', 'ram_mb', 'cpu_pct', 'domains', 'dbs', 'mailboxes', 'mail_mb', 'apps', 'traffic_gb'] as $k) $args[$k] = (int)fa_to_en(post($k, '0'));
    helper('plan.save', $args);
    activity('ذخیره‌ی پکیج ' . $args['slug']);
    flash('ok', 'پکیج «' . $args['name'] . '» ذخیره شد و روی اکانت‌های همین پکیج اعمال شد.');
    redirect('/plans');
}

// ---------- URL manager (all sites; owner sees every account, client only their own) ----------
function urls_page(array $ctx): never {
    $rows = helper('url.list', $ctx['acct'] === '*' ? [] : ['user' => $ctx['acct']]);
    $vars = ['rows' => $rows, 'filter' => q('f')];
    if ($ctx['acct'] === '*') render('urls', $vars + ['title' => 'URL Manager — همه‌ی دامنه‌ها و سرویس‌ها', 'nav' => 'urls', 'base' => '', 'isOwner' => true, 'acct' => '*', 'global' => true]);
    site_render($ctx, 'urls', 'urls', 'URL Manager', $vars + ['global' => false]);
}

function urls_post(array $ctx): never {
    $acct = $ctx['acct'];
    if ($acct === '*') {   // owner, global page: the account comes from the row, checked against the registry
        $acct = post('acct');
        if (!preg_match('/^[a-z][a-z0-9]{2,15}$/', $acct)) throw new HelperError('اکانت نامعتبر.');
        account_info($acct);
    }
    $d = post('domain');
    $back = ($ctx['acct'] === '*' ? '/urls' : $ctx['base'] . '/urls') . (q('f') !== '' ? '?f=' . rawurlencode(q('f')) : '');
    switch (post('do')) {
        case 'trash':
            helper('domain.trash', ['user' => $acct, 'domain' => $d]);
            activity('انتقال دامنه به سطل زباله: ' . $d, $acct);
            flash('ok', 'دامنه‌ی ' . $d . ' از دسترس خارج و به سطل زباله منتقل شد. فایل‌ها سر جایشان هستند؛ از «سطل زباله» برمی‌گردد.');
            break;
        case 'restore':
            helper('domain.restore', ['user' => $acct, 'domain' => $d]);
            activity('بازگردانی دامنه از سطل زباله: ' . $d, $acct);
            flash('ok', 'دامنه‌ی ' . $d . ' دوباره فعال شد.');
            break;
        case 'php': case 'ssl':
            site_common_post($acct, post('do'));
            break;
        case 'app':
            helper('app.action', ['user' => $acct, 'domain' => $d, 'do' => post('act')]);
            activity('Node ' . post('act') . ' ' . $d, $acct);
            flash('ok', 'انجام شد.');
            break;
        default:
            throw new HelperError('عملیات ناشناخته.');
    }
    redirect($back);
}

// ---------- trash ----------
function trash_page(array $ctx): never {
    site_render($ctx, 'site_trash', 'trash', 'سطل زباله', ['t' => helper('trash.list', ['user' => $ctx['acct']])]);
}

function trash_post(array $ctx): never {
    $u = $ctx['acct'];
    $ids = array_values(array_filter((array)($_POST['ids'] ?? []), 'is_string'));
    switch (post('do')) {
        case 'restore':
            if (!$ids) throw new HelperError('چیزی انتخاب نشده.');
            $r = helper('trash.restore', ['user' => $u, 'ids' => $ids]);
            activity('بازگردانی ' . count($r) . ' مورد از سطل زباله', $u);
            flash('ok', 'برگردانده شد: ' . implode('، ', array_map(fn($x) => '/' . $x, $r)));
            break;
        case 'purge':
            if (!$ids) throw new HelperError('چیزی انتخاب نشده.');
            helper('trash.purge', ['user' => $u, 'ids' => $ids]);
            activity('حذف دائمی ' . count($ids) . ' مورد از سطل زباله', $u);
            flash('ok', 'برای همیشه حذف شد.');
            break;
        case 'empty':
            if (post('confirm') !== 'empty') throw new HelperError('برای خالی کردن، کلمه‌ی empty را تایپ کنید.');
            helper('trash.purge', ['user' => $u, 'ids' => '*']);
            activity('خالی کردن سطل زباله', $u);
            flash('ok', 'سطل زباله خالی شد.');
            break;
        case 'domain_restore':
            helper('domain.restore', ['user' => $u, 'domain' => post('domain')]);
            activity('بازگردانی دامنه از سطل زباله: ' . post('domain'), $u);
            flash('ok', 'دامنه دوباره فعال شد.');
            break;
        case 'domain_purge':
            $r = helper('domain.purge', ['user' => $u, 'domain' => post('domain'), 'confirm' => post('confirm'), 'keep_files' => post('keep_files') === '1']);
            activity('حذف دائمی دامنه ' . post('domain'), $u);
            flash('ok', 'دامنه برای همیشه حذف شد.' . (!empty($r['folder_to_trash']) ? ' پوشه‌اش به سطل زباله‌ی فایل‌ها رفت (تا ۳۰ روز برمی‌گردد).' : ''));
            break;
        default:
            throw new HelperError('عملیات ناشناخته.');
    }
    redirect($ctx['base'] . '/trash');
}

// ---------- usage & visits (per account) ----------
function usage_page(array $ctx): never {
    $r = cur_range();
    $host = q('host');
    $m = helper('metrics.acct', ['user' => $ctx['acct'], 'range' => $r] + ($host !== '' ? ['host' => $host] : []));
    site_render($ctx, 'site_usage', 'usage', 'مصرف و بازدید', ['m' => $m, 'range' => $r, 'host' => $host]);
}

// ---------- Node apps ----------
function apps_page(array $ctx): never {
    $l = helper('app.list', ['user' => $ctx['acct']]);
    $open = q('app');
    $detail = null;
    if ($open !== '') {
        foreach ($l['apps'] as $x) if ($x['name'] === $open) $detail = helper('app.get', ['user' => $ctx['acct'], 'domain' => $open]);
    }
    site_render($ctx, 'site_apps', 'apps', 'اپلیکیشن‌های Node.js', ['l' => $l, 'open' => $open, 'detail' => $detail]);
}

function apps_post(array $ctx): never {
    $u = $ctx['acct'];
    $d = post('domain');
    $back = $ctx['base'] . '/apps' . ($d !== '' ? '?app=' . rawurlencode($d) : '');
    switch (post('do')) {
        case 'create':
            $d = mb_strtolower(preg_replace('#^(https?://)?(www\.)?#', '', $d));
            helper('app.create', ['user' => $u, 'domain' => $d, 'dir' => post('dir') ?: $d, 'entry' => post('entry') ?: 'app.js',
                'mem_mb' => (int)fa_to_en(post('mem_mb', '512')), 'node' => post('node')]);
            activity('ساخت اپ Node برای ' . $d, $u);
            flash('ok', 'اپ ' . $d . ' ساخته و روشن شد. حالا DNS دامنه را به سرور بدهید و SSL بگیرید.');
            redirect($ctx['base'] . '/apps?app=' . rawurlencode($d));
        case 'action':
            $st = helper('app.action', ['user' => $u, 'domain' => $d, 'do' => post('act')]);
            activity('Node ' . post('act') . ' ' . $d, $u);
            flash($st === 'active' || post('act') === 'stop' ? 'ok' : 'warn', 'وضعیت فعلی: ' . $st . ($st !== 'active' && post('act') !== 'stop' ? ' — لاگ را ببینید.' : ''));
            break;
        case 'env':
            $pairs = [];
            foreach (preg_split('/\r?\n/', (string)($_POST['env'] ?? '')) as $line) {
                $line = trim($line);
                if ($line === '' || $line[0] === '#') continue;
                if (!str_contains($line, '=')) throw new HelperError('هر خط باید به شکل KEY=value باشد: ' . mb_substr($line, 0, 40));
                [$k, $v] = explode('=', $line, 2);
                $pairs[] = [trim($k), trim($v)];
            }
            helper('app.env', ['user' => $u, 'domain' => $d, 'env' => $pairs]);
            activity('ویرایش متغیرهای محیطی اپ ' . $d, $u);
            flash('ok', 'ذخیره شد و اپ دوباره راه‌اندازی شد.');
            break;
        case 'config':
            helper('app.config', ['user' => $u, 'domain' => $d, 'entry' => post('entry'), 'mem_mb' => (int)fa_to_en(post('mem_mb', '512')), 'node' => post('node')]);
            activity('تنظیمات اپ ' . $d, $u);
            flash('ok', 'تنظیمات ذخیره و اپ دوباره راه‌اندازی شد.');
            break;
        case 'npm':
            $r = helper('app.npm', ['user' => $u, 'domain' => $d, 'cmd' => post('cmd')]);
            activity('npm ' . post('cmd') . ' برای ' . $d, $u);
            $_SESSION['npm_out'] = ['cmd' => post('cmd'), 'code' => $r['code'], 'out' => $r['out']];
            flash($r['code'] === 0 ? 'ok' : 'error', 'npm ' . post('cmd') . ($r['code'] === 0 ? ' با موفقیت انجام شد.' : ' خطا داد (کد ' . $r['code'] . ').'));
            break;
        case 'delete':
            helper('app.delete', ['user' => $u, 'domain' => $d, 'confirm' => post('confirm')]);
            activity('حذف اپ Node ' . $d, $u);
            flash('ok', 'اپ حذف شد؛ فایل‌هایش سر جایش است.');
            redirect($ctx['base'] . '/apps');
        default:
            throw new HelperError('عملیات ناشناخته.');
    }
    redirect($back);
}

// ---------- caches ----------
function cache_page(array $ctx): never {
    site_render($ctx, 'site_cache', 'cache', 'مدیریت کش', ['c' => helper('cache.list', ['user' => $ctx['acct']])]);
}

function cache_post(array $ctx): never {
    $u = $ctx['acct'];
    if (post('do') === 'opcache') {
        helper('cache.opcache', ['user' => $u, 'php' => post('php')]);
        activity('پاک کردن OPcache (PHP ' . post('php') . ')', $u);
        flash('ok', 'کش PHP نسخه‌ی ' . post('php') . ' تازه شد (بدون قطعی سایت‌ها).');
    } else {
        $paths = array_values(array_filter((array)($_POST['paths'] ?? []), 'is_string'));
        if (!$paths) throw new HelperError('چیزی انتخاب نشده.');
        helper('cache.clear', ['user' => $u, 'paths' => $paths]);
        activity('پاک کردن کش: ' . implode(', ', $paths), $u);
        flash('ok', 'کش پاک شد.');
    }
    redirect($ctx['base'] . '/cache');
}

// ---------- terminal ----------
function terminal_page(array $ctx, ?string $ticket = null): never {
    $me = current_user();
    if ($ticket) {
        // xterm.js injects a <style> element and the page opens a same-origin WebSocket
        header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; connect-src 'self' wss://" . ($_SERVER['HTTP_HOST'] ?? '') . "; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'");
    }
    site_render($ctx, 'site_terminal', 'terminal', 'ترمینال', ['ticket' => $ticket, 'has2fa' => !empty($me['totp_enabled'])]);
}

function terminal_post(array $ctx): never {
    $me = current_user();
    if (empty($me['totp_enabled'])) { flash('error', 'برای ترمینال، اول ورود دومرحله‌ای حسابتان را فعال کنید.'); redirect('/security'); }
    if (too_many_attempts($me['username'])) { flash('error', 'تلاش‌های ناموفق زیاد بود؛ کمی بعد دوباره امتحان کنید.'); redirect($ctx['base'] . '/terminal'); }
    $step = totp_verify((string)$me['totp_secret'], post('code'), (int)$me['totp_last']);
    if (!$step) {
        record_failure($me['username'], 'auth 2fa failure');
        flash('error', 'کد دومرحله‌ای درست نیست.');
        redirect($ctx['base'] . '/terminal');
    }
    db()->prepare('UPDATE users SET totp_last=? WHERE id=?')->execute([$step, $me['id']]);
    $t = helper('term.ticket', ['user' => $ctx['acct'], 'ip' => client_ip(), 'by' => $ctx['isOwner'] ? 'owner' : 'client']);
    activity('باز کردن ترمینال', $ctx['acct']);
    terminal_page($ctx, (string)$t);
}

/** What the account's plan allows (null plan = no limits, terminal only for the owner). */
function plan_allows(array $a, string $what): bool {
    $p = $a['plan_info'] ?? null;
    if ($what === 'terminal') return role() === 'admin' || (!empty($p) && !empty($p['terminal']));
    if ($what === 'node') return !$p || !empty($p['node']);
    return true;
}

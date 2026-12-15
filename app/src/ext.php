<?php
// v1.1: reports & forecasts, hosting plans, URL manager + trash, Node apps, caches, terminal.
declare(strict_types=1);

// ---------- owner: server reports ----------
function cur_range(): string {
    $r = q('range', '24h');
    return in_array($r, ['24h', '7d', '30d', '365d'], true) ? $r : '24h';
}

function owner_reports(): never {
    if (srv_all()) owner_reports_all();   // v1.6 part C: "همه" in the server switch (app/src/sites.php)
    $r = cur_range();
    $rs = cur_server();   // v1.6: reports of a remote server of server.json (no accounts there)
    try { $m = srv_helper('metrics.sys', ['range' => $r]); } catch (HelperError $e) { if ($rs !== '') remote_down($e, '/reports'); throw $e; }
    try { $mx = srv_helper('metrics.rows', ['range' => in_array($r, ['24h'], true) ? '24h' : '7d']); } catch (HelperError) { $mx = null; }
    render('owner_reports', ['title' => 'گزارش‌ها و پیش‌بینی مصرف', 'nav' => 'reports', 'm' => $m, 'range' => $r,
        'accounts' => $rs === '' ? helper('acct.list') : [], 'verdict' => capacity_verdict($m), 'mx' => $mx]);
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
    foreach ($f['disks'] ?? [] as $k) {   // v1.6: the disks listed in server.json, bytes and inodes
        if ($k['path'] === '/' && $d) continue;   // already above
        if (empty($k['mounted'])) { $out[] = ['bad', 'دیسک ' . $k['path'] . ': وصل نیست (mount نشده).']; continue; }
        $pc = $k['used'] * 100 / max(1, $k['total']);
        $bf = $k['bytes_fc'] ?? null;
        $txt = 'دیسک ' . $k['path'] . ': ' . size_fa((int)$k['used']) . ' از ' . size_fa((int)$k['total']) . ' (' . fa(round($pc)) . '٪). '
            . (isset($bf['days_left']) ? 'با رشد فعلی (روزانه ' . size_fa((int)$bf['per_day']) . ') حدود ' . days_fa((int)$bf['days_left']) . ' دیگر پر می‌شود.' : ($bf ? 'رشد محسوسی ندارد.' : ''));
        $lvl = $pc > 85 || (($bf['days_left'] ?? 9999) < 30) ? 'bad' : ($pc > 70 || (($bf['days_left'] ?? 9999) < 90) ? 'warn' : 'good');
        $out[] = [$lvl, $txt];
    }
    foreach ($f['disks'] ?? [] as $k) {
        if (empty($k['mounted']) || empty($k['files'])) continue;
        $ip = $k['fused'] * 100 / max(1, $k['files']);
        $if = $k['inodes_fc'] ?? null;
        if ($ip < 50 && !isset($if['days_left'])) continue;   // inodes only when they matter
        $lvl = $ip > 85 || (($if['days_left'] ?? 9999) < 30) ? 'bad' : ($ip > 70 || (($if['days_left'] ?? 9999) < 90) ? 'warn' : 'good');
        $out[] = [$lvl, 'تعداد فایل (inode) روی ' . $k['path'] . ': ' . fa(round($ip)) . '٪ مصرف شده'
            . (isset($if['days_left']) ? '؛ با روند فعلی حدود ' . days_fa((int)$if['days_left']) . ' دیگر تمام می‌شود.' : '.')];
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
    $rng = q('range') === '7d' ? '7d' : '24h';
    try { $mx = helper('metrics.rows', ['range' => $rng] + ($ctx['acct'] === '*' ? [] : ['user' => $ctx['acct']])); } catch (HelperError) { $mx = null; }
    $vars = ['rows' => $rows, 'filter' => q('f'), 'mx' => $mx, 'rng' => $rng,
             'vmode' => q('view') === 'table' ? 'table' : 'cards', 'sort' => in_array(q('sort'), ['visits', 'az', 'attn'], true) ? q('sort') : 'visits'];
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
        case 'sub':   // sub-folder service: name, entry page, hide/show, add by hand
            $sub = post('sub');
            $args = ['user' => $acct, 'domain' => $d, 'sub' => $sub];
            if (post('op') === 'hide' || post('op') === 'show') $args['hidden'] = post('op') === 'hide';
            elseif (post('op') === 'add') $args += ['manual' => true, 'label' => post('label')];
            elseif (post('op') === 'remove') $args['remove'] = true;
            else $args += ['label' => post('label'), 'entry' => post('entry')];
            helper('url.sub_set', $args);
            activity('سرویس زیرپوشه ' . $d . '/' . $sub . ' (' . (post('op') ?: 'ویرایش') . ')', $acct);
            flash('ok', match (post('op')) { 'hide' => $d . '/' . $sub . ' از فهرست پنهان شد.', 'show' => $d . '/' . $sub . ' دوباره در فهرست است.',
                'add' => $d . '/' . $sub . ' به‌عنوان سرویس جدا ثبت شد.', 'remove' => 'تنظیمات ' . $d . '/' . $sub . ' پاک شد.', default => 'ذخیره شد.' });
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
            $x = helper('app.create', ['user' => $u, 'domain' => $d, 'dir' => post('dir') ?: $d, 'entry' => post('entry') ?: 'app.js',
                'mem_mb' => (int)fa_to_en(post('mem_mb', '512')), 'node' => post('node')]);
            activity('ساخت اپ Node برای ' . $d, $u);
            $st = (string)($x['state'] ?? 'active');   // the helper says whether the unit started (it is created either way)
            if (in_array($st, ['active', 'activating', 'reloading'], true)) flash('ok', 'اپ ' . $d . ' ساخته و روشن شد. حالا DNS دامنه را به سرور بدهید و SSL بگیرید.');
            else flash('warn', 'اپ ' . $d . ' ساخته شد ولی روشن نشد (وضعیت: ' . $st . ')؛ لاگ اپ را ببینید و بعد آن را روشن کنید. DNS دامنه را به سرور بدهید و SSL بگیرید.');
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
function owner_terminal(): never {
    render('owner_terminal', ['title' => 'ترمینال', 'nav' => 'terminal', 't' => helper('term.sessions')]);
}

function owner_terminal_post(): never {
    $u = post('acct');
    if (!preg_match('/^[a-z][a-z0-9]{2,15}$/', $u)) throw new HelperError('اکانت نامعتبر.');
    $on = post('enabled') === '1';
    $r = helper('acct.set_terminal', ['user' => $u, 'enabled' => $on]);
    activity(($on ? 'باز کردن' : 'بستن') . ' دسترسی ترمینال مشتری', $u);
    flash('ok', $on ? 'مشتری اکانت ' . $u . ' حالا می‌تواند ترمینال را (با کاربر خودش و کد دومرحله‌ای) باز کند.'
                    : 'دسترسی ترمینال مشتری ' . $u . ' بسته شد' . ($r['closed'] ? ' و ' . fa($r['closed']) . ' ترمینال باز او همین الان بسته شد.' : '.'));
    $back = post('back');
    redirect(preg_match('#^/account/[a-z0-9]+/terminal$#', $back) ? $back : '/terminal');
}

function terminal_page(array $ctx, ?string $ticket = null): never {
    $me = current_user();
    $ok = $_SESSION['term_ok'] ?? null;   // set by a passkey check a moment ago (single use, 60 s)
    if (!$ticket && q('open') === '1' && $ok && $ok[0] === $ctx['acct'] && $ok[1] > time() - 60) {
        unset($_SESSION['term_ok']);
        $ticket = term_issue($ctx);
    }
    if ($ticket) {
        // xterm.js injects a <style> element and the page opens a same-origin WebSocket
        header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; connect-src 'self' wss://" . ($_SERVER['HTTP_HOST'] ?? '') . "; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'");
    }
    site_render($ctx, 'site_terminal', 'terminal', 'ترمینال', ['ticket' => $ticket, 'has2fa' => !empty($me['totp_enabled']), 'hasPasskey' => (bool)passkeys_of((int)$me['id'])]);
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
    terminal_page($ctx, term_issue($ctx));
}

function term_issue(array $ctx): string {
    $t = helper('term.ticket', ['user' => $ctx['acct'], 'ip' => client_ip(), 'by' => $ctx['isOwner'] ? 'owner' : 'client']);
    activity('باز کردن ترمینال', $ctx['acct']);
    return (string)$t;
}

/** Fresh passkey check instead of the 6-digit code before a terminal opens. */
function terminal_passkey(array $ctx): never {
    $me = current_user();
    if (too_many_attempts($me['username'])) json_out(['error' => 'تلاش‌های ناموفق زیاد بود؛ کمی بعد دوباره امتحان کنید.'], 429);
    if (post('a') === 'options') wa_options_out(fn() => wa_get_options('term', array_column(passkeys_of((int)$me['id']), 'cred_id')));
    try {
        [$pk, , $cnt] = wa_verify_get('term', $_POST, 'passkey_find');
        if ((int)$pk['user_id'] !== (int)$me['id']) throw new WebAuthnError('passkey of another user');
    } catch (WebAuthnError $e) {
        wa_fail($e, $me['username']);
    }
    passkey_used($pk, $cnt);
    $_SESSION['term_ok'] = [$ctx['acct'], time()];
    json_out(['redirect' => $ctx['base'] . '/terminal?open=1']);
}

/** What the account may use (null plan = no limits). The terminal is the owner's; a client gets it only per account, by the owner. */
function plan_allows(array $a, string $what): bool {
    $p = $a['plan_info'] ?? null;
    if ($what === 'terminal') return role() === 'admin' || !empty($a['terminal']);   // clients only where the owner switched it on
    if ($what === 'node') return !$p || !empty($p['node']);
    return true;
}


// ---------- CSV export (whole server for the owner, one account / one domain for anyone with access) ----------
function csv_send(string $name, array $head, array $rows): never {
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . preg_replace('/[^A-Za-z0-9._-]/', '_', $name) . '.csv"');
    header('Cache-Control: no-store');
    $o = fopen('php://output', 'w');
    fwrite($o, "\xEF\xBB\xBF");   // BOM so Excel opens Persian text correctly
    fputcsv($o, $head, ',', '"', '');
    foreach ($rows as $r) fputcsv($o, array_map('csv_cell', $r), ',', '"', '');
    fclose($o);
    exit;
}

/** One CSV cell: floats rounded; text that a spreadsheet would run as a formula (= + - @ tab CR first) gets a leading '
 *  (names can come from another server or from server.json). */
function csv_cell(mixed $v): mixed {
    if (is_float($v)) return round($v, 2);
    if (is_string($v) && $v !== '' && strpbrk($v[0], "=+-@\t\r") !== false) return "'" . $v;
    return $v;
}

function mb_(?float $b): ?float { return $b === null ? null : round($b / 1048576, 1); }

function export_csv_page(array $ctx): never {
    $r = cur_range();
    $what = q('what');
    $stamp = date('Ymd-Hi');
    if ($ctx['acct'] === '*') {   // owner, whole server
        if (role() !== 'admin') throw new HelperError('دسترسی ندارید.');
        $rs = cur_server();   // v1.6: services and the time series can come from a remote server; accounts, sites and URLs are local
        $m = in_array($what, ['services', 'sys'], true) ? srv_helper('metrics.sys', ['range' => $r]) : helper('metrics.sys', ['range' => $r]);
        if ($rs !== '' && in_array($what, ['services', 'sys'], true)) $stamp = $rs . '-' . $stamp;
        switch ($what) {
            case 'summary':
                $rows = []; $T = [0, 0, 0];
                foreach (helper('acct.list') as $u => $a) {
                    $x = $m['accts'][$u] ?? [];
                    $rows[] = [$u, $a['label'] ?? $u, $a['plan_info']['name'] ?? '', count($a['domains']), (int)($x['pv'] ?? 0), (int)($x['bytes'] ?? 0), mb_((float)($x['bytes'] ?? 0)),
                               $x['cpu_avg'] ?? null, mb_($x['mem_avg'] ?? null), mb_($x['mem'] ?? null), mb_($x['disk'] ?? $a['disk_used'] ?? null), mb_($a['disk_total'] ?? null)];
                    $T[0] += (int)($x['pv'] ?? 0); $T[1] += (int)($x['bytes'] ?? 0); $T[2] += count($a['domains']);
                }
                $rows[] = ['جمع', '', '', $T[2], $T[0], $T[1], mb_((float)$T[1]), '', '', '', '', ''];
                csv_send("onwebs-summary-$r-$stamp", ['اکانت', 'نام', 'پکیج', 'تعداد دامنه', 'بازدید صفحه', 'ترافیک (بایت)', 'ترافیک (مگابایت)', 'CPU میانگین (%)', 'رم میانگین (MB)', 'رم الان (MB)', 'دیسک (MB)', 'سقف دیسک (MB)'], $rows);
            case 'sites':
                csv_send("onwebs-sites-$r-$stamp", ['دامنه', 'اکانت', 'بازدید صفحه', 'بازدیدکننده', 'درخواست', 'ترافیک (بایت)', 'ترافیک (مگابایت)', 'خطای 5xx'],
                    array_map(fn($s) => [$s['host'], $s['acct'], (int)$s['pv'], (int)$s['uv'], (int)$s['req'], (int)$s['bytes'], mb_((float)$s['bytes']), (int)$s['s5']], $m['sites']));
            case 'services':
                $rows = array_map(fn($s) => [$s['unit'], $s['cpu'], $s['cpu_avg'] ?? null, mb_($s['mem']), mb_($s['mem_avg'] ?? null), mb_($s['mem_max'] ?? null)], $m['units']);
                $head = ['سرویس', 'CPU الان (%)', 'CPU میانگین (%)', 'رم الان (MB)', 'رم میانگین (MB)', 'بیشینه‌ی رم (MB)'];
                if (isset($m['labels'])) {   // v1.6, with server.json: + the names given there (containers as ct:<name>)
                    $lb = $m['labels'];
                    $rows = array_map(fn($x) => array_merge([$x[0], $lb[$x[0]] ?? (str_starts_with((string)$x[0], 'ct:') ? 'کانتینر ' . substr((string)$x[0], 3) : '')], array_slice($x, 1)), $rows);
                    array_splice($head, 1, 0, ['نام']);
                }
                csv_send("onwebs-services-$r-$stamp", $head, $rows);
            case 'sys':
                csv_send("onwebs-server-$r-$stamp", ['زمان', 'تاریخ شمسی', 'CPU (%)', 'load', 'رم (MB)', 'سواپ (MB)', 'دیسک (MB)', 'دریافت شبکه (B/s)', 'ارسال شبکه (B/s)', 'خواندن دیسک (B/s)', 'نوشتن دیسک (B/s)'],
                    array_map(fn($x) => [date('Y-m-d H:i', (int)$x[0]), jdate((int)$x[0]), $x[1], $x[2], mb_($x[3]), mb_($x[5]), mb_($x[6]), $x[8], $x[9], $x[10], $x[11]], $m['sys']));
            case 'urls':
                export_urls(helper('url.list'), $r, "onwebs-urls-$stamp");
        }
        throw new HelperError('نوع خروجی نامعتبر است.');
    }
    $u = $ctx['acct'];
    switch ($what) {
        case 'account': case 'host':
            $host = $what === 'host' ? q('host') : '';
            $m = helper('metrics.acct', ['user' => $u, 'range' => $r] + ($host !== '' ? ['host' => $host] : []));
            $rows = array_map(fn($d) => [$d[0], $host !== '' ? $host : 'همه‌ی دامنه‌ها', (int)$d[1], (int)$d[2], (int)$d[3], (int)$d[4], mb_((float)$d[4]), (int)$d[5], (int)$d[6], (int)$d[7], (int)$d[8]], $m['days']);
            if ($host === '') foreach ($m['per'] as $p) $rows[] = ['جمع بازه', $p[0], (int)$p[1], (int)$p[2], (int)$p[3], (int)$p[4], mb_((float)$p[4]), '', '', (int)$p[5], ''];
            foreach (['p' => 'صفحه', 'r' => 'ارجاع‌دهنده', 'b' => 'مرورگر', 'n' => '404'] as $k => $l)
                foreach ($m['tops'][$k] ?? [] as $x) $rows[] = ['پربازدیدترین ' . $l, $x[0], (int)$x[1], '', '', '', '', '', '', '', ''];
            csv_send(($host !== '' ? $host : $u) . "-$r-$stamp", ['روز', 'دامنه', 'بازدید صفحه', 'بازدیدکننده', 'درخواست', 'ترافیک (بایت)', 'ترافیک (مگابایت)', 'ربات', 'خطای 4xx', 'خطای 5xx', 'موبایل'], $rows);
        case 'urls':
            export_urls(helper('url.list', ['user' => $u]), $r === '24h' ? '24h' : '7d', "$u-urls-$stamp", $u);
    }
    throw new HelperError('نوع خروجی نامعتبر است.');
}

function export_urls(array $rows, string $r, string $name, ?string $u = null): never {
    $mx = helper('metrics.rows', ['range' => $r === '24h' ? '24h' : '7d'] + ($u ? ['user' => $u] : []));
    $out = [];
    foreach ($rows as $x) {
        if (!empty($x['trashed'])) continue;
        $t = $mx['host_tot'][$x['domain']] ?? [0, 0, 0, 0];
        if (!empty($x['hidden'])) continue;
        if ($x['type'] === 'sub') $x['state'] = 'https://' . $x['parent'] . $x['entry'];
        $out[] = [$x['domain'], $x['acct'], $x['type'] === 'node' ? 'Node.js' : ($x['type'] === 'sub' ? 'زیرسرویس ' . ($x['kind'] === 'php' ? 'PHP' : 'HTML') : 'PHP ' . ($x['php'] ?? '')), $x['state'] ?? '', $x['port'] ?? '', $x['folder'] ?? '',
                  $x['dns_ok'] ? 'این سرور' : implode(' ', $x['dns'] ?? []), $x['ssl']['days'] ?? '', $x['ssl']['expires'] ?? '', $t[0], $t[1], $t[2], mb_((float)$t[2]), $t[3]];
    }
    csv_send($name, ['دامنه', 'اکانت', 'سرویس', 'وضعیت', 'پورت', 'پوشه', 'DNS', 'روز تا انقضای SSL', 'انقضای SSL', 'بازدید صفحه (' . $mx['range'] . ')', 'درخواست', 'ترافیک (بایت)', 'ترافیک (مگابایت)', 'خطای 5xx'], $out);
}


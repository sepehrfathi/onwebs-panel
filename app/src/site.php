<?php
// Site tools shared by the client panel and the owner's "manage account" view.
// $acct is decided by the router: from the session for clients, from the URL for the owner. Never from form input.
declare(strict_types=1);

function site_route(string $acct, string $base, string $sub, bool $isOwner): void {
    $m = $_SERVER['REQUEST_METHOD'];
    $ctx = ['acct' => $acct, 'base' => $base, 'isOwner' => $isOwner];
    if (!$isOwner && $sub === '/' && $m === 'GET') site_home($ctx);
    if (!$isOwner && $sub === '/manage' && $m === 'POST') {
        $do = post('do');
        if ($do === 'domain_add' && !empty(account_info($acct)['plan_info'])) {   // clients on a plan may add domains up to its limit
            $d = mb_strtolower(preg_replace('#^(https?://)?(www\.)?#', '', post('domain')));
            helper('domain.add', ['user' => $acct, 'domain' => $d, 'docroot' => post('docroot') !== '' ? post('docroot') : $d, 'php' => post('php', '8.3')]);
            activity('افزودن دامنه ' . $d, $acct);
            flash('ok', 'دامنه‌ی ' . $d . ' اضافه شد.');
            redirect('/urls');
        }
        if (!in_array($do, ['php', 'ssl'], true)) redirect('/');
        site_common_post($acct, $do);
        redirect('/');
    }
    switch ($sub) {
        case '/files': $m === 'POST' ? files_post($ctx) : files_page($ctx);
        case '/files/edit': $m === 'POST' ? files_save($ctx) : files_edit($ctx);
        case '/databases': $m === 'POST' ? db_post($ctx) : db_page($ctx);
        case '/email': $m === 'POST' ? email_post($ctx) : email_page($ctx);
        case '/cron': $m === 'POST' ? cron_post($ctx) : cron_page($ctx);
        case '/logs': logs_page($ctx);
        case '/backups': $m === 'POST' ? backups_post($ctx) : backups_page($ctx);
        case '/urls': $m === 'POST' ? urls_post($ctx) : urls_page($ctx);
        case '/trash': $m === 'POST' ? trash_post($ctx) : trash_page($ctx);
        case '/usage': usage_page($ctx);
        case '/export': export_csv_page($ctx);
        case '/apps': $m === 'POST' ? apps_post($ctx) : apps_page($ctx);
        case '/cache': $m === 'POST' ? cache_post($ctx) : cache_page($ctx);
        case '/terminal':
            if (!plan_allows(account_info($acct), 'terminal')) { flash('error', 'ترمینال برای این اکانت باز نیست؛ اگر لازم دارید از مدیر سرور بخواهید.'); redirect($ctx['base'] !== '' ? $ctx['base'] : '/'); }
            $m === 'POST' ? terminal_post($ctx) : terminal_page($ctx);
        case '/terminal/passkey':
            if ($m !== 'POST' || !plan_allows(account_info($acct), 'terminal')) break;
            terminal_passkey($ctx);
    }
}

function site_render(array $ctx, string $view, string $tab, string $title, array $vars = []): never {
    $a = account_info($ctx['acct']);
    render($view, $vars + $ctx + ['a' => $a, 'tab' => $tab, 'title' => $title, 'nav' => $ctx['isOwner'] ? 'acct' : $tab]);
}

function site_home(array $ctx): never {
    site_render($ctx, 'site_home', 'home', 'پیشخوان');
}

// ---------- file manager ----------
function clean_rel(string $p): string {
    $p = str_replace('\\', '/', $p);
    $parts = [];
    foreach (explode('/', $p) as $x) {
        if ($x === '' || $x === '.') continue;
        if ($x === '..') { array_pop($parts); continue; }
        $parts[] = $x;
    }
    return implode('/', $parts);
}

function join_rel(string $dir, string $name): string {
    if ($name === '' || str_contains($name, '/') || $name === '.' || $name === '..') throw new HelperError('نام نامعتبر است.');
    return clean_rel($dir . '/' . $name);
}

function files_page(array $ctx): never {
    $path = clean_rel(q('path'));
    $list = helper('fs.list', ['user' => $ctx['acct'], 'path' => $path]);
    site_render($ctx, 'site_files', 'files', 'مدیریت فایل', ['path' => $list['path'], 'entries' => $list['entries'], 'truncated' => $list['truncated']]);
}

function files_post(array $ctx): never {
    $u = $ctx['acct'];
    $dir = clean_rel(post('dir'));
    $back = $ctx['base'] . '/files?path=' . rawurlencode($dir);
    $sel = array_values(array_filter(array_map(fn($x) => is_string($x) ? join_rel($dir, $x) : '', (array)($_POST['sel'] ?? []))));
    $do = post('do');
    switch ($do) {
        case 'mkdir':
            helper('fs.mkdir', ['user' => $u, 'path' => join_rel($dir, post('name'))]);
            break;
        case 'touch':
            helper('fs.touch', ['user' => $u, 'path' => join_rel($dir, post('name'))]);
            break;
        case 'rename':
            if (count($sel) !== 1) throw new HelperError('یک مورد را انتخاب کنید.');
            helper('fs.rename', ['user' => $u, 'from' => $sel[0], 'to' => join_rel($dir, post('name'))]);
            break;
        case 'move':
        case 'copy':
            if (!$sel) throw new HelperError('چیزی انتخاب نشده.');
            $target = clean_rel(post('target'));
            foreach ($sel as $s) helper($do === 'move' ? 'fs.rename' : 'fs.copy', ['user' => $u, 'from' => $s, 'to' => join_rel($target, basename($s))]);
            break;
        case 'delete':
            if (!$sel) throw new HelperError('چیزی انتخاب نشده.');
            $skip = post('skip_trash') === '1';
            helper('fs.delete', ['user' => $u, 'paths' => $sel, 'skip_trash' => $skip]);
            activity(($skip ? 'حذف دائمی' : 'انتقال به سطل زباله') . ': ' . implode(', ', $sel), $u);
            flash('ok', $skip ? 'برای همیشه حذف شد.' : 'به سطل زباله رفت؛ از تب «سطل زباله» برمی‌گردد.');
            redirect($back);
            break;
        case 'chmod':
            if (!$sel) throw new HelperError('چیزی انتخاب نشده.');
            foreach ($sel as $s) helper('fs.chmod', ['user' => $u, 'path' => $s, 'mode' => fa_to_en(post('mode'))]);
            break;
        case 'extract':
            if (count($sel) !== 1) throw new HelperError('یک فایل فشرده را انتخاب کنید.');
            helper('fs.extract', ['user' => $u, 'path' => $sel[0], 'dest' => $dir]);
            break;
        case 'compress':
            if (!$sel) throw new HelperError('چیزی انتخاب نشده.');
            $name = post('name') ?: 'archive-' . date('Ymd-His') . '.zip';
            if (!str_ends_with($name, '.zip')) $name .= '.zip';
            helper('fs.compress', ['user' => $u, 'paths' => $sel, 'dest' => join_rel($dir, $name)]);
            break;
        case 'download':
            if (count($sel) !== 1) throw new HelperError('یک مورد را انتخاب کنید.');
            activity('دانلود فایل ' . $sel[0], $u);
            stream_xfer(helper('fs.download', ['user' => $u, 'path' => $sel[0]]));
        case 'upload':
            $files = $_FILES['files'] ?? null;
            if (!$files || !is_array($files['name'])) throw new HelperError('فایلی انتخاب نشده.');
            $n = 0;
            foreach ($files['name'] as $i => $name) {
                if (($files['error'][$i] ?? 1) !== UPLOAD_ERR_OK) continue;
                $x = bin2hex(random_bytes(16));
                if (!move_uploaded_file($files['tmp_name'][$i], PANEL_XFER . '/' . $x)) continue;
                helper('fs.upload', ['user' => $u, 'xfer' => $x, 'path' => join_rel($dir, basename((string)$name))]);
                $n++;
            }
            flash('ok', fa($n) . ' فایل آپلود شد.');
            activity('آپلود ' . $n . ' فایل در /' . $dir, $u);
            redirect($back);
        default:
            throw new HelperError('عملیات ناشناخته.');
    }
    activity('فایل: ' . $do . ' در /' . $dir, $u);
    flash('ok', 'انجام شد.');
    redirect($back);
}

function files_edit(array $ctx): never {
    $path = clean_rel(q('path'));
    $r = helper('fs.read', ['user' => $ctx['acct'], 'path' => $path]);
    $text = base64_decode($r['content']);
    if (!mb_check_encoding($text, 'UTF-8')) throw new HelperError('این فایل متنی نیست و در ویرایشگر باز نمی‌شود.');
    site_render($ctx, 'site_edit', 'files', 'ویرایش فایل', ['path' => $path, 'text' => $text]);
}

function files_save(array $ctx): never {
    $path = clean_rel(post('path'));
    $text = $_POST['text'] ?? '';
    if (!is_string($text)) redirect($ctx['base'] . '/files');
    $text = str_replace("\r\n", "\n", $text);
    helper('fs.write', ['user' => $ctx['acct'], 'path' => $path, 'content' => base64_encode($text)]);
    activity('ویرایش فایل /' . $path, $ctx['acct']);
    flash('ok', 'ذخیره شد.');
    redirect($ctx['base'] . '/files/edit?path=' . rawurlencode($path));
}

// ---------- databases ----------
function db_page(array $ctx): never {
    site_render($ctx, 'site_databases', 'databases', 'دیتابیس‌ها', ['d' => helper('db.list', ['user' => $ctx['acct']])]);
}

function db_post(array $ctx): never {
    $u = $ctx['acct'];
    $a = account_info($u);
    $pre = $a['db_prefix'];
    $full = fn(string $k) => str_starts_with(post($k), $pre) ? post($k) : $pre . post($k);
    $back = $ctx['base'] . '/databases';
    switch (post('do')) {
        case 'create_db':
            helper('db.create', ['user' => $u, 'db' => $full('name')]);
            activity('ساخت دیتابیس ' . $full('name'), $u);
            flash('ok', 'دیتابیس ' . $full('name') . ' ساخته شد.');
            break;
        case 'drop_db':
            if (post('confirm') !== post('db')) throw new HelperError('برای حذف، نام دیتابیس را دقیق تایپ کنید.');
            helper('db.drop', ['user' => $u, 'db' => post('db')]);
            activity('حذف دیتابیس ' . post('db'), $u);
            flash('ok', 'دیتابیس حذف شد.');
            break;
        case 'create_user':
            $pw = post('password') !== '' ? post('password') : gen_password();
            helper('dbuser.create', ['user' => $u, 'dbuser' => $full('name'), 'password' => $pw]);
            if (post('db') !== '') helper('db.grant', ['user' => $u, 'dbuser' => $full('name'), 'db' => post('db')]);
            $_SESSION['once'] = ['title' => 'کاربر دیتابیس', 'rows' => [['کاربر', $full('name')], ['رمز', $pw], ['میزبان', 'localhost']]];
            activity('ساخت کاربر دیتابیس ' . $full('name'), $u);
            break;
        case 'passwd':
            $pw = post('password') !== '' ? post('password') : gen_password();
            helper('dbuser.passwd', ['user' => $u, 'dbuser' => post('dbuser'), 'password' => $pw]);
            $_SESSION['once'] = ['title' => 'رمز جدید دیتابیس', 'rows' => [['کاربر', post('dbuser')], ['رمز', $pw]]];
            activity('تغییر رمز کاربر دیتابیس ' . post('dbuser'), $u);
            break;
        case 'drop_user':
            helper('dbuser.drop', ['user' => $u, 'dbuser' => post('dbuser')]);
            activity('حذف کاربر دیتابیس ' . post('dbuser'), $u);
            flash('ok', 'کاربر حذف شد.');
            break;
        case 'grant':
            helper('db.grant', ['user' => $u, 'dbuser' => post('dbuser'), 'db' => post('db')]);
            activity('دسترسی ' . post('dbuser') . ' به ' . post('db'), $u);
            flash('ok', 'دسترسی داده شد.');
            break;
        case 'revoke':
            helper('db.revoke', ['user' => $u, 'dbuser' => post('dbuser'), 'db' => post('db')]);
            activity('برداشتن دسترسی ' . post('dbuser') . ' از ' . post('db'), $u);
            flash('ok', 'دسترسی برداشته شد.');
            break;
        case 'export':
            activity('خروجی دیتابیس ' . post('db'), $u);
            stream_xfer(helper('db.export', ['user' => $u, 'db' => post('db')]), 'application/gzip');
        case 'import':
            $f = $_FILES['sql'] ?? null;
            if (!$f || $f['error'] !== UPLOAD_ERR_OK) throw new HelperError('فایل SQL آپلود نشد (حداکثر ۵۱۲ مگابایت).');
            if (!preg_match('/\.(sql|sql\.gz|gz)$/i', (string)$f['name'])) throw new HelperError('فقط ‎.sql‎ یا ‎.sql.gz‎.');
            $x = bin2hex(random_bytes(16));
            if (!move_uploaded_file($f['tmp_name'], PANEL_XFER . '/' . $x)) throw new HelperError('ذخیره‌ی فایل نشد.');
            helper('db.import', ['user' => $u, 'db' => post('db'), 'xfer' => $x]);
            activity('ورود SQL به ' . post('db'), $u);
            flash('ok', 'فایل SQL وارد دیتابیس شد.');
            break;
    }
    redirect($back);
}

// ---------- email: see mail.php ----------

// ---------- cron ----------
function cron_page(array $ctx): never {
    $a = account_info($ctx['acct']);
    $jobs = $a['system'] ? null : helper('cron.get', ['user' => $ctx['acct']]);
    site_render($ctx, 'site_cron', 'cron', 'کرون‌جاب', ['jobs' => $jobs]);
}

function cron_post(array $ctx): never {
    $u = $ctx['acct'];
    $jobs = helper('cron.get', ['user' => $u]);
    $do = post('do');
    if ($do === 'add') {
        $sched = trim(preg_replace('/\s+/', ' ', fa_to_en(post('schedule'))));
        $cmd = post('command');
        if ($sched === '' || $cmd === '') throw new HelperError('زمان‌بندی و فرمان لازم است.');
        $jobs[] = $sched . ' ' . $cmd;
    } elseif ($do === 'delete') {
        $i = (int)post('i');
        if (!isset($jobs[$i])) redirect($ctx['base'] . '/cron');
        array_splice($jobs, $i, 1);
    }
    helper('cron.set', ['user' => $u, 'jobs' => $jobs]);
    activity('کرون: ' . $do, $u);
    flash('ok', 'کرون‌جاب‌ها ذخیره شد.');
    redirect($ctx['base'] . '/cron');
}

// ---------- logs ----------
function logs_page(array $ctx): never {
    $list = helper('logs.list', ['user' => $ctx['acct']]);
    $name = q('name');
    $lines = null;
    if ($name !== '' && isset($list[$name])) $lines = helper('logs.read', ['user' => $ctx['acct'], 'name' => $name, 'lines' => 300]);
    site_render($ctx, 'site_logs', 'logs', 'لاگ‌ها', ['list' => $list, 'name' => $name, 'lines' => $lines]);
}

// ---------- backups ----------
function backups_page(array $ctx): never {
    site_render($ctx, 'site_backups', 'backups', 'بکاپ‌ها', ['days' => helper('backup.list', ['user' => $ctx['acct']])]);
}

function backups_post(array $ctx): never {
    activity('دانلود بکاپ ' . post('date') . ' ' . post('file'), $ctx['acct']);
    stream_xfer(helper('backup.fetch', ['user' => $ctx['acct'], 'date' => post('date'), 'file' => post('file')]), 'application/gzip');
}

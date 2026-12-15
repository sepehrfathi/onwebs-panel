<?php
// Owner (admin.*) pages: dashboard, accounts, panel users, backups, security center, branding.
declare(strict_types=1);

function owner_dashboard(): never {
    if (srv_all()) owner_overview();   // v1.6 part C: "همه" in the server switch (app/src/sites.php)
    $rs = cur_server();   // v1.6: '' = this server; else a remote server of server.json (its health, usage and network)
    try { $health = srv_helper('sys.health'); } catch (HelperError $e) { if ($rs !== '') remote_down($e, '/'); throw $e; }
    $accounts = $rs === '' ? helper('acct.list') : [];
    try { $spark = srv_helper('metrics.spark'); } catch (HelperError) { $spark = null; }
    try { $mx = srv_helper('metrics.rows', ['range' => '24h']); } catch (HelperError) { $mx = null; }
    try { $net = srv_helper('metrics.net'); } catch (HelperError) { $net = null; }
    render('owner_dashboard', ['title' => 'داشبورد', 'nav' => 'home', 'health' => $health, 'accounts' => $accounts, 'spark' => $spark, 'mx' => $mx, 'net' => $net]);
}

function owner_new_account(): never {
    render('owner_new_account', ['title' => 'ساخت اکانت جدید', 'nav' => 'new', 'health' => helper('sys.health'), 'plans' => helper('plan.list')]);
}

function owner_create_account(): never {
    $args = [
        'user' => mb_strtolower(post('user')),
        'label' => post('label'),
        'domain' => mb_strtolower(preg_replace('#^(https?://)?(www\.)?#', '', post('domain'))),
        'quota_gb' => (int)fa_to_en(post('quota_gb', '5')),
        'php' => post('php', '8.3'),
        'plan' => post('plan'),
    ];
    helper('acct.create', $args); unset($_SESSION['acct_nav']);
    activity('ساخت اکانت ' . $args['user'] . ' برای ' . $args['domain'], $args['user']);
    $msg = 'اکانت ' . $args['user'] . ' ساخته شد.';
    if (post('make_login') === '1') {
        $pw = gen_password();
        db()->prepare('INSERT INTO users(username,role,account,name,pass_hash,must_change,created) VALUES(?,?,?,?,?,1,?)')
            ->execute([$args['user'], 'client', $args['user'], $args['label'], hash_pass($pw), date('Y-m-d H:i:s')]);
        $_SESSION['once'] = ['title' => 'ورود مشتری', 'rows' => [['نشانی پنل', panel_url(conf()['client_host'] ?? 'panel')], ['نام کاربری', $args['user']], ['رمز موقت', $pw]]];
        $msg .= ' ورود مشتری هم ساخته شد.';
    }
    flash('ok', $msg);
    redirect('/account/' . $args['user']);
}

function owner_account(string $acct): never {
    $a = account_info($acct);
    $st = db()->prepare("SELECT id,username,name,last_login,disabled,totp_enabled FROM users WHERE role='client' AND account=?");
    $st->execute([$acct]);
    render('owner_account', ['title' => $a['label'] ?? $acct, 'nav' => 'acct', 'acct' => $acct, 'a' => $a, 'logins' => $st->fetchAll(),
        'plans' => helper('plan.list'), 'dns' => helper('dns.check', ['user' => $acct]),
        'base' => '/account/' . $acct, 'tab' => 'home']);
}

function owner_account_post(string $acct): never {
    $do = post('do');
    switch ($do) {
        case 'resize':
            helper('acct.resize', ['user' => $acct, 'quota_gb' => (int)fa_to_en(post('quota_gb'))]);
            activity('افزایش فضای دیسک به ' . post('quota_gb') . 'G', $acct);
            flash('ok', 'فضای دیسک افزایش یافت.');
            break;
        case 'suspend':
            helper('acct.suspend', ['user' => $acct]);
            activity('تعلیق اکانت', $acct);
            flash('ok', 'اکانت تعلیق شد؛ سایت‌ها صفحه‌ی «تعلیق» نشان می‌دهند.');
            break;
        case 'unsuspend':
            helper('acct.unsuspend', ['user' => $acct]);
            activity('رفع تعلیق اکانت', $acct);
            flash('ok', 'اکانت دوباره فعال شد.');
            break;
        case 'delete':
            helper('acct.delete', ['user' => $acct, 'confirm' => post('confirm')]); unset($_SESSION['acct_nav']);
            db()->prepare("UPDATE users SET disabled=1 WHERE role='client' AND account=?")->execute([$acct]);
            activity('حذف (terminate) اکانت', $acct);
            flash('ok', 'اکانت ' . $acct . ' حذف شد. دیسک و آخرین دیتابیس‌ها در ‎/var/lib/volumes/deleted‎ نگه داشته شد.');
            redirect('/');
        case 'plan':
            $p = helper('acct.set_plan', ['user' => $acct, 'plan' => post('plan')]);
            activity('تغییر پکیج به ' . (post('plan') ?: 'بدون پکیج'), $acct);
            flash('ok', $p ? 'پکیج «' . $p['name'] . '» اعمال شد (دیسک، رم، CPU و سقف‌ها).' : 'پکیج برداشته شد؛ اکانت محدودیت پکیجی ندارد.');
            break;
        case 'label':
            helper('acct.label', ['user' => $acct, 'label' => post('label')]);
            flash('ok', 'نام نمایشی ذخیره شد.');
            break;
        case 'domain_add':
            $d = mb_strtolower(preg_replace('#^(https?://)?(www\.)?#', '', post('domain')));
            $root = post('docroot') !== '' ? post('docroot') : $d;
            helper('domain.add', ['user' => $acct, 'domain' => $d, 'docroot' => $root, 'php' => post('php', '8.3')]);
            activity('افزودن دامنه ' . $d, $acct);
            flash('ok', 'دامنه‌ی ' . $d . ' اضافه شد.');
            break;
        default:
            site_common_post($acct, $do);
    }
    redirect('/account/' . $acct);
}

/** Actions both the owner and the client may do on an account's domains (PHP version, SSL). */
function site_common_post(string $acct, string $do): void {
    if ($do === 'php') {
        helper('php.set', ['user' => $acct, 'domain' => post('domain'), 'php' => post('php')]);
        activity('PHP ' . post('php') . ' برای ' . post('domain'), $acct);
        flash('ok', 'نسخه‌ی PHP برای ' . post('domain') . ' عوض شد.');
    } elseif ($do === 'ssl') {
        $r = helper('ssl.issue', ['user' => $acct, 'domain' => post('domain'), 'www' => true]);
        activity('صدور SSL برای ' . post('domain'), $acct);
        flash('ok', 'گواهی SSL صادر شد' . ($r ? ' (تا ' . jdate($r['expires'], false) . ')' : '') . '.');
    } else {
        flash('error', 'عملیات ناشناخته.');
    }
}

function owner_users(): never {
    $users = db()->query('SELECT id,username,role,account,name,disabled,totp_enabled,last_login,last_ip,must_change FROM users ORDER BY role DESC, username')->fetchAll();
    render('owner_users', ['title' => 'کاربران پنل', 'nav' => 'users', 'users' => $users, 'accounts' => helper('acct.list')]);
}

function owner_users_post(): never {
    $do = post('do');
    $me = current_user();
    if ($do === 'create') {
        $role = post('role') === 'owner' ? 'owner' : 'client';
        $username = mb_strtolower(post('username'));
        if (!preg_match('/^[a-z][a-z0-9._-]{2,31}$/', $username)) { flash('error', 'نام کاربری: ۳ تا ۳۲ نویسه، حروف کوچک انگلیسی و عدد.'); redirect('/users'); }
        $account = null;
        if ($role === 'client') {
            $account = post('account');
            if (!array_key_exists($account, helper('acct.list'))) { flash('error', 'اکانت را انتخاب کنید.'); redirect('/users'); }
        }
        $pw = gen_password();
        try {
            db()->prepare('INSERT INTO users(username,role,account,name,pass_hash,must_change,created) VALUES(?,?,?,?,?,1,?)')
                ->execute([$username, $role, $account, post('name'), hash_pass($pw), date('Y-m-d H:i:s')]);
        } catch (PDOException) {
            flash('error', 'این نام کاربری وجود دارد.');
            redirect('/users');
        }
        activity('ساخت کاربر پنل ' . $username . ' (' . $role . ')', $account);
        $host = $role === 'owner' ? (conf()['admin_host'] ?? '') : (conf()['client_host'] ?? '');
        $_SESSION['once'] = ['title' => 'کاربر جدید', 'rows' => [['نشانی پنل', panel_url($host)], ['نام کاربری', $username], ['رمز موقت', $pw]]];
        redirect('/users');
    }
    $id = (int)post('id');
    $st = db()->prepare('SELECT * FROM users WHERE id=?');
    $st->execute([$id]);
    $u = $st->fetch();
    if (!$u) redirect('/users');
    if ((int)$u['id'] === (int)$me['id'] && in_array($do, ['disable', 'delete', 'reset2fa'], true)) {
        flash('error', 'این کار روی حساب خودتان مجاز نیست.');
        redirect('/users');
    }
    switch ($do) {
        case 'reset':
            $pw = gen_password();
            db()->prepare('UPDATE users SET pass_hash=?, must_change=1 WHERE id=?')->execute([hash_pass($pw), $id]);
            $_SESSION['once'] = ['title' => 'رمز موقت جدید', 'rows' => [['نام کاربری', $u['username']], ['رمز موقت', $pw]]];
            activity('ریست رمز کاربر ' . $u['username'], $u['account']);
            break;
        case 'disable':
            db()->prepare('UPDATE users SET disabled=1 WHERE id=?')->execute([$id]);
            activity('غیرفعال کردن کاربر ' . $u['username'], $u['account']);
            break;
        case 'enable':
            db()->prepare('UPDATE users SET disabled=0 WHERE id=?')->execute([$id]);
            activity('فعال کردن کاربر ' . $u['username'], $u['account']);
            break;
        case 'reset2fa':
            db()->prepare('UPDATE users SET totp_secret=NULL, totp_enabled=0, totp_last=0 WHERE id=?')->execute([$id]);
            db()->prepare('DELETE FROM passkeys WHERE user_id=?')->execute([$id]);
            activity('ریست ورود دومرحله‌ای ' . $u['username'], $u['account']);
            break;
        case 'delete':
            db()->prepare('DELETE FROM passkeys WHERE user_id=?')->execute([$id]);
            db()->prepare('DELETE FROM users WHERE id=?')->execute([$id]);
            activity('حذف کاربر پنل ' . $u['username'], $u['account']);
            break;
    }
    flash('ok', 'انجام شد.');
    redirect('/users');
}

function owner_backups(): never {
    render('owner_backups', ['title' => 'بکاپ‌ها', 'nav' => 'backups', 'b' => helper('backup.all')]);
}

function owner_security(): never {
    $act = db()->query('SELECT * FROM activity ORDER BY id DESC LIMIT 150')->fetchAll();
    $auth = is_readable(PANEL_AUTH_LOG) ? array_slice(file(PANEL_AUTH_LOG, FILE_IGNORE_NEW_LINES) ?: [], -60) : [];
    if (count($auth) < 60 && @is_readable(PANEL_AUTH_LOG . '.1')) {   // v1.6: just after a log rotation, the end of the previous file too
        $auth = array_slice(array_merge(@file(PANEL_AUTH_LOG . '.1', FILE_IGNORE_NEW_LINES) ?: [], $auth), -60);
    }
    render('owner_security', ['title' => 'مرکز امنیت', 'nav' => 'sec', 'bans' => helper('f2b.status'), 'activity' => $act,
        'authlog' => array_reverse($auth), 'audit' => array_reverse(helper('audit.tail'))]);
}

function owner_security_post(): never {
    if (post('do') === 'unban') {
        helper('f2b.unban', ['jail' => post('jail'), 'ip' => post('ip')]);
        activity('آزاد کردن IP ' . post('ip') . ' از ' . post('jail'));
        flash('ok', 'IP آزاد شد.');
    }
    redirect('/security-center');
}

function owner_svc_post(): never {
    helper('svc.restart', ['unit' => post('unit')]);
    activity('ری‌استارت سرویس ' . post('unit'));
    flash('ok', 'سرویس ' . post('unit') . ' دوباره راه‌اندازی شد.');
    redirect('/');
}

function owner_settings(): never {
    render('owner_settings', ['title' => 'تنظیمات و برند', 'nav' => 'settings']);
}

function owner_settings_post(): never {
    $name = post('brand_name');
    $company = post('brand_company');
    $color = post('brand_color');
    if ($name === '' || mb_strlen($name) > 60 || mb_strlen($company) > 60) { flash('error', 'نام‌ها حداکثر ۶۰ نویسه.'); redirect('/settings'); }
    if (!preg_match('/^#[0-9a-fA-F]{6}$/', $color)) { flash('error', 'رنگ باید به شکل ‎#10377a‎ باشد.'); redirect('/settings'); }
    set_setting('brand_name', $name);
    set_setting('brand_company', $company);
    set_setting('brand_color', strtolower($color));
    set_setting('brand_support', mb_substr(post('brand_support'), 0, 200));
    foreach (['logo' => 'brand_logo', 'mark' => 'brand_mark'] as $field => $key) {
        $f = $_FILES[$field] ?? null;
        if (!$f || ($f['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) continue;
        if ($f['error'] !== UPLOAD_ERR_OK || $f['size'] > 1024 * 1024) { flash('error', 'فایل لوگو نامعتبر یا بزرگ‌تر از ۱ مگابایت است.'); redirect('/settings'); }
        $info = @getimagesize($f['tmp_name']);
        $ext = ['image/png' => 'png', 'image/webp' => 'webp', 'image/jpeg' => 'jpg'][$info['mime'] ?? ''] ?? null;
        if (!$ext) { flash('error', 'لوگو فقط PNG، WebP یا JPG.'); redirect('/settings'); }
        $name2 = $field . '-' . bin2hex(random_bytes(6)) . '.' . $ext;
        if (!move_uploaded_file($f['tmp_name'], PANEL_BRAND_DIR . '/' . $name2)) { flash('error', 'ذخیره‌ی لوگو نشد.'); redirect('/settings'); }
        chmod(PANEL_BRAND_DIR . '/' . $name2, 0644);
        set_setting($key, '/brand/' . $name2);
    }
    if (post('reset_logo') === '1') { set_setting('brand_logo', '/assets/logo.webp'); set_setting('brand_mark', '/assets/mark.png'); }
    activity('ویرایش برند پنل');
    flash('ok', 'تنظیمات ذخیره شد.');
    redirect('/settings');
}

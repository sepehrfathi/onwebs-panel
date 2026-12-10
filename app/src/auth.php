<?php
// Login, 2FA, logout, own password/2FA management.
declare(strict_types=1);

function show_login(): never {
    if (current_user()) redirect('/');
    render('login', ['title' => 'ورود', 'bare' => true]);
}

function do_login(): never {
    $username = mb_strtolower(fa_to_en(post('username')));
    $password = $_POST['password'] ?? '';
    if (!is_string($password) || $username === '' || strlen($username) > 64) redirect('/login');
    if (too_many_attempts($username)) {
        auth_log('auth blocked', $username);
        flash('error', 'تلاش‌های ناموفق زیاد بود. ۱۵ دقیقه‌ی دیگر دوباره امتحان کنید.');
        redirect('/login');
    }
    $st = db()->prepare('SELECT * FROM users WHERE username=?');
    $st->execute([$username]);
    $u = $st->fetch();
    $wantRole = role() === 'admin' ? 'owner' : 'client';
    // unknown user: still spend the same time hashing, so timing does not reveal valid usernames
    $ok = $u ? password_verify($password, $u['pass_hash']) : (hash_pass(bin2hex(random_bytes(8))) && false);
    if (!$u || !$ok || $u['disabled'] || $u['role'] !== $wantRole) {
        record_failure($username);
        usleep(random_int(200000, 500000));
        flash('error', 'نام کاربری یا رمز عبور درست نیست.');
        redirect('/login');
    }
    if (password_needs_rehash($u['pass_hash'], PASSWORD_ARGON2ID)) {
        db()->prepare('UPDATE users SET pass_hash=? WHERE id=?')->execute([hash_pass($password), $u['id']]);
    }
    session_regenerate_id(true);
    $_SESSION = ['pending_uid' => (int)$u['id'], 'pending_at' => time(), 'csrf' => bin2hex(random_bytes(32))];
    if ($u['totp_enabled']) redirect('/login/2fa');
    finish_login($u);
}

function finish_login(array $u): never {
    session_regenerate_id(true);
    $_SESSION = [
        'uid' => (int)$u['id'], 'authed' => true, 'born' => time(), 'seen' => time(),
        'fp' => hash('sha256', ($_SERVER['HTTP_USER_AGENT'] ?? '') . '|' . role()),
        'csrf' => bin2hex(random_bytes(32)),
    ];
    db()->prepare('UPDATE users SET last_login=?, last_ip=? WHERE id=?')->execute([date('Y-m-d H:i:s'), client_ip(), $u['id']]);
    auth_log('auth success', $u['username']);
    db()->prepare('INSERT INTO activity(ts,username,account,ip,action) VALUES(?,?,?,?,?)')
        ->execute([date('Y-m-d H:i:s'), $u['username'], $u['account'], client_ip(), 'ورود به پنل']);
    redirect('/');
}

function pending_user(): array {
    $id = $_SESSION['pending_uid'] ?? 0;
    if (!$id || time() - ($_SESSION['pending_at'] ?? 0) > 300) {
        $_SESSION = [];
        redirect('/login');
    }
    $st = db()->prepare('SELECT * FROM users WHERE id=? AND disabled=0');
    $st->execute([$id]);
    $u = $st->fetch();
    if (!$u) redirect('/login');
    return $u;
}

function show_login_2fa(): never {
    pending_user();
    render('login_2fa', ['title' => 'ورود دومرحله‌ای', 'bare' => true]);
}

function do_login_2fa(): never {
    $u = pending_user();
    if (too_many_attempts($u['username'])) {
        $_SESSION = [];
        flash('error', 'تلاش‌های ناموفق زیاد بود. ۱۵ دقیقه‌ی دیگر دوباره امتحان کنید.');
        redirect('/login');
    }
    $step = totp_verify((string)$u['totp_secret'], post('code'), (int)$u['totp_last']);
    if (!$step) {
        record_failure($u['username'], 'auth 2fa failure');
        flash('error', 'کد ورود دومرحله‌ای درست نیست.');
        redirect('/login/2fa');
    }
    db()->prepare('UPDATE users SET totp_last=? WHERE id=?')->execute([$step, $u['id']]);
    finish_login($u);
}

function do_logout(): never {
    $_SESSION = [];
    session_regenerate_id(true);
    session_destroy();
    redirect('/login');
}

function show_security(): never {
    $me = current_user();
    $qr = null;
    if (!empty($_SESSION['totp_new'])) {
        $issuer = rawurlencode(brand()['name']);
        $label = rawurlencode(brand()['name'] . ':' . $me['username']);
        $uri = 'otpauth://totp/' . $label . '?secret=' . $_SESSION['totp_new'] . '&issuer=' . $issuer;
        try {
            $qr = 'data:image/svg+xml;base64,' . base64_encode((string)helper('qr.svg', ['text' => $uri]));
        } catch (HelperError) {
            $qr = null;
        }
    }
    render('security', ['title' => 'امنیت حساب', 'nav' => 'security', 'qr' => $qr, 'newSecret' => $_SESSION['totp_new'] ?? null]);
}

function do_change_password(): never {
    $me = current_user();
    $cur = $_POST['current'] ?? '';
    $new = $_POST['new'] ?? '';
    $rep = $_POST['repeat'] ?? '';
    if (!is_string($cur) || !is_string($new) || !password_verify($cur, $me['pass_hash'])) {
        record_failure($me['username'], 'password change failure');
        flash('error', 'رمز فعلی درست نیست.');
        redirect('/security');
    }
    if ($new !== $rep) { flash('error', 'تکرار رمز یکی نیست.'); redirect('/security'); }
    if ($err = strong_password($new)) { flash('error', $err); redirect('/security'); }
    db()->prepare('UPDATE users SET pass_hash=?, must_change=0 WHERE id=?')->execute([hash_pass($new), $me['id']]);
    activity('تغییر رمز عبور خود');
    flash('ok', 'رمز عبور عوض شد.');
    redirect('/security');
}

function do_2fa(): never {
    $me = current_user();
    $a = post('a');
    if ($a === 'start') {
        $_SESSION['totp_new'] = b32_encode(random_bytes(20));
        redirect('/security');
    }
    if ($a === 'confirm' && !empty($_SESSION['totp_new'])) {
        $step = totp_verify($_SESSION['totp_new'], post('code'));
        if (!$step) { flash('error', 'کد درست نیست؛ ساعت گوشی را هم بررسی کنید.'); redirect('/security'); }
        db()->prepare('UPDATE users SET totp_secret=?, totp_enabled=1, totp_last=? WHERE id=?')->execute([$_SESSION['totp_new'], $step, $me['id']]);
        unset($_SESSION['totp_new']);
        activity('فعال کردن ورود دومرحله‌ای');
        flash('ok', 'ورود دومرحله‌ای فعال شد.');
        redirect('/security');
    }
    if ($a === 'cancel') { unset($_SESSION['totp_new']); redirect('/security'); }
    if ($a === 'disable' && $me['totp_enabled']) {
        if ($me['role'] === 'owner') { flash('error', 'برای مدیر، ورود دومرحله‌ای قابل خاموش کردن نیست.'); redirect('/security'); }
        if (!totp_verify((string)$me['totp_secret'], post('code'), (int)$me['totp_last'])) { flash('error', 'کد درست نیست.'); redirect('/security'); }
        db()->prepare('UPDATE users SET totp_secret=NULL, totp_enabled=0 WHERE id=?')->execute([$me['id']]);
        activity('خاموش کردن ورود دومرحله‌ای');
        flash('ok', 'ورود دومرحله‌ای خاموش شد.');
    }
    redirect('/security');
}

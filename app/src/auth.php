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
    if (has_second_factor($u)) redirect('/login/2fa');
    finish_login($u);
}

/** Username-less sign-in with a passkey (the passkey itself is possession + biometric/PIN). POST a=options|verify */
function passkey_login(): never {
    if (post('a') === 'options') {
        if (too_many_attempts('-passkey-')) json_out(['error' => 'تلاش‌های ناموفق زیاد بود. ۱۵ دقیقه‌ی دیگر دوباره امتحان کنید.'], 429);
        wa_options_out(fn() => wa_get_options('login'));
    }
    try {
        [$pk, , $cnt] = wa_verify_get('login', $_POST, 'passkey_find');
        $st = db()->prepare('SELECT * FROM users WHERE id=? AND disabled=0');
        $st->execute([$pk['user_id']]);
        $u = $st->fetch();
        if (!$u || $u['role'] !== (role() === 'admin' ? 'owner' : 'client')) throw new WebAuthnError('wrong panel');
    } catch (WebAuthnError $e) {
        wa_fail($e);
    }
    passkey_used($pk, $cnt);
    finish_login($u, 'Passkey «' . $pk['name'] . '»', true);
}

/** Second step after the password: a passkey instead of the 6-digit code. */
function passkey_2fa(): never {
    $u = pending_user();
    if (too_many_attempts($u['username'])) json_out(['error' => 'تلاش‌های ناموفق زیاد بود. ۱۵ دقیقه‌ی دیگر دوباره امتحان کنید.'], 429);
    if (post('a') === 'options') wa_options_out(fn() => wa_get_options('2fa', array_column(passkeys_of((int)$u['id']), 'cred_id')));
    try {
        [$pk, , $cnt] = wa_verify_get('2fa', $_POST, 'passkey_find');
        if ((int)$pk['user_id'] !== (int)$u['id']) throw new WebAuthnError('passkey of another user');
    } catch (WebAuthnError $e) {
        wa_fail($e, $u['username']);
    }
    passkey_used($pk, $cnt);
    finish_login($u, 'رمز + Passkey «' . $pk['name'] . '»', true);
}

function finish_login(array $u, string $how = '', bool $json = false): never {
    session_regenerate_id(true);
    $_SESSION = [
        'uid' => (int)$u['id'], 'authed' => true, 'born' => time(), 'seen' => time(),
        'fp' => session_fp(),
        'csrf' => bin2hex(random_bytes(32)),
    ];
    db()->prepare('UPDATE users SET last_login=?, last_ip=? WHERE id=?')->execute([date('Y-m-d H:i:s'), client_ip(), $u['id']]);
    auth_log($how !== '' ? 'auth success passkey' : 'auth success', $u['username']);
    db()->prepare('INSERT INTO activity(ts,username,account,ip,action) VALUES(?,?,?,?,?)')
        ->execute([date('Y-m-d H:i:s'), $u['username'], $u['account'], client_ip(), 'ورود به پنل' . ($how !== '' ? ' با ' . $how : '')]);
    if ($json) json_out(['redirect' => '/']);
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
    $u = pending_user();
    render('login_2fa', ['title' => 'ورود دومرحله‌ای', 'bare' => true, 'hasTotp' => (bool)$u['totp_enabled'], 'hasPasskey' => (bool)passkeys_of((int)$u['id'])]);
}

function do_login_2fa(): never {
    $u = pending_user();
    if (too_many_attempts($u['username'])) {
        $_SESSION = [];
        flash('error', 'تلاش‌های ناموفق زیاد بود. ۱۵ دقیقه‌ی دیگر دوباره امتحان کنید.');
        redirect('/login');
    }
    $step = $u['totp_enabled'] ? totp_verify((string)$u['totp_secret'], post('code'), (int)$u['totp_last']) : false;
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
    render('security', ['title' => 'امنیت حساب', 'nav' => 'security', 'qr' => $qr, 'newSecret' => $_SESSION['totp_new'] ?? null, 'passkeys' => passkeys_of((int)$me['id'])]);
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
        if ($me['role'] === 'owner' && !passkeys_of((int)$me['id'])) { flash('error', 'برای مدیر، کد دومرحله‌ای فقط وقتی خاموش می‌شود که دست‌کم یک Passkey داشته باشید.'); redirect('/security'); }
        if (!totp_verify((string)$me['totp_secret'], post('code'), (int)$me['totp_last'])) { flash('error', 'کد درست نیست.'); redirect('/security'); }
        db()->prepare('UPDATE users SET totp_secret=NULL, totp_enabled=0 WHERE id=?')->execute([$me['id']]);
        activity('خاموش کردن ورود دومرحله‌ای');
        flash('ok', 'ورود دومرحله‌ای خاموش شد.');
    }
    redirect('/security');
}


/** Own passkeys: a=options (needs current password) | register | rename | delete */
function do_passkey(): never {
    $me = current_user();
    $mine = passkeys_of((int)$me['id']);
    $a = post('a');
    if ($a === 'options') {
        $pw = $_POST['password'] ?? '';
        if (too_many_attempts($me['username'])) json_out(['error' => 'تلاش‌های ناموفق زیاد بود؛ کمی بعد دوباره امتحان کنید.'], 429);
        if (!is_string($pw) || !password_verify($pw, $me['pass_hash'])) {
            record_failure($me['username'], 'passkey add: wrong password');
            json_out(['error' => 'رمز عبور فعلی درست نیست.'], 400);
        }
        if (count($mine) >= PASSKEY_MAX) json_out(['error' => 'حداکثر ' . fa(PASSKEY_MAX) . ' Passkey می‌توانید داشته باشید؛ اول یکی را حذف کنید.'], 400);
        $name = trim(post('name'));
        if ($name === '' || mb_strlen($name) > 40) json_out(['error' => 'برای Passkey یک نام کوتاه بنویسید (مثلاً «آیفون» یا «لپ‌تاپ»).'], 400);
        wa_options_out(function () use ($me, $mine, $name): array {
            $o = wa_create_options($me, array_column($mine, 'cred_id'));
            $_SESSION['wa']['name'] = $name;
            return $o;
        });
    }
    if ($a === 'register') {
        $name = (string)($_SESSION['wa']['name'] ?? 'Passkey');
        try {
            $r = wa_verify_create(post('clientDataJSON'), post('attestationObject'));
            if ($r['uid'] !== (int)$me['id']) throw new WebAuthnError('user changed');
            if (count($mine) >= PASSKEY_MAX) throw new WebAuthnError('limit');
            if (passkey_find($r['cred_id'])) throw new WebAuthnError('already registered');
        } catch (WebAuthnError $e) {
            wa_fail($e, $me['username']);
        }
        db()->prepare('INSERT INTO passkeys(user_id,cred_id,pubkey,alg,sign_count,name,aaguid,created) VALUES(?,?,?,?,?,?,?,?)')
            ->execute([$me['id'], $r['cred_id'], $r['pubkey'], $r['alg'], $r['count'], $name, $r['aaguid'], date('Y-m-d H:i:s')]);
        activity('افزودن Passkey «' . $name . '»');
        auth_log('passkey added', $me['username']);
        flash('ok', 'Passkey «' . $name . '» ساخته شد. از این به بعد می‌توانید با آن وارد شوید.');
        json_out(['redirect' => '/security']);
    }
    $id = (int)post('id');
    $pk = array_values(array_filter($mine, fn($p) => (int)$p['id'] === $id))[0] ?? null;
    if (!$pk) { flash('error', 'Passkey پیدا نشد.'); redirect('/security'); }
    if ($a === 'rename') {
        $name = trim(post('name'));
        if ($name !== '' && mb_strlen($name) <= 40) {
            db()->prepare('UPDATE passkeys SET name=? WHERE id=?')->execute([$name, $id]);
            flash('ok', 'نام Passkey عوض شد.');
        }
    } elseif ($a === 'delete') {
        if ($me['role'] === 'owner' && !$me['totp_enabled'] && count($mine) === 1) {
            flash('error', 'این آخرین روش ورود دومرحله‌ای شماست. اول یک Passkey دیگر بسازید یا کد Authenticator را فعال کنید.');
            redirect('/security');
        }
        db()->prepare('DELETE FROM passkeys WHERE id=? AND user_id=?')->execute([$id, $me['id']]);
        activity('حذف Passkey «' . $pk['name'] . '»');
        auth_log('passkey removed', $me['username']);
        flash('ok', 'Passkey «' . $pk['name'] . '» حذف شد.');
    }
    redirect('/security');
}


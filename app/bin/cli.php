<?php
// OnWebs Panel CLI (run as the panel user):  php cli.php create-owner <username> [name]   — password is read from stdin, never from argv.
//                                             php cli.php reset-2fa <username>
//   v1.6 (tests/server_test.py only):          php cli.php test-owner owptest<x>         — stdin: password, then a base32 TOTP secret
//                                             php cli.php delete-test-owner owptest<x>
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(1);
$_SERVER['PANEL_ROLE'] = 'admin';
require __DIR__ . '/../src/core.php';
$cmd = $argv[1] ?? '';
$user = strtolower($argv[2] ?? '');
if ($cmd === 'create-owner') {
    if (!preg_match('/^[a-z][a-z0-9._-]{2,31}$/', $user)) { fwrite(STDERR, "bad username\n"); exit(2); }
    $pw = trim((string)fgets(STDIN));
    if (strlen($pw) < 10) { fwrite(STDERR, "password too short\n"); exit(2); }
    $st = db()->prepare('SELECT id FROM users WHERE username=?');
    $st->execute([$user]);
    if ($st->fetchColumn()) {
        db()->prepare("UPDATE users SET pass_hash=?, must_change=1, disabled=0 WHERE username=? AND role='owner'")->execute([hash_pass($pw), $user]);
        echo "owner $user: password reset\n";
    } else {
        db()->prepare("INSERT INTO users(username,role,name,pass_hash,must_change,created) VALUES(?, 'owner', ?, ?, 1, ?)")
            ->execute([$user, $argv[3] ?? 'مدیر سرور', hash_pass($pw), date('Y-m-d H:i:s')]);
        echo "owner $user: created\n";
    }
    exit(0);
}
if ($cmd === 'reset-2fa') {
    db()->prepare('UPDATE users SET totp_secret=NULL, totp_enabled=0, totp_last=0 WHERE username=?')->execute([$user]);
    db()->prepare('DELETE FROM passkeys WHERE user_id=(SELECT id FROM users WHERE username=?)')->execute([$user]);
    echo "2fa reset for $user\n";
    exit(0);
}
if ($cmd === 'test-owner' || $cmd === 'delete-test-owner') {   // a short-lived owner for tests: name owptest…, never a real owner
    if (!preg_match('/^owptest[a-z0-9]{1,16}$/', $user)) { fwrite(STDERR, "test owners are named owptest<letters/digits>\n"); exit(2); }
    if ($cmd === 'delete-test-owner') {
        db()->prepare('DELETE FROM passkeys WHERE user_id IN (SELECT id FROM users WHERE username=?)')->execute([$user]);
        db()->prepare('DELETE FROM users WHERE username=?')->execute([$user]);
        db()->prepare('DELETE FROM attempts WHERE username=?')->execute([$user]);
        echo "test owner $user: deleted\n";
        exit(0);
    }
    $pw = trim((string)fgets(STDIN));
    $sec = strtoupper(trim((string)fgets(STDIN)));
    if (strlen($pw) < 12 || !preg_match('/^[A-Z2-7]{16,64}$/', $sec)) { fwrite(STDERR, "stdin: password (12+), then a base32 TOTP secret\n"); exit(2); }
    $st = db()->prepare('SELECT id FROM users WHERE username=?');
    $st->execute([$user]);
    if ($st->fetchColumn()) { fwrite(STDERR, "$user exists\n"); exit(3); }
    db()->prepare("INSERT INTO users(username,role,name,pass_hash,totp_secret,totp_enabled,must_change,created) VALUES(?, 'owner', 'server test', ?, ?, 1, 0, ?)")
        ->execute([$user, hash_pass($pw), $sec, date('Y-m-d H:i:s')]);
    echo "test owner $user: created\n";
    exit(0);
}
if ($cmd === 'init') { db(); echo "db ok\n"; exit(0); }
fwrite(STDERR, "usage: cli.php create-owner <user> [name] | reset-2fa <user> | init\n");
exit(2);

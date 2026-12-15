<?php
// Passkeys (WebAuthn) without third-party code: minimal CBOR, COSE→PEM, and the checks of WebAuthn L2 §7.1/§7.2
// that matter for a first-party login (no attestation trust: attestation "none").
// Relying party = the panel hostname itself (admin.* and panel.* are separate RPs), origin must be https://<that host>
// (with :port when the panel listens on a port other than 443; the RP id never carries a port).
declare(strict_types=1);

const PASSKEY_MAX = 3;

class WebAuthnError extends RuntimeException {}

function b64u_enc(string $b): string { return rtrim(strtr(base64_encode($b), '+/', '-_'), '='); }
function b64u_dec(string $s): string {
    if (!preg_match('/^[A-Za-z0-9_-]*$/', $s)) throw new WebAuthnError('bad base64url');
    $r = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
    if ($r === false) throw new WebAuthnError('bad base64url');
    return $r;
}

// ---------- CBOR (RFC 8949), only what authenticators emit ----------
function cbor_decode(string $d, int &$o = 0, int $depth = 0): mixed {
    if ($depth > 16) throw new WebAuthnError('cbor too deep');
    if ($o >= strlen($d)) throw new WebAuthnError('cbor truncated');
    $ib = ord($d[$o++]);
    $mt = $ib >> 5; $ai = $ib & 31;
    if ($mt === 7) {
        return match ($ai) { 20 => false, 21 => true, 22, 23 => null,
            default => throw new WebAuthnError('cbor simple/float not supported') };
    }
    if ($ai < 24) $v = $ai;
    elseif ($ai === 24) { $v = ord(cbor_take($d, $o, 1)); }
    elseif ($ai === 25) { $v = unpack('n', cbor_take($d, $o, 2))[1]; }
    elseif ($ai === 26) { $v = unpack('N', cbor_take($d, $o, 4))[1]; }
    elseif ($ai === 27) { $v = unpack('J', cbor_take($d, $o, 8))[1]; if ($v < 0) throw new WebAuthnError('cbor int too large'); }
    else throw new WebAuthnError('cbor indefinite length not supported');
    switch ($mt) {
        case 0: return $v;
        case 1: return -1 - $v;
        case 2: return cbor_take($d, $o, $v);
        case 3: return cbor_take($d, $o, $v);
        case 4:
            if ($v > 256) throw new WebAuthnError('cbor array too long');
            $a = [];
            for ($i = 0; $i < $v; $i++) $a[] = cbor_decode($d, $o, $depth + 1);
            return $a;
        case 5:
            if ($v > 256) throw new WebAuthnError('cbor map too long');
            $m = [];
            for ($i = 0; $i < $v; $i++) {
                $k = cbor_decode($d, $o, $depth + 1);
                if (!is_int($k) && !is_string($k)) throw new WebAuthnError('cbor map key');
                $m[$k] = cbor_decode($d, $o, $depth + 1);
            }
            return $m;
        case 6: return cbor_decode($d, $o, $depth + 1);   // tag: ignore, return content
    }
    throw new WebAuthnError('cbor type');
}

function cbor_take(string $d, int &$o, int $n): string {
    if ($n < 0 || $o + $n > strlen($d)) throw new WebAuthnError('cbor truncated');
    $r = substr($d, $o, $n);
    $o += $n;
    return $r;
}

// ---------- DER helpers for SubjectPublicKeyInfo ----------
function der_len(int $n): string {
    if ($n < 128) return chr($n);
    $b = ltrim(pack('N', $n), "\0");
    return chr(0x80 | strlen($b)) . $b;
}
function der(int $tag, string $body): string { return chr($tag) . der_len(strlen($body)) . $body; }
function der_uint(string $bytes): string {
    $bytes = ltrim($bytes, "\0");
    if ($bytes === '' || ord($bytes[0]) & 0x80) $bytes = "\0" . $bytes;
    return der(0x02, $bytes);
}

/** COSE_Key → [PEM, alg]. ES256 (P-256) and RS256 only. */
function cose_to_pem(array $k): array {
    $kty = $k[1] ?? null; $alg = $k[3] ?? null;
    if ($kty === 2 && $alg === -7 && ($k[-1] ?? null) === 1) {
        $x = $k[-2] ?? ''; $y = $k[-3] ?? '';
        if (!is_string($x) || !is_string($y) || strlen($x) !== 32 || strlen($y) !== 32) throw new WebAuthnError('bad EC key');
        $spki = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04" . $x . $y;
    } elseif ($kty === 3 && $alg === -257) {
        $n = $k[-1] ?? ''; $e = $k[-2] ?? '';
        if (!is_string($n) || !is_string($e) || strlen($n) < 256) throw new WebAuthnError('bad RSA key');
        $rsa = der(0x30, der_uint($n) . der_uint($e));
        $spki = der(0x30, der(0x30, hex2bin('06092a864886f70d0101010500')) . der(0x03, "\0" . $rsa));
    } else {
        throw new WebAuthnError('unsupported key type');
    }
    $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
    if (!openssl_pkey_get_public($pem)) throw new WebAuthnError('key rejected by openssl');
    return [$pem, $alg];
}

// ---------- ceremony pieces ----------
function wa_rp_id(): string {
    $h = strtolower((string)($_SERVER['HTTP_HOST'] ?? ''));
    if (!preg_match('/^([a-z0-9.-]+)(:\d{1,5})?$/', $h, $m)) throw new WebAuthnError('bad host');
    return $m[1];
}

/** Origin the browser must report: https://<Host as typed>, :443 left out. */
function wa_origin(): string {
    $o = self_origin();
    if ($o === '') throw new WebAuthnError('bad host');
    return $o;
}

/** Send ceremony options to the browser; a host that cannot be a relying party gets a clean error, not a 500. */
function wa_options_out(callable $make): never {
    try {
        $o = $make();
    } catch (WebAuthnError) {
        json_out(['error' => 'Passkey روی این نشانی پنل کار نمی‌کند.'], 400);
    }
    json_out($o);
}

/** New single-use challenge bound to this session and purpose (2 minutes). */
function wa_challenge(string $purpose, array $extra = []): string {
    $c = random_bytes(32);
    $_SESSION['wa'] = ['p' => $purpose, 'c' => b64u_enc($c), 'exp' => time() + 120] + $extra;
    return b64u_enc($c);
}

function wa_take(string $purpose): array {
    $w = $_SESSION['wa'] ?? null;
    unset($_SESSION['wa']);
    if (!$w || $w['p'] !== $purpose || $w['exp'] < time()) throw new WebAuthnError('challenge expired');
    return $w;
}

function wa_client_data(string $cdj, string $type, string $challenge): void {
    $c = json_decode($cdj, true);
    if (!is_array($c)) throw new WebAuthnError('bad clientData');
    if (($c['type'] ?? '') !== $type) throw new WebAuthnError('wrong ceremony');
    if (!hash_equals($challenge, (string)($c['challenge'] ?? ''))) throw new WebAuthnError('challenge mismatch');
    if (($c['origin'] ?? '') !== wa_origin()) throw new WebAuthnError('origin mismatch');
    if (!empty($c['crossOrigin'])) throw new WebAuthnError('cross-origin');
}

/** Parse authenticatorData; checks RP id hash, user present and user verified. */
function wa_auth_data(string $ad): array {
    if (strlen($ad) < 37) throw new WebAuthnError('authData too short');
    if (!hash_equals(hash('sha256', wa_rp_id(), true), substr($ad, 0, 32))) throw new WebAuthnError('rpId mismatch');
    $flags = ord($ad[32]);
    if (!($flags & 0x01)) throw new WebAuthnError('user not present');
    if (!($flags & 0x04)) throw new WebAuthnError('user not verified');
    $r = ['flags' => $flags, 'count' => unpack('N', substr($ad, 33, 4))[1]];
    if ($flags & 0x40) {   // attested credential data
        $o = 37;
        $r['aaguid'] = bin2hex(cbor_take($ad, $o, 16));
        $len = unpack('n', cbor_take($ad, $o, 2))[1];
        if ($len < 16 || $len > 1023) throw new WebAuthnError('bad credential id');
        $r['cred_id'] = cbor_take($ad, $o, $len);
        $key = cbor_decode($ad, $o);
        if (!is_array($key)) throw new WebAuthnError('bad key');
        $r['key'] = $key;
    }
    return $r;
}

/** Options for navigator.credentials.create() */
function wa_create_options(array $user, array $exclude): array {
    return [
        'challenge' => wa_challenge('reg', ['uid' => (int)$user['id']]),
        'rp' => ['id' => wa_rp_id(), 'name' => brand()['name']],
        'user' => ['id' => b64u_enc('onwebs-panel:' . $user['id']), 'name' => $user['username'], 'displayName' => $user['name'] ?: $user['username']],
        'pubKeyCredParams' => [['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -257]],
        'authenticatorSelection' => ['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => 'required'],
        'attestation' => 'none',
        'timeout' => 120000,
        'excludeCredentials' => array_map(fn($id) => ['type' => 'public-key', 'id' => $id], $exclude),
    ];
}

/** Options for navigator.credentials.get(); empty $allow = discoverable (username-less) login. */
function wa_get_options(string $purpose, array $allow = [], array $extra = []): array {
    return [
        'challenge' => wa_challenge($purpose, $extra + ['allow' => $allow]),
        'rpId' => wa_rp_id(),
        'userVerification' => 'required',
        'timeout' => 120000,
        'allowCredentials' => array_map(fn($id) => ['type' => 'public-key', 'id' => $id], $allow),
    ];
}

/** Verify a registration response; returns the row to store. */
function wa_verify_create(string $cdjB64, string $attB64): array {
    $w = wa_take('reg');
    $cdj = b64u_dec($cdjB64);
    wa_client_data($cdj, 'webauthn.create', $w['c']);
    $o = 0;
    $att = cbor_decode(b64u_dec($attB64), $o);
    if (!is_array($att) || !is_string($att['authData'] ?? null)) throw new WebAuthnError('bad attestation object');
    $ad = wa_auth_data($att['authData']);
    if (empty($ad['cred_id'])) throw new WebAuthnError('no credential');
    [$pem, $alg] = cose_to_pem($ad['key']);
    return ['uid' => $w['uid'], 'cred_id' => b64u_enc($ad['cred_id']), 'pubkey' => $pem, 'alg' => $alg, 'count' => $ad['count'], 'aaguid' => $ad['aaguid']];
}

/**
 * Verify an assertion. $find(credIdB64) must return the stored passkey row (with user_id, pubkey, sign_count) or null.
 * Returns [passkey row, challenge record, new sign count].
 */
function wa_verify_get(string $purpose, array $in, callable $find): array {
    $w = wa_take($purpose);
    $id = (string)($in['id'] ?? '');
    $pk = $find($id);
    if (!$pk) throw new WebAuthnError('unknown passkey');
    if (!empty($w['allow']) && !in_array($id, $w['allow'], true)) throw new WebAuthnError('passkey not allowed here');
    $cdj = b64u_dec((string)($in['clientDataJSON'] ?? ''));
    wa_client_data($cdj, 'webauthn.get', $w['c']);
    $adRaw = b64u_dec((string)($in['authenticatorData'] ?? ''));
    $ad = wa_auth_data($adRaw);
    $uh = (string)($in['userHandle'] ?? '');
    if ($uh !== '' && b64u_dec($uh) !== 'onwebs-panel:' . $pk['user_id']) throw new WebAuthnError('user handle mismatch');
    $sig = b64u_dec((string)($in['signature'] ?? ''));
    if (openssl_verify($adRaw . hash('sha256', $cdj, true), $sig, $pk['pubkey'], OPENSSL_ALGO_SHA256) !== 1) throw new WebAuthnError('bad signature');
    if (($ad['count'] !== 0 || $pk['sign_count'] !== 0) && $ad['count'] <= (int)$pk['sign_count']) throw new WebAuthnError('signature counter went back (cloned key?)');
    return [$pk, $w, $ad['count']];
}

// ---------- storage ----------
function passkeys_of(int $uid): array {
    $st = db()->prepare('SELECT * FROM passkeys WHERE user_id=? ORDER BY id');
    $st->execute([$uid]);
    return $st->fetchAll();
}

function passkey_find(string $credId): ?array {
    $st = db()->prepare('SELECT * FROM passkeys WHERE cred_id=?');
    $st->execute([$credId]);
    $r = $st->fetch();
    if ($r) $r['sign_count'] = (int)$r['sign_count'];
    return $r ?: null;
}

function passkey_used(array $pk, int $count): void {
    db()->prepare('UPDATE passkeys SET sign_count=?, last_used=?, last_ip=? WHERE id=?')->execute([$count, date('Y-m-d H:i:s'), client_ip(), $pk['id']]);
}

function json_out(array $d, int $code = 200): never {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    exit(json_encode($d, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
}

/** Persian message for a failed ceremony (details go to the auth log, not the user). */
function wa_fail(Throwable $e, string $user = '-passkey-'): never {
    record_failure($user, 'auth passkey failure');
    @file_put_contents(PANEL_AUTH_LOG, sprintf("%s onwebs-panel passkey detail ip=%s reason=%s\n", date('Y-m-d H:i:s'), client_ip(), preg_replace('/[^A-Za-z0-9 ._()?-]/', '?', substr($e->getMessage(), 0, 80))), FILE_APPEND | LOCK_EX);
    $msg = match ($e->getMessage()) {
        'challenge expired' => 'زمان تأیید تمام شد؛ دوباره امتحان کنید.',
        'unknown passkey' => 'این Passkey در این پنل ثبت نشده است.',
        default => 'تأیید با Passkey انجام نشد.',
    };
    json_out(['error' => $msg], 400);
}

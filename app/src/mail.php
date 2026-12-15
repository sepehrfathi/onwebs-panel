<?php
// Email tab ↔ OnWebs Mail HTTP API (built by the webmail project). The panel never touches mail tables itself.
// Every call carries X-OnWebs-Scope = this account's mail domains, so the API acts as domain admin of exactly those.
declare(strict_types=1);

const MAIL_TOKEN_FILE = '/etc/onwebs-mail/api/onwebs-panel.token';

/** Public webmail origin, e.g. https://webmail.example.com (panel.json "webmail_url"; default: webmail.<admin host's parent domain>). */
function webmail_url(): string {
    $w = rtrim((string)(conf()['webmail_url'] ?? ''), '/');
    if (preg_match('#^https://[a-z0-9.-]+$#', $w)) return $w;
    $parts = explode('.', (string)(conf()['admin_host'] ?? 'localhost'));
    return 'https://webmail.' . implode('.', count($parts) > 2 ? array_slice($parts, 1) : $parts);
}

/** v1.6: never on a server with hosting off. The mail API is called by PHP with its own token, outside the root helper, so
 *  the hosting switch is applied here too (and, best, no token file is installed on such a server). */
function mail_api_on(): bool { return hosting_on() && is_readable(MAIL_TOKEN_FILE); }

function mail_api_base(): array {
    $u = parse_url((string)(conf()['mail_api_url'] ?? 'http://127.0.0.1:8787/api/v1'));
    return [$u['host'] ?? '127.0.0.1', (int)($u['port'] ?? 80), rtrim($u['path'] ?? '/api/v1', '/')];
}

/** @return array decoded JSON body (ok=true); throws HelperError with the API's Persian message otherwise. */
function mail_api(string $method, string $path, array|string $scope, ?array $body = null, bool $allow404 = false): ?array {
    if (!hosting_on()) throw new HelperError(tr_error('hosting features are off on this server'));
    if ($scope !== 'super') {
        if (!$scope) throw new HelperError('این اکانت دامنه‌ی ایمیلی ندارد.');
        foreach ($scope as $d) if (!preg_match('/^[a-z0-9.-]{3,253}$/', $d)) throw new HelperError('دامنه‌ی نامعتبر.');
        $scopeHdr = 'domain:' . implode(',', $scope);
    } else {
        if (role() !== 'admin' || (current_user()['role'] ?? '') !== 'owner') throw new HelperError('فقط مدیر سرور.');
        $scopeHdr = 'super';
    }
    $token = trim((string)@file_get_contents(MAIL_TOKEN_FILE));
    if ($token === '') throw new HelperError('توکن API ایمیل در دسترس نیست.');
    [$host, $port, $base] = mail_api_base();
    $s = @stream_socket_client("tcp://$host:$port", $en, $es, 5);
    if (!$s) throw new HelperError('سرویس مدیریت ایمیل در دسترس نیست.');
    stream_set_timeout($s, 60);
    $payload = $body === null ? '' : json_encode($body, JSON_UNESCAPED_UNICODE);
    $u = current_user();
    $hdr = "$method $base$path HTTP/1.0\r\nHost: $host\r\nAuthorization: Bearer $token\r\nAccept: application/json\r\n"
         . 'X-OnWebs-Scope: ' . $scopeHdr . "\r\n"
         . 'X-OnWebs-Actor: panel:' . preg_replace('/[^a-z0-9._@-]/i', '', (string)($u['username'] ?? '-')) . "\r\n"
         . "Content-Type: application/json\r\nContent-Length: " . strlen($payload) . "\r\nConnection: close\r\n\r\n";
    fwrite($s, $hdr . $payload);
    $raw = stream_get_contents($s);
    fclose($s);
    $token = '';
    [$head, $resp] = array_pad(explode("\r\n\r\n", (string)$raw, 2), 2, '');
    $status = preg_match('#^HTTP/\S+ (\d{3})#', $head, $m) ? (int)$m[1] : 0;
    if ($allow404 && $status === 404) return null;
    $j = json_decode($resp, true);
    if (!is_array($j)) throw new HelperError('پاسخ نامعتبر از سرویس ایمیل (HTTP ' . $status . ').');
    if (empty($j['ok'])) throw new HelperError((string)($j['message'] ?? $j['error'] ?? 'خطای سرویس ایمیل'));
    return $j;
}

function seg(string $s): string { return rawurlencode($s); }

/** First present key — tolerant to small field-name differences in API responses. */
function pick(array $row, array $keys, mixed $default = null): mixed {
    foreach ($keys as $k) if (array_key_exists($k, $row)) return $row[$k];
    return $default;
}

function list_of(array $j, array $keys): array {
    foreach ($keys as $k) if (isset($j[$k]) && is_array($j[$k])) return $j[$k];
    return [];
}

function email_page(array $ctx): never {
    $a = account_info($ctx['acct']);
    $domains = array_values($a['mail_domains'] ?? []);
    if (!mail_api_on()) {
        site_render($ctx, 'site_email', 'email', 'ایمیل', ['boxes' => helper('mail.list', ['user' => $ctx['acct']]), 'api' => false]);
    }
    $data = [];
    foreach ($domains as $d) {
        // a domain outside the scope's known mail domains answers 403/404: treat both as "not on the mail server yet"
        try {
            $dom = mail_api('GET', '/domains/' . seg($d), $domains, null, true);
        } catch (HelperError) {
            $dom = null;
        }
        if ($dom === null) { $data[$d] = null; continue; }
        $boxes = list_of(mail_api('GET', '/domains/' . seg($d) . '/mailboxes', $domains) ?? [], ['mailboxes']);
        foreach (array_slice($boxes, 0, 60) as $i => $b) {
            $full = mail_api('GET', '/mailboxes/' . seg((string)$b['email']), $domains, null, true);
            $boxes[$i]['forward'] = $full['forward'] ?? null;
        }
        $data[$d] = [
            'mailboxes' => $boxes,
            'aliases' => list_of(mail_api('GET', '/domains/' . seg($d) . '/aliases', $domains) ?? [], ['aliases', 'items', 'data']),
            'admins' => list_of(mail_api('GET', '/domains/' . seg($d) . '/admins', $domains) ?? [], ['admins', 'items', 'data']),
            'dns' => list_of(mail_api('GET', '/domains/' . seg($d) . '/dns', $domains) ?? [], ['records', 'dns', 'items', 'data']),
            'domain' => $dom['domain'] ?? null,
        ];
    }
    site_render($ctx, 'site_email_api', 'email', 'ایمیل', ['data' => $data, 'api' => true]);
}

function email_post(array $ctx): never {
    $a = account_info($ctx['acct']);
    $domains = array_values($a['mail_domains'] ?? []);
    $back = $ctx['base'] . '/email';
    if (!mail_api_on()) redirect($back);
    $own = function (string $email) use ($domains): string {
        $email = mb_strtolower(trim($email));
        $dom = substr((string)strrchr($email, '@'), 1);
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || !in_array($dom, $domains, true)) throw new HelperError('این آدرس متعلق به دامنه‌های شما نیست.');
        return $email;
    };
    $dom = function () use ($domains): string {
        $d = post('domain');
        if (!in_array($d, $domains, true)) throw new HelperError('دامنه متعلق به این اکانت نیست.');
        return $d;
    };
    $acct = $ctx['acct'];
    switch (post('do')) {
        case 'create':
            $d = $dom();
            $body = ['local' => mb_strtolower(post('local')), 'name' => post('name')];
            if (post('quota_mb') !== '') $body['quota_mb'] = (int)fa_to_en(post('quota_mb'));
            if (post('password') !== '') $body['password'] = post('password');
            $r = mail_api('POST', '/domains/' . seg($d) . '/mailboxes', $domains, $body);
            $email = (string)($r['email'] ?? $body['local'] . '@' . $d);
            $pw = $r['password'] ?? null;
            $_SESSION['once'] = ['title' => 'صندوق ایمیل جدید', 'rows' => array_filter([['آدرس', $email], $pw ? ['رمز', (string)$pw] : null, ['وب‌میل', webmail_url()]])];
            activity('ساخت صندوق ایمیل ' . $email, $acct);
            break;
        case 'passwd':
            $email = $own(post('email'));
            $r = mail_api('POST', '/mailboxes/' . seg($email) . '/password', $domains, post('password') !== '' ? ['password' => post('password')] : []);
            $pw = pick($r, ['password', 'generated_password']);
            $_SESSION['once'] = ['title' => 'رمز جدید ایمیل', 'rows' => array_filter([['آدرس', $email], $pw ? ['رمز', (string)$pw] : ['رمز', 'همان رمزی که وارد کردید']])];
            activity('تغییر رمز ایمیل ' . $email, $acct);
            break;
        case 'quota':
            $email = $own(post('email'));
            mail_api('PATCH', '/mailboxes/' . seg($email), $domains, ['quota_mb' => (int)fa_to_en(post('quota_mb'))]);
            flash('ok', 'حجم صندوق ذخیره شد.');
            activity('تغییر حجم ' . $email, $acct);
            break;
        case 'toggle':
            $email = $own(post('email'));
            mail_api('PATCH', '/mailboxes/' . seg($email), $domains, ['active' => post('active') === '1']);
            flash('ok', post('active') === '1' ? 'صندوق فعال شد.' : 'صندوق غیرفعال شد.');
            activity((post('active') === '1' ? 'فعال' : 'غیرفعال') . ' کردن ' . $email, $acct);
            break;
        case 'delete':
            $email = $own(post('email'));
            if (mb_strtolower(post('confirm')) !== $email) throw new HelperError('برای حذف، آدرس کامل را دقیق تایپ کنید.');
            mail_api('DELETE', '/mailboxes/' . seg($email), $domains);
            flash('ok', 'صندوق ' . $email . ' حذف شد.');
            activity('حذف صندوق ' . $email, $acct);
            break;
        case 'forward':
            $email = $own(post('email'));
            $to = array_values(array_filter(array_map('trim', preg_split('/[\s,،]+/u', post('to')))));
            foreach ($to as $t) if (!filter_var($t, FILTER_VALIDATE_EMAIL)) throw new HelperError('آدرس فوروارد نامعتبر: ' . $t);
            mail_api('PUT', '/mailboxes/' . seg($email) . '/forward', $domains, ['to' => $to, 'keep_copy' => post('keep') === '1']);
            flash('ok', $to ? 'فوروارد ذخیره شد.' : 'فوروارد برداشته شد.');
            activity('فوروارد ' . $email, $acct);
            break;
        case 'alias_add':
            $d = $dom();
            $local = mb_strtolower(preg_replace('/@.*$/', '', post('source')));
            $to = array_values(array_filter(array_map('trim', preg_split('/[\s,،]+/u', post('destination')))));
            foreach ($to as $t) if (!filter_var($t, FILTER_VALIDATE_EMAIL)) throw new HelperError('مقصد نامعتبر: ' . $t);
            if (!$to) throw new HelperError('مقصد لازم است.');
            $r = mail_api('POST', '/domains/' . seg($d) . '/aliases', $domains, ['local' => $local, 'to' => $to]);
            $src = (string)($r['source'] ?? $local . '@' . $d);
            flash('ok', 'آدرس جایگزین ساخته شد.');
            activity('ساخت alias ' . $src, $acct);
            break;
        case 'alias_del':
            $src = $own(post('source'));
            mail_api('DELETE', '/aliases/' . seg($src), $domains);
            flash('ok', 'آدرس جایگزین حذف شد.');
            activity('حذف alias ' . $src, $acct);
            break;
        case 'domain_enable':   // owner only: add one of THIS account's domains to the mail server
            if (!$ctx['isOwner']) throw new HelperError('فقط مدیر سرور.');
            $d = $dom();
            $r = mail_api('POST', '/domains', 'super', ['name' => $d, 'max_mailboxes' => (int)fa_to_en(post('max_mailboxes', '0')),
                'max_quota_mb' => (int)fa_to_en(post('max_quota_mb', '0')), 'max_aliases' => 0, 'default_quota_mb' => 1024, 'note' => 'panel: ' . $acct]);
            flash('ok', 'ایمیل برای ' . $d . ' فعال شد' . (empty($r['dkim_ok']) ? ' (کلید DKIM ساخته نشد؛ از پنل ایمیل بررسی کنید).' : ' و کلید DKIM ساخته شد. رکوردهای DNS را از پایین همین صفحه بردارید.'));
            activity('فعال کردن ایمیل برای ' . $d, $acct);
            break;
        case 'admin_add':       // owner only: domain admins are created with super scope, limited to THIS account's domains
            if (!$ctx['isOwner']) throw new HelperError('فقط مدیر سرور.');
            $d = $dom();
            $r = mail_api('POST', '/domains/' . seg($d) . '/admins', 'super', ['username' => mb_strtolower(post('username'))]);
            $pw = $r['password'] ?? null;
            $_SESSION['once'] = ['title' => 'مدیر ایمیل دامنه', 'rows' => array_filter([['نشانی', webmail_url() . '/admin'], ['نام کاربری', post('username')], $pw ? ['رمز', (string)$pw] : null])];
            activity('ساخت مدیر ایمیل ' . post('username') . ' برای ' . $d, $acct);
            break;
        case 'sso':
            $r = mail_api('POST', '/sso', $domains, ['username' => post('username')]);
            $url = (string)pick($r, ['url', 'sso_url'], '');
            if (!preg_match('#^' . preg_quote(webmail_url(), '#') . '/admin/sso\?t=[A-Za-z0-9_-]{16,200}$#', $url)) throw new HelperError('نشانی ورود نامعتبر از سرویس ایمیل.');
            activity('ورود به مدیریت ایمیل با ' . post('username'), $acct);
            header('Location: ' . $url, true, 303);
            exit;
        default:
            throw new HelperError('عملیات ناشناخته.');
    }
    redirect($back);
}

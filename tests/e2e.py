#!/usr/bin/python3 -I
# End-to-end test of the OnWebs panel, run as root ON the server. Creates a throwaway owner, account and client, then removes them.
# Never prints passwords. Exit code 0 = all checks passed.
import base64, hashlib, hmac, http.client, json, os, re, secrets, socket, ssl, struct, subprocess, sys, time, urllib.parse

# Site-specific values come from tests/e2e.local.json (not in git). See tests/e2e.local.example.json.
CFG = {'admin_host': 'admin.example.com', 'client_host': 'panel.example.com', 'webmail_url': 'https://webmail.example.com',
       'other_account': 'client1', 'other_label': 'Client One', 'other_domain': 'client1.example', 'other_docroot': 'public_html',
       'other_db': 'client1_app', 'other_mailbox': 'info@client1.example', 'accounts': [], 'live_sites': []}
_lc = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'e2e.local.json')
if os.path.exists(_lc):
    CFG.update(json.load(open(_lc)))
ADMIN, CLIENT = CFG['admin_host'], CFG['client_host']
OA, OD, ODB = CFG['other_account'], CFG['other_domain'], CFG['other_db']
TU, TA, TD = 'zztestowner', 'ztest1', 'ztest1-onwebs.test'
OK = []; FAIL = []


def check(name, cond, info=''):
    (OK if cond else FAIL).append(name)
    print(('  ✓ ' if cond else '  ✗ ') + name + ('' if cond else '  ' + str(info)[:300]))


class Conn(http.client.HTTPSConnection):
    def __init__(self, host):
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        super().__init__(host, 443, context=ctx, timeout=600)
        self.sni = host

    def connect(self):
        s = socket.create_connection(('127.0.0.1', 443), self.timeout)
        self.sock = self._context.wrap_socket(s, server_hostname=self.sni)


class Browser:
    def __init__(self, host):
        self.host, self.cookies, self.csrf = host, {}, ''

    def req(self, method, path, fields=None, files=None, raw=False):
        c = Conn(self.host)
        h = {'Host': self.host, 'User-Agent': 'onwebs-e2e', 'Origin': 'https://' + self.host}
        if self.cookies:
            h['Cookie'] = '; '.join('%s=%s' % kv for kv in self.cookies.items())
        body = None
        if fields is not None or files:
            fields = dict(fields or {}); fields.setdefault('_csrf', self.csrf)
            if files:
                b = '----e2e' + secrets.token_hex(8)
                parts = []
                for k, v in fields.items():
                    for vv in (v if isinstance(v, list) else [v]):
                        parts.append(('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (b, k, vv)).encode())
                for k, (fn, data) in files.items():
                    parts.append(('--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\nContent-Type: application/octet-stream\r\n\r\n' % (b, k, fn)).encode() + data + b'\r\n')
                body = b''.join(parts) + ('--%s--\r\n' % b).encode()
                h['Content-Type'] = 'multipart/form-data; boundary=' + b
            else:
                body = urllib.parse.urlencode([(k, vv) for k, v in fields.items() for vv in (v if isinstance(v, list) else [v])]).encode()
                h['Content-Type'] = 'application/x-www-form-urlencoded'
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        for k, v in r.getheaders():
            if k.lower() == 'set-cookie':
                n, val = v.split(';', 1)[0].split('=', 1)
                self.cookies[n] = val
        if not raw:
            data = data.decode('utf-8', 'replace')
            m = re.search(r'name="_csrf" value="([a-f0-9]+)"', data)
            if m:
                self.csrf = m.group(1)
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data

    def get(self, path, follow=True):
        st, hd, body = self.req('GET', path)
        if follow and st in (301, 302, 303):
            return self.get(hd['location'].replace('https://' + self.host, ''))
        return st, body

    def post(self, path, fields=None, files=None, follow=True, raw=False):
        st, hd, body = self.req('POST', path, fields or {}, files, raw=raw)
        if follow and st in (301, 302, 303):
            return self.get(hd['location'].replace('https://' + self.host, ''))
        return st, (hd if raw else body) if raw else body


def totp(secret):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', int(time.time()) // 30), hashlib.sha1).digest()
    o = h[19] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)


def helper(op, args=None):
    s = socket.socket(socket.AF_UNIX); s.connect('/run/onwebs-panel/helper.sock')
    s.sendall(json.dumps({'op': op, 'args': args or {}, 'actor': 'e2e'}).encode() + b'\n')
    buf = b''
    while True:
        b = s.recv(65536)
        if not b:
            break
        buf += b
    return json.loads(buf)


def cli(*a, stdin=None):
    return subprocess.run(['runuser', '-u', 'onwebs-panel', '--', 'php8.3', '/opt/onwebs-panel/bin/cli.php', *a], input=stdin, capture_output=True, text=True)


def site_ok(domain):
    p = subprocess.run(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '20', '--resolve', domain + ':80:127.0.0.1', 'http://' + domain + '/'], capture_output=True, text=True)
    return p.stdout


def mail_cleanup():
    import urllib.request
    tok = open('/etc/onwebs-mail/api/onwebs-panel.token').read().strip()
    for method, path, body in (('DELETE', '/admins/ztadmin', None), ('DELETE', '/domains/' + TD, {'confirm': TD})):
        rq = urllib.request.Request('http://127.0.0.1:8787/api/v1' + path, method=method, data=json.dumps(body).encode() if body else None,
                                    headers={'Authorization': 'Bearer ' + tok, 'X-OnWebs-Scope': 'super', 'X-OnWebs-Actor': 'panel:e2e', 'Content-Type': 'application/json'})
        try:
            urllib.request.urlopen(rq, timeout=30).read()
        except Exception:
            pass


def cleanup():
    mail_cleanup()
    subprocess.run(['runuser', '-u', 'onwebs-panel', '--', 'sqlite3', '/var/lib/onwebs-panel/panel.db',
                    "DELETE FROM users WHERE username IN ('%s','%s'); DELETE FROM attempts;" % (TU, TA)], capture_output=True)
    if helper('acct.get', {'user': TA}).get('ok'):
        helper('acct.delete', {'user': TA, 'confirm': TA})
        time.sleep(12)
    if os.path.isdir('/var/lib/volumes/deleted'):
        for f in os.listdir('/var/lib/volumes/deleted'):
            if f.startswith(TA):
                os.unlink(os.path.join('/var/lib/volumes/deleted', f))


def main():
    cleanup()
    pw = secrets.token_urlsafe(14) + 'a1'
    pw2 = secrets.token_urlsafe(14) + 'b2'
    print('== live sites before')
    live = CFG['live_sites']
    before = {d: site_ok(d) for d in live}
    print('  ', before)

    print('== owner login + forced password change + forced 2FA')
    cli('create-owner', TU, 'e2e', stdin=pw + '\n')
    a = Browser(ADMIN)
    st, body = a.get('/')
    check('unauthenticated → login page', 'ورود مدیر سرور' in body, st)
    a.get('/login')
    st, body = a.post('/login', {'username': TU, 'password': 'wrong-password-1'})
    check('wrong password rejected', 'درست نیست' in body)
    st, body = a.post('/login', {'username': TU, 'password': pw})
    check('temp password → forced to /security', 'امنیت حساب' in body and ('اجباری' in body or 'موقت' in body), body[:200])
    st, body = a.post('/security/password', {'current': pw, 'new': pw2, 'repeat': pw2})
    check('password changed', 'رمز عبور عوض شد' in body)
    st, body = a.get('/')
    check('owner without 2FA cannot reach dashboard', 'ورود دومرحله‌ای اجباری' in body)
    st, body = a.post('/security/2fa', {'a': 'start'})
    m = re.search(r'<code class="ltr copy">([A-Z2-7 ]+)</code>', body)
    check('2FA secret + QR shown', bool(m) and 'data:image/svg+xml;base64' in body)
    secret = m.group(1).replace(' ', '')
    st, body = a.post('/security/2fa', {'a': 'confirm', 'code': '000000'})
    check('bad TOTP rejected', 'کد درست نیست' in body)
    st, body = a.post('/security/2fa', {'a': 'confirm', 'code': totp(secret)})
    check('2FA enabled', 'ورود دومرحله‌ای فعال شد' in body)
    # fresh login with 2FA
    a = Browser(ADMIN); a.get('/login')
    st, body = a.post('/login', {'username': TU, 'password': pw2})
    check('2FA prompt after password', 'کد ورود دومرحله‌ای' in body)
    time.sleep(31 - int(time.time()) % 30)
    st, body = a.post('/login/2fa', {'code': '000000'})
    check('wrong TOTP at login rejected', 'درست نیست' in body)
    code = totp(secret)
    st, body = a.post('/login/2fa', {'code': code})
    check('dashboard after 2FA', 'اکانت‌ها و سایت‌ها' in body and 'سلامت سرویس‌ها' in body, body[:300])
    check('dashboard lists accounts', all(x in body for x in CFG['accounts']), [x for x in CFG['accounts'] if x not in body] or body[-600:])
    r = Browser(ADMIN); r.get('/login'); r.post('/login', {'username': TU, 'password': pw2})
    st, body = r.post('/login/2fa', {'code': code})
    check('TOTP code cannot be replayed', 'درست نیست' in body)

    print('== CSRF / headers')
    st, hd, _ = a.req('POST', '/accounts/new', {'_csrf': 'bad', 'user': 'x'})
    check('POST with bad CSRF → 400', st == 400, st)
    st, hd, _ = a.req('GET', '/')
    check('CSP header', "default-src 'self'" in hd.get('content-security-policy', ''))
    check('HSTS header', 'max-age' in hd.get('strict-transport-security', ''))
    st, hd, _ = Browser(ADMIN).req('GET', '/login')
    sc = hd.get('set-cookie', '')
    check('session cookie __Host-, Secure, HttpOnly, SameSite=Strict', sc.startswith('__Host-') and 'secure' in sc.lower() and 'httponly' in sc.lower() and 'samesite=strict' in sc.lower(), sc)

    print('== owner pages')
    for p, needle in [('/account/' + OA, CFG['other_label']), ('/account/%s/files' % OA, CFG['other_docroot']), ('/account/%s/databases' % OA, ODB),
                      ('/account/%s/logs' % OA, 'apache-' + OD), ('/account/%s/backups' % OA, 'بکاپ'), ('/account/%s/email' % OA, CFG['other_mailbox']),
                      ('/users', TU), ('/backups', 'بکاپ'), ('/security-center', 'onwebs-panel'),
                      ('/settings', 'برند'), ('/accounts/new', 'اکانت میزبانی ایزوله')]:
        st, body = a.get(p)
        check('GET %s' % p, st == 200 and needle in body, (st, re.findall(r'class="alert[^"]*">([^<]+)', body)[:2]))

    print('== create account %s' % TA)
    a.get('/accounts/new')
    st, body = a.post('/accounts/new', {'user': TA, 'label': 'تست خودکار', 'domain': TD, 'quota_gb': '1', 'php': '8.3', 'make_login': '1'})
    check('account created', 'ساخته شد' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    m = re.findall(r'<code class="ltr copy">([^<]+)</code>', body)
    client_pw = m[-1] if m else ''
    check('client temp password shown once', bool(client_pw))
    st, body = a.get('/account/' + TA)
    check('one-time password not shown again', client_pw not in body)
    time.sleep(3)  # php-fpm reload is deferred by the helper
    check('new site serves welcome page', site_ok(TD) == '200', site_ok(TD))
    r = helper('acct.get', {'user': TA})
    check('volume mounted with quota', r['ok'] and r['data']['disk_total'] and r['data']['disk_total'] < 1.2 * 1024 ** 3, r)

    a.get('/account/%s' % TA)
    st, body = a.post('/account/%s/manage' % TA, {'do': 'resize', 'quota_gb': '2'})
    check('resize to 2G', 'افزایش یافت' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    st, body = a.post('/account/%s/manage' % TA, {'do': 'php', 'domain': TD, 'php': '7.4'})
    check('switch PHP 7.4', 'عوض شد' in body and site_ok(TD) == '200')
    st, body = a.post('/account/%s/manage' % TA, {'do': 'php', 'domain': TD, 'php': '8.3'})
    check('switch back PHP 8.3', 'عوض شد' in body)
    st, body = a.post('/account/%s/manage' % TA, {'do': 'ssl', 'domain': TD})
    check('SSL on non-pointed domain fails cleanly', 'certbot failed' in body or 'خطا' in body)
    st, body = a.post('/account/%s/manage' % TA, {'do': 'domain_add', 'domain': 'addon-' + TD, 'docroot': '', 'php': '8.3'})
    time.sleep(3)
    check('addon domain', 'اضافه شد' in body and site_ok('addon-' + TD) == '200', re.findall(r'class="alert[^"]*">([^<]+)', body))
    st, body = a.post('/account/%s/manage' % TA, {'do': 'suspend'})
    time.sleep(2)
    s1 = subprocess.run(['curl', '-s', '--resolve', TD + ':80:127.0.0.1', 'http://' + TD + '/'], capture_output=True, text=True).stdout
    check('suspend shows suspended page', 'غیرفعال' in s1)
    st, body = a.post('/account/%s/manage' % TA, {'do': 'unsuspend'})
    time.sleep(2)
    check('unsuspend restores site', site_ok(TD) == '200')

    print('== client panel')
    c = Browser(CLIENT); c.get('/login')
    st, body = c.post('/login', {'username': TU, 'password': pw2})
    check('owner login refused on client host', 'درست نیست' in body)
    st, body = c.post('/login', {'username': TA, 'password': client_pw})
    check('client login (temp → change)', 'امنیت حساب' in body)
    cpw = secrets.token_urlsafe(12) + 'c3'
    c.post('/security/password', {'current': client_pw, 'new': cpw, 'repeat': cpw})
    st, body = c.get('/')
    check('client home shows own domain only', TD in body and OD not in body)
    st, body = c.get('/account/%s/files' % OA)
    check('client cannot open owner routes', st == 404)
    a2 = Browser(ADMIN); a2.get('/login')
    st, body = a2.post('/login', {'username': TA, 'password': cpw})
    check('client login refused on admin host', 'درست نیست' in body)

    st, body = c.get('/files?path=public_html')
    check('file list', 'index.html' in body)
    st, body = c.get('/files?path=../' + OA)
    check('path traversal blocked', CFG.get('other_marker', OD) not in body)
    st, body = c.post('/files', {'dir': 'public_html', 'do': 'mkdir', 'name': 'e2e'})
    check('mkdir', 'انجام شد' in body)
    st, body = c.post('/files', {'dir': 'public_html/e2e', 'do': 'upload'}, files={'files[]': ('hello.php', b'<?php echo "e2e-" . get_current_user();')})
    check('upload', 'آپلود شد' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    out = subprocess.run(['curl', '-s', '--resolve', TD + ':80:127.0.0.1', 'http://%s/e2e/hello.php' % TD], capture_output=True, text=True).stdout
    check('uploaded PHP runs as site user', out == 'e2e-' + TA, out[:100])
    st, body = c.get('/files/edit?path=public_html/e2e/hello.php')
    check('editor opens', 'get_current_user' in body)
    st, body = c.post('/files/edit', {'path': 'public_html/e2e/hello.php', 'text': '<?php echo "edited";'})
    out = subprocess.run(['curl', '-s', '--resolve', TD + ':80:127.0.0.1', 'http://%s/e2e/hello.php' % TD], capture_output=True, text=True).stdout
    check('edit saved', out == 'edited', out[:80])
    st, hd, data = c.req('POST', '/files', {'dir': 'public_html/e2e', 'do': 'download', 'sel[]': 'hello.php'}, raw=True)
    check('download', st == 200 and data == b'<?php echo "edited";', (st, data[:80]))
    st, body = c.post('/files', {'dir': 'public_html', 'do': 'compress', 'sel[]': 'e2e', 'name': 'e2e.zip'})
    check('compress', 'انجام شد' in body)
    c.post('/files', {'dir': 'public_html', 'do': 'delete', 'sel[]': 'e2e'})
    st, body = c.post('/files', {'dir': 'public_html', 'do': 'extract', 'sel[]': 'e2e.zip'})
    check('extract', 'انجام شد' in body and site_ok(TD) == '200')
    st, body = c.post('/files', {'dir': 'public_html', 'do': 'rename', 'sel[]': '../../' + OA, 'name': 'x'})
    check('rename outside home blocked', 'نامعتبر' in body or 'خارج' in body or 'پیدا نشد' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    st, body = c.post('/files', {'dir': 'public_html', 'do': 'delete', 'sel[]': ['e2e', 'e2e.zip']})
    check('delete', 'انجام شد' in body)
    # symlink escape: a link the user creates (e.g. via PHP) must not let the panel read files outside home
    host = open('/etc/hostname').read().strip()
    os.symlink('/etc/hostname', '/home/%s/public_html/sh' % TA)
    os.lchown('/home/%s/public_html/sh' % TA, *[int(x) for x in subprocess.check_output(['id', '-u', TA]).split() + subprocess.check_output(['id', '-g', TA]).split()])
    st, body = c.get('/files/edit?path=public_html/sh')
    check('symlink outside home not readable in editor', 'name="text"' not in body)
    st, hd, data = c.req('POST', '/files', {'dir': 'public_html', 'do': 'download', 'sel[]': 'sh'}, raw=True)
    check('symlink outside home not downloadable', data.strip() != host.encode())
    os.unlink('/home/%s/public_html/sh' % TA)

    print('== databases')
    st, body = c.post('/databases', {'do': 'create_db', 'name': 'shop'})
    check('create db', 'ساخته شد' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    st, body = c.post('/databases', {'do': 'create_user', 'name': 'app', 'password': '', 'db': TA + '_shop'})
    m = re.findall(r'<code class="ltr copy">([^<]+)</code>', body)
    check('create db user + grant, password shown once', len(m) >= 2 and TA + '_shop' in body)
    dbpw = m[1] if len(m) > 1 else ''
    p = subprocess.run(['mariadb', '-u', TA + '_app', '-p' + dbpw, '-e', 'CREATE TABLE t(i int); INSERT INTO t VALUES (42);', TA + '_shop'], capture_output=True, text=True)
    check('db user can use its db', p.returncode == 0, p.stderr)
    p = subprocess.run(['mariadb', '-u', TA + '_app', '-p' + dbpw, '-e', 'SELECT 1', ODB], capture_output=True, text=True)
    check('db user cannot touch other dbs', p.returncode != 0)
    st, body = c.post('/databases', {'do': 'create_db', 'name': 'x`; DROP DATABASE %s; --' % ODB})
    check('db name injection refused', 'خطا' in body or 'نامعتبر' in body)
    st, hd, data = c.req('POST', '/databases', {'do': 'export', 'db': TA + '_shop'}, raw=True)
    check('export .sql.gz', st == 200 and data[:2] == b'\x1f\x8b', st)
    evil = ('CREATE TABLE u(i int); INSERT INTO u VALUES(1); USE %s; CREATE TABLE pwned(i int);' % ODB).encode()
    st, body = c.post('/databases', {'do': 'import', 'db': TA + '_shop'}, files={'sql': ('evil.sql', evil)})
    p = subprocess.run(['mariadb', '-N', '-e', "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='" + ODB + "' AND table_name='pwned'"], capture_output=True, text=True)
    check('import cannot escape its database (USE other db)', p.stdout.strip() == '0', p.stdout)
    st, body = c.post('/databases', {'do': 'import', 'db': TA + '_shop'}, files={'sql': ('ok.sql', b'CREATE TABLE v(i int);')})
    check('normal import works', 'وارد دیتابیس شد' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    st, body = c.post('/databases', {'do': 'passwd', 'dbuser': TA + '_app', 'password': ''})
    check('db password reset', 'رمز جدید دیتابیس' in body)
    st, body = c.post('/databases', {'do': 'drop_db', 'db': ODB, 'confirm': ODB})
    check('cannot drop another account db', 'شروع شود' in body or 'خطا' in body)

    print('== cron, logs, email, backups, security')
    st, body = c.post('/cron', {'do': 'add', 'schedule': '*/5 * * * *', 'command': 'echo e2e >/dev/null'})
    check('cron add', 'ذخیره شد' in body and 'echo e2e' in body)
    p = subprocess.run(['crontab', '-l', '-u', TA], capture_output=True, text=True)
    check('cron installed for site user', 'echo e2e' in p.stdout)
    st, body = c.post('/cron', {'do': 'add', 'schedule': '* * * * *\n* * * * * root', 'command': 'id'})
    check('cron newline injection refused', 'خطا' in body or 'نامعتبر' in body or 'invalid' in body)
    c.post('/cron', {'do': 'delete', 'i': '0'})
    st, body = c.get('/logs'); check('logs page', st == 200)
    st, body = c.get('/email'); check('email page', st == 200)
    st, body = c.get('/backups'); check('backups page', st == 200)
    st, body = c.post('/security/2fa', {'a': 'start'})
    check('client can set up 2FA', 'data:image/svg+xml' in body)

    print('== email (webmail API)')
    MB = 'box@' + TD
    st, body = c.get('/email')
    check('client: domain not on mail server yet', 'هنوز فعال نشده' in body, body[-400:])
    st, body = c.post('/email', {'do': 'domain_enable', 'domain': TD})
    check('client cannot enable mail domain', 'فقط مدیر سرور' in body)
    a.get('/account/%s/email' % TA)
    st, body = a.post('/account/%s/email' % TA, {'do': 'domain_enable', 'domain': TD, 'max_mailboxes': '5', 'max_quota_mb': '2048'})
    check('owner enables mail for account domain', 'ایمیل برای' in body and 'فعال شد' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    st, body = a.post('/account/%s/email' % TA, {'do': 'domain_enable', 'domain': OD, 'max_mailboxes': '1', 'max_quota_mb': '1'})
    check('owner cannot touch other account domain from this account', 'متعلق به این اکانت نیست' in body)
    st, body = c.get('/email')
    check('client sees DNS records', 'DKIM' in body or 'TXT' in body)
    st, body = c.post('/email', {'do': 'create', 'domain': TD, 'local': 'box', 'name': 'e2e', 'quota_mb': '512', 'password': ''})
    m = re.findall(r'<code class="ltr copy">([^<]+)</code>', body)
    check('create mailbox, generated password shown once', MB in body and len(m) >= 2, re.findall(r'class="alert[^"]*">([^<]+)', body))
    st, body = c.post('/email', {'do': 'create', 'domain': TD, 'local': 'big', 'quota_mb': '4096', 'password': ''})
    check('domain quota cap enforced', 'alert error' in body)
    st, body = c.post('/email', {'do': 'passwd', 'email': MB, 'password': ''})
    check('mailbox password reset', 'رمز جدید ایمیل' in body)
    st, body = c.post('/email', {'do': 'quota', 'email': MB, 'quota_mb': '256'})
    check('mailbox quota change', 'حجم صندوق ذخیره شد' in body)
    st, body = c.post('/email', {'do': 'forward', 'email': MB, 'to': 'someone@example.com', 'keep': '1'})
    check('forward set', 'فوروارد ذخیره شد' in body and 'someone@example.com' in body)
    st, body = c.post('/email', {'do': 'forward', 'email': MB, 'to': ''})
    check('forward removed', 'فوروارد برداشته شد' in body)
    st, body = c.post('/email', {'do': 'alias_add', 'domain': TD, 'source': 'sales', 'destination': MB})
    check('alias add', 'sales@' + TD in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    st, body = c.post('/email', {'do': 'alias_del', 'source': 'sales@' + TD})
    check('alias delete', 'حذف شد' in body)
    st, body = c.post('/email', {'do': 'toggle', 'email': MB, 'active': '0'})
    check('disable mailbox', 'غیرفعال شد' in body)
    st, body = c.post('/email', {'do': 'passwd', 'email': CFG['other_mailbox'], 'password': ''})
    check('client cannot touch another domain mailbox', 'متعلق به دامنه‌های شما نیست' in body)
    st, body = c.post('/email', {'do': 'admin_add', 'domain': TD, 'username': 'ztadmin'})
    check('client cannot create domain admin', 'فقط مدیر سرور' in body)
    st, body = a.post('/account/%s/email' % TA, {'do': 'admin_add', 'domain': TD, 'username': 'ztadmin'})
    check('owner creates domain admin', 'ztadmin' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    st, hd, _ = c.req('POST', '/email', {'do': 'sso', 'username': 'ztadmin'})
    check('client SSO to mail admin', st == 303 and hd.get('location', '').startswith(CFG['webmail_url'] + '/admin/sso?t='), (st, hd.get('location')))
    st, body = c.post('/email', {'do': 'delete', 'email': MB, 'confirm': 'wrong@x.y'})
    check('mailbox delete needs confirmation', 'دقیق تایپ' in body)
    st, body = c.post('/email', {'do': 'delete', 'email': MB, 'confirm': MB})
    check('mailbox deleted', 'حذف شد' in body)

    print('== rate limiting / fail2ban log')
    b = Browser(CLIENT); b.get('/login')
    for _ in range(7):
        b.post('/login', {'username': TA, 'password': 'nope-nope-1'})
    st, body = b.post('/login', {'username': TA, 'password': cpw})
    check('account locked after repeated failures', 'زیاد بود' in body)
    log = open('/var/log/onwebs-panel/auth.log').read()
    check('failures logged for fail2ban', 'auth failure ip=127.0.0.1' in log)
    subprocess.run(['fail2ban-client', 'set', 'onwebs-panel', 'unbanip', '127.0.0.1'], capture_output=True)

    print('== terminate test account')
    a.get('/account/' + TA)
    st, body = a.post('/account/%s/manage' % TA, {'do': 'delete', 'confirm': 'wrong'})
    check('delete needs exact confirmation', 'درست تایپ نکردید' in body)
    st, body = a.post('/account/%s/manage' % TA, {'do': 'delete', 'confirm': TA})
    check('account deleted', 'حذف شد' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
    time.sleep(12)  # user/volume removal finishes after the deferred php-fpm reload
    check('test site gone', site_ok(TD) in ('000', '444', ''), site_ok(TD))
    check('test system user gone', subprocess.run(['id', TA], capture_output=True).returncode != 0)

    print('== live sites after')
    after = {d: site_ok(d) for d in live}
    check('live sites unchanged', after == before, (before, after))

    # cleanup panel users and archived test data
    subprocess.run(['runuser', '-u', 'onwebs-panel', '--', 'sqlite3', '/var/lib/onwebs-panel/panel.db',
                    "DELETE FROM users WHERE username IN ('%s','%s'); DELETE FROM attempts;" % (TU, TA)], capture_output=True)
    for f in os.listdir('/var/lib/volumes/deleted'):
        if f.startswith(TA):
            os.unlink(os.path.join('/var/lib/volumes/deleted', f))
    print('\nPASSED %d, FAILED %d' % (len(OK), len(FAIL)))
    if FAIL:
        print('failed:', FAIL)
    sys.exit(1 if FAIL else 0)


if __name__ == '__main__':
    try:
        main()
    finally:
        cleanup()

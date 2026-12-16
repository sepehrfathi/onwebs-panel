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
    if os.path.isdir('/var/log/onwebs-panel/term'):
        for f in os.listdir('/var/log/onwebs-panel/term'):
            if TA in f:
                os.unlink(os.path.join('/var/log/onwebs-panel/term', f))
    subprocess.run(['sqlite3', '/var/lib/onwebs-panel-metrics/metrics.db', "DELETE FROM day WHERE host LIKE '%%%s'; DELETE FROM web WHERE host LIKE '%%%s'; "
                    "DELETE FROM top WHERE host LIKE '%%%s'; DELETE FROM vis WHERE host LIKE '%%%s'; DELETE FROM acct WHERE name='%s';" % (TD, TD, TD, TD, TA)], capture_output=True)
    pl = helper('plan.list').get('data') or {}
    if 'ze2e' in pl:
        helper('acct.set_plan', {'user': TA, 'plan': ''}) if helper('acct.get', {'user': TA}).get('ok') else None
        helper('plan.delete', {'slug': 'ze2e'})
    subprocess.run(['runuser', '-u', 'onwebs-panel', '--', 'sqlite3', '/var/lib/onwebs-panel/panel.db',
                    "DELETE FROM passkeys WHERE user_id IN (SELECT id FROM users WHERE username IN ('%s','%s')); DELETE FROM users WHERE username IN ('%s','%s'); DELETE FROM attempts;" % (TU, TA, TU, TA)], capture_output=True)
    if helper('acct.get', {'user': TA}).get('ok'):
        helper('acct.delete', {'user': TA, 'confirm': TA})
        time.sleep(12)
    if os.path.isdir('/var/lib/volumes/deleted'):
        for f in os.listdir('/var/lib/volumes/deleted'):
            if f.startswith(TA):
                os.unlink(os.path.join('/var/lib/volumes/deleted', f))


def alerts(body):
    return re.findall(r'class="alert[^"]*">([^<]+)', body)


def ws_open(host, origin, ticket=None):
    """Minimal WebSocket client against the local nginx (TLS on 127.0.0.1:443)."""
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', 443), 15), server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(('GET /term/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\n'
               'Sec-WebSocket-Version: 13\r\nOrigin: %s\r\n\r\n' % (host, key, origin)).encode())
    head = b''
    while b'\r\n\r\n' not in head:
        b = s.recv(4096)
        if not b:
            break
        head += b
    status = head.split(b' ', 2)[1] if head else b''
    return s, status.decode(), head.split(b'\r\n\r\n', 1)[1] if b'\r\n\r\n' in head else b''


def ws_send(s, data, op=2):
    if isinstance(data, str):
        data = data.encode()
    mask = os.urandom(4)
    n = len(data)
    h = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack('!H', n))
    s.sendall(h + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))


def ws_read_until(s, buf, needle, timeout=15):
    """Collect payload bytes from server frames until needle appears (frames are unmasked)."""
    out = b''
    end = time.time() + timeout
    s.settimeout(2)
    while time.time() < end and needle not in out:
        try:
            b = s.recv(65536)
        except socket.timeout:
            continue
        if not b:
            break
        buf += b
        while len(buf) >= 2:
            ln = buf[1] & 0x7f; off = 2
            if ln == 126:
                if len(buf) < 4: break
                ln = struct.unpack('!H', buf[2:4])[0]; off = 4
            elif ln == 127:
                if len(buf) < 10: break
                ln = struct.unpack('!Q', buf[2:10])[0]; off = 10
            if len(buf) < off + ln:
                break
            out += buf[off:off + ln]
            buf = buf[off + ln:]
    return out


# ---------- software passkey (WebAuthn) authenticator for tests ----------
def cbor(v):
    def head(mt, n):
        if n < 24: return bytes([mt << 5 | n])
        if n < 256: return bytes([mt << 5 | 24, n])
        if n < 65536: return bytes([mt << 5 | 25]) + struct.pack('>H', n)
        return bytes([mt << 5 | 26]) + struct.pack('>I', n)
    if isinstance(v, bool): return b'\xf5' if v else b'\xf4'
    if isinstance(v, int): return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str): b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, list): return head(4, len(v)) + b''.join(cbor(x) for x in v)
    if isinstance(v, dict): return head(5, len(v)) + b''.join(cbor(k) + cbor(x) for k, x in v.items())
    raise TypeError(v)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def ub64u(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


class SoftKey:
    def __init__(self, host):
        from cryptography.hazmat.primitives.asymmetric import ec
        self.ec = ec
        self.host = host
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cid = os.urandom(32)
        self.count = 0
        self.handle = None

    def _ad(self, flags, extra=b''):
        self.count += 1
        return hashlib.sha256(self.host.encode()).digest() + bytes([flags]) + struct.pack('>I', self.count) + extra

    def create(self, opts, origin=None):
        n = self.key.public_key().public_numbers()
        cose = {1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, 'big'), -3: n.y.to_bytes(32, 'big')}
        self.handle = opts['user']['id']
        ad = self._ad(0x45, b'\0' * 16 + struct.pack('>H', len(self.cid)) + self.cid + cbor(cose))
        cdj = json.dumps({'type': 'webauthn.create', 'challenge': opts['challenge'], 'origin': origin or 'https://' + self.host}).encode()
        return {'a': 'register', 'clientDataJSON': b64u(cdj), 'attestationObject': b64u(cbor({'fmt': 'none', 'attStmt': {}, 'authData': ad}))}

    def get(self, opts, origin=None, uv=True, tamper=False):
        from cryptography.hazmat.primitives import hashes
        ad = self._ad(0x05 if uv else 0x01)
        cdj = json.dumps({'type': 'webauthn.get', 'challenge': opts['challenge'], 'origin': origin or 'https://' + self.host}).encode()
        sig = self.key.sign(ad + hashlib.sha256(cdj).digest(), self.ec.ECDSA(hashes.SHA256()))
        if tamper:
            sig = sig[:-1] + bytes([sig[-1] ^ 1])
        return {'a': 'verify', 'id': b64u(self.cid), 'clientDataJSON': b64u(cdj), 'authenticatorData': b64u(ad), 'signature': b64u(sig), 'userHandle': self.handle or ''}


def pk_post(b, path, fields):
    st, hd, body = b.req('POST', path, fields)
    try:
        return st, json.loads(body)
    except ValueError:
        return st, {'raw': body[:200]}


def passkeys(a, c, pw2):
    print('== passkeys')
    subprocess.run(['runuser', '-u', 'onwebs-panel', '--', 'sqlite3', '/var/lib/onwebs-panel/panel.db', 'DELETE FROM attempts;'], capture_output=True)
    k1 = SoftKey(ADMIN)
    st, o = pk_post(a, '/security/passkey', {'a': 'options', 'name': 'k1', 'password': 'wrong-pass-1'})
    check('passkey add needs current password', 'error' in o and 'رمز' in o['error'], o)
    st, o = pk_post(a, '/security/passkey', {'a': 'options', 'name': 'لپ‌تاپ تست', 'password': pw2})
    check('passkey creation options', o.get('rp', {}).get('id') == ADMIN and o.get('authenticatorSelection', {}).get('userVerification') == 'required', o)
    st, r = pk_post(a, '/security/passkey', k1.create(o))
    check('passkey registered', r.get('redirect') == '/security', r)
    st, body = a.get('/security')
    check('passkey listed', 'لپ‌تاپ تست' in body and 'Passkeyها' in body)

    # username-less login on a fresh browser
    n = Browser(ADMIN); n.get('/login')
    st, o = pk_post(n, '/login/passkey', {'a': 'options'})
    check('login options: discoverable, UV required', o.get('rpId') == ADMIN and o.get('allowCredentials') == [] and o.get('userVerification') == 'required', o)
    st, r = pk_post(n, '/login/passkey', k1.get(o, tamper=True))
    check('tampered signature refused', st == 400 and 'error' in r, r)
    st, o = pk_post(n, '/login/passkey', {'a': 'options'})
    st, r = pk_post(n, '/login/passkey', k1.get(o, origin='https://evil.example'))
    check('wrong origin refused', st == 400, r)
    st, o = pk_post(n, '/login/passkey', {'a': 'options'})
    st, r = pk_post(n, '/login/passkey', k1.get(o, uv=False))
    check('no user verification refused', st == 400, r)
    st, o = pk_post(n, '/login/passkey', {'a': 'options'})
    ok_resp = k1.get(o)
    st, r = pk_post(n, '/login/passkey', ok_resp)
    check('passkey login (no password, no code)', r.get('redirect') == '/', r)
    st, body = n.get('/')
    check('dashboard after passkey login', 'اکانت‌ها و سایت‌ها' in body)
    n2 = Browser(ADMIN); n2.get('/login')
    st, r = pk_post(n2, '/login/passkey', ok_resp)
    check('assertion replay refused', st == 400, r)
    log = open('/var/log/onwebs-panel/auth.log').read()
    check('passkey login logged', 'auth success passkey' in log and 'auth passkey failure' in log)

    # owner passkey is not valid on the client panel (separate relying party)
    cc = Browser(CLIENT); cc.get('/login')
    st, o = pk_post(cc, '/login/passkey', {'a': 'options'})
    k1c = SoftKey(CLIENT); k1c.cid = k1.cid; k1c.key = k1.key; k1c.count = k1.count + 5
    st, r = pk_post(cc, '/login/passkey', k1c.get(o))
    check('owner passkey refused on client panel', st == 400, r)
    k1.count = k1c.count

    # password + passkey as the second step
    subprocess.run(['runuser', '-u', 'onwebs-panel', '--', 'sqlite3', '/var/lib/onwebs-panel/panel.db', 'DELETE FROM attempts;'], capture_output=True)
    p2 = Browser(ADMIN); p2.get('/login')
    st, body = p2.post('/login', {'username': TU, 'password': pw2})
    check('2FA step offers passkey and code', 'تأیید با Passkey' in body and 'تأیید کد' in body)
    st, o = pk_post(p2, '/login/2fa/passkey', {'a': 'options'})
    check('2FA options list only own passkeys', [x['id'] for x in o.get('allowCredentials', [])] == [b64u(k1.cid)], o)
    st, r = pk_post(p2, '/login/2fa/passkey', k1.get(o))
    check('password + passkey login', r.get('redirect') == '/', r)

    # terminal unlock with a passkey
    st, o = pk_post(a, '/account/%s/terminal/passkey' % TA, {'a': 'options'})
    st, r = pk_post(a, '/account/%s/terminal/passkey' % TA, k1.get(o))
    check('terminal unlocked by passkey', r.get('redirect', '').endswith('/terminal?open=1'), r)
    st, body = a.get(r.get('redirect', '/'))
    check('terminal ticket after passkey', 'data-ticket="' in body)
    st, body = a.get('/account/%s/terminal?open=1' % TA)
    check('passkey unlock is single use', 'data-ticket="' not in body)

    # limit of 3
    keys = [k1]
    for i in (2, 3):
        k = SoftKey(ADMIN)
        st, o = pk_post(a, '/security/passkey', {'a': 'options', 'name': 'k%d' % i, 'password': pw2})
        st, r = pk_post(a, '/security/passkey', k.create(o))
        keys.append(k)
    st, body = a.get('/security')
    check('three passkeys', body.count('name="a" value="delete"') == 3 and 'به سقف' in body)
    st, o = pk_post(a, '/security/passkey', {'a': 'options', 'name': 'k4', 'password': pw2})
    check('fourth passkey refused', 'error' in o and 'حداکثر' in o['error'], o)
    ids = re.findall(r'name="a" value="delete"><input type="hidden" name="id" value="(\d+)"', body)
    st, body = a.post('/security/passkey', {'a': 'delete', 'id': ids[-1]})
    check('passkey deleted', 'حذف شد' in body and body.count('name="a" value="delete"') == 2, alerts(body))


def v11(a, c, secret):
    """v1.1: trash, URL manager, reports/usage, plans + limits, Node apps, caches, terminal."""
    print('== trash (two-step delete)')
    st, body = c.get('/trash')
    ids = re.findall(r'name="ids\[\]" value="([0-9a-f-]+)"', body)
    check('trash lists deleted items', len(ids) >= 2 and 'public_html/e2e.zip' in body, ids)
    st, body = c.post('/trash', {'do': 'restore', 'ids[]': ids})
    check('restore from trash', 'برگردانده شد' in body and site_ok(TD) == '200', alerts(body))
    lst = helper('fs.list', {'user': TA, 'path': 'public_html'})['data']['entries']
    check('restored files back in place', {'e2e', 'e2e.zip'} <= {e['name'] for e in lst})
    check('.trash hidden from file manager', '.trash' not in {e['name'] for e in helper('fs.list', {'user': TA, 'path': ''})['data']['entries']})
    c.post('/files', {'dir': 'public_html', 'do': 'delete', 'sel[]': ['e2e.zip']})
    st, body = c.get('/trash')
    ids = re.findall(r'name="ids\[\]" value="([0-9a-f-]+)"', body)
    st, body = c.post('/trash', {'do': 'purge', 'ids[]': ids})
    check('purge from trash', 'برای همیشه' in body and not helper('trash.list', {'user': TA})['data']['files'])
    st, body = c.post('/files', {'dir': 'public_html', 'do': 'delete', 'sel[]': ['e2e'], 'skip_trash': '1'})
    check('delete without trash', 'برای همیشه' in body and not helper('trash.list', {'user': TA})['data']['files'])

    print('== URL manager')
    st, body = c.get('/urls')
    check('client URL manager: own domains only', TD in body and 'addon-' + TD in body and OD not in body)
    st, body = a.get('/urls')
    check('owner URL manager: all accounts', TD in body and OD in body and 'URL Manager' in body)
    st, body = c.post('/urls', {'do': 'trash', 'domain': 'addon-' + TD})
    time.sleep(1)
    check('domain to trash: site off', 'سطل زباله' in body and site_ok('addon-' + TD) != '200', (alerts(body), site_ok('addon-' + TD)))
    st, body = c.get('/trash')
    check('trashed domain listed', 'addon-' + TD in body)
    st, body = c.post('/trash', {'do': 'domain_restore', 'domain': 'addon-' + TD})
    time.sleep(1)
    check('domain restored', 'دوباره فعال' in body and site_ok('addon-' + TD) == '200', (alerts(body), site_ok('addon-' + TD)))
    c.post('/urls', {'do': 'trash', 'domain': 'addon-' + TD})
    st, body = c.post('/trash', {'do': 'domain_purge', 'domain': 'addon-' + TD, 'confirm': 'wrong'})
    check('domain purge needs confirmation', 'درست تایپ نکردید' in body)
    st, body = c.post('/trash', {'do': 'domain_purge', 'domain': 'addon-' + TD, 'confirm': 'addon-' + TD})
    t = helper('trash.list', {'user': TA})['data']
    check('domain purged, folder kept in file trash', 'برای همیشه حذف شد' in body and not t['domains'] and any(x['orig'] == 'addon-' + TD for x in t['files']), (alerts(body), t))
    check('domain gone from nginx', ('addon-' + TD) not in open('/etc/nginx/sites-available/site-' + TA).read())

    print('== sub-folder services')
    helper('fs.mkdir', {'user': TA, 'path': 'public_html/zapp'})
    helper('fs.touch', {'user': TA, 'path': 'public_html/zapp/index.html'})   # 0644: nginx must read it
    helper('fs.write', {'user': TA, 'path': 'public_html/zapp/index.html', 'content': '<h1>zapp</h1>'})
    st, body = c.post('/urls', {'do': 'sub', 'op': 'add', 'domain': TD, 'sub': 'nope-missing'})
    check('sub-service: missing folder refused', 'پیدا نشد' in body, alerts(body))
    st, body = c.post('/urls', {'do': 'sub', 'op': 'add', 'domain': TD, 'sub': '../etc'})
    check('sub-service: bad folder name refused', 'نامعتبر' in body, alerts(body))
    st, body = c.post('/urls', {'do': 'sub', 'op': 'add', 'domain': TD, 'sub': 'zapp'})
    check('sub-service added by hand', 'سرویس جدا ثبت شد' in body and (TD + '/zapp') in body and 'زیرسرویس' in body, alerts(body))
    st, body = c.post('/urls', {'do': 'sub', 'domain': TD, 'sub': 'zapp', 'label': 'اپ تست', 'entry': '/other/login.php'})
    check('sub-service: entry outside folder refused', 'داخل همین پوشه' in body, alerts(body))
    st, body = c.post('/urls', {'do': 'sub', 'domain': TD, 'sub': 'zapp', 'label': 'اپ تست', 'entry': '/zapp/index.html'})
    check('sub-service named, entry page link', 'اپ تست' in body and ('://%s/zapp/index.html' % TD) in body, alerts(body))
    st, body = c.post('/urls', {'do': 'sub', 'domain': OD, 'sub': 'zapp', 'op': 'hide'})
    check('sub-service: other account domain refused', 'ذخیره شد' not in body and 'پنهان شد' not in body, alerts(body))
    st, body = c.post('/urls', {'do': 'sub', 'domain': TD, 'sub': 'zapp', 'op': 'hide'})
    check('sub-service hidden', 'پنهان شد' in body and 'زیرسرویس‌های پنهان' in body and 'class="ucard t-purple' not in body, alerts(body))
    st, body = c.post('/urls', {'do': 'sub', 'domain': TD, 'sub': 'zapp', 'op': 'show'})
    check('sub-service shown again', 'دوباره در فهرست' in body and 'is-sub' in body)
    st, body = a.get('/urls?f=' + TD)
    check('owner sees sub-service', 'اپ تست' in body and 'سرویس داخلی' in body)
    for i in range(2):
        subprocess.run(['curl', '-s', '-o', '/dev/null', '-A', 'Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0 Safari/537.36',
                        '--resolve', TD + ':80:127.0.0.1', 'http://%s/zapp/?q=%d' % (TD, i)])

    print('== reports & usage')
    nt = helper('metrics.net')['data']
    check('server traffic: totals and windows', all(k in nt for k in ('h24', 'd7', 'd30', 'days', 'since')) and nt['ifaces'] and 'lo' not in nt['ifaces'], (nt.get('ifaces'), nt.get('err')))
    st, body = a.get('/')
    check('dashboard shows server traffic + Jalali month', st == 200 and 'ترافیک کل سرور' in body and 'این ماه' in body and 'ماه‌های شمسی' in body)
    for i in range(3):
        subprocess.run(['curl', '-s', '-o', '/dev/null', '-A', 'Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0 Safari/537.36', '-e', 'https://www.google.com/',
                        '--resolve', TD + ':80:127.0.0.1', 'http://%s/?p=%d' % (TD, i)])
    pv = 0
    for _ in range(30):   # the collector runs every minute
        m = helper('metrics.acct', {'user': TA, 'range': '24h'})['data']
        pv = sum(r[1] for r in m['days'])
        if pv:
            break
        time.sleep(5)
    check('visits counted per domain', pv >= 3 and any(r[0] == 'google.com' for r in m['tops']['r']), (pv, m['tops']))
    zp = 0
    for _ in range(20):
        zp = sum(r[1] for r in helper('metrics.acct', {'user': TA, 'range': '24h', 'host': TD + '/zapp'})['data']['days'])
        if zp:
            break
        time.sleep(5)
    check('sub-service visits counted on their own', zp >= 2, zp)
    tot = helper('metrics.acct', {'user': TA, 'range': '24h'})['data']
    check('sub-service visits not double counted in account total', tot['per'] and all('/' not in r[0] for r in tot['per']), tot['per'])
    st, body = c.get('/usage?host=' + TD + '/zapp')
    check('sub-service usage page', st == 200 and (TD + '/zapp') in body)
    st, body = a.get('/reports')
    check('owner reports page', st == 200 and 'آیا سرور کافی است' in body and '<svg class="chart"' in body, alerts(body))
    st, body = a.get('/reports?range=30d')
    check('reports 30d', st == 200 and 'پردازنده' in body)
    st, body = c.get('/usage')
    check('client usage page', st == 200 and 'بازدید روزانه' in body and TD in body)
    st, body = c.get('/usage?host=' + OD)
    check('client cannot see other account usage', st != 200 or OD not in body.split('<select', 1)[0])
    st, body = a.get('/')
    check('dashboard sparklines', 'class="spark"' in body or 'گزارش کامل' in body)

    print('== v1.2: row charts, exports, switcher')
    st, body = a.get('/urls')
    check('URL manager cards with charts', 'class="ucard' in body and 'class="rspark' in body and 'class="hero"' in body)
    st, body = a.get('/urls?view=table&sort=az&range=7d')
    check('URL manager table view', '<table' in body and TD in body)
    st, hd, data = a.req('GET', '/export?what=summary&range=24h', raw=True)
    txt = data.decode('utf-8', 'replace')
    check('owner export: whole-server CSV', st == 200 and 'text/csv' in hd.get('content-type', '') and TA in txt and 'جمع' in txt, (st, hd.get('content-type'), txt[:120]))
    for w in ('sites', 'services', 'sys', 'urls'):
        st, hd, data = a.req('GET', '/export?what=%s&range=7d' % w, raw=True)
        check('owner export: ' + w, st == 200 and 'text/csv' in hd.get('content-type', ''), st)
    st, hd, data = c.req('GET', '/export?what=host&range=24h&host=' + TD, raw=True)
    check('client export: own domain', st == 200 and 'text/csv' in hd.get('content-type', ''), st)
    st, hd, data = c.req('GET', '/export?what=host&range=24h&host=' + OD, raw=True)
    check('client export: other domain refused', 'text/csv' not in hd.get('content-type', ''), st)
    st, hd, data = c.req('GET', '/export?what=summary', raw=True)
    check('client export: no whole-server data', 'text/csv' not in hd.get('content-type', '') and OD.encode() not in data, st)
    st, body = a.get('/account/' + TA + '/files')
    check('switcher shows account workspace', 'class="switcher"' in body and 'href="/account/%s/terminal"' % TA in body and 'بازگشت به مدیریت سرور' in body)
    st, body = a.get('/')
    check('dashboard hero + account charts', 'class="hero"' in body and 'rspark mini' in body)

    print('== plans & limits')
    n_db = len(helper('db.list', {'user': TA})['data']['databases'])
    st, body = a.post('/plans', {'do': 'save', 'slug': 'ze2e', 'name': 'پکیج تست', 'price': '', 'disk_gb': '2', 'ram_mb': '512', 'cpu_pct': '50',
                                 'domains': '3', 'dbs': str(n_db + 1), 'mailboxes': '5', 'mail_mb': '100', 'apps': '1', 'traffic_gb': '10', 'node': '1'})
    check('plan saved', 'ذخیره شد' in body, alerts(body))
    a.get('/account/' + TA)
    st, body = a.post('/account/%s/manage' % TA, {'do': 'plan', 'plan': 'ze2e'})
    sl = open('/etc/systemd/system/onwebs-u-%s.slice' % TA).read() if os.path.exists('/etc/systemd/system/onwebs-u-%s.slice' % TA) else ''
    check('plan applied: slice limits', 'اعمال شد' in body and 'MemoryMax=512M' in sl and 'CPUQuota=50%' in sl, (alerts(body), sl))
    st, body = c.post('/databases', {'do': 'create_db', 'name': 'lim1'})
    check('db within plan', 'ساخته شد' in body, alerts(body))
    st, body = c.post('/databases', {'do': 'create_db', 'name': 'lim2'})
    check('db over plan blocked', 'سقف پکیج' in body, alerts(body))
    st, body = a.post('/plans', {'do': 'delete', 'slug': 'ze2e'})
    check('plan in use cannot be deleted', 'فعال است' in body, alerts(body))

    print('== Node apps')
    ND = 'node-' + TD
    st, body = c.post('/apps', {'do': 'create', 'domain': ND, 'dir': '', 'entry': 'app.js', 'mem_mb': '9999', 'node': '/opt/node20'})
    check('node app created', 'ساخته و روشن شد' in body, alerts(body))
    time.sleep(3)
    out = subprocess.run(['curl', '-s', '--resolve', ND + ':80:127.0.0.1', 'http://%s/' % ND], capture_output=True, text=True).stdout
    check('node app serves through nginx', ND in out and 'Node v' in out, out[:200])
    unit = [x for x in helper('acct.get', {'user': TA})['data']['domains'] if x['name'] == ND][0]['unit']
    pid = subprocess.run(['systemctl', 'show', '-P', 'MainPID', unit], capture_output=True, text=True).stdout.strip()
    usr = subprocess.run(['ps', '-o', 'user=', '-p', pid], capture_output=True, text=True).stdout.strip()
    check('node app runs as account user', usr == TA, (pid, usr))
    ucat = open('/etc/systemd/system/%s.service' % unit).read()
    check('node app memory capped by plan', 'MemoryMax=512M' in ucat and 'onwebs-u-%s.slice' % TA in ucat)
    pth = 'onwebs-node-restart@%s.path' % unit
    pst = subprocess.run(['systemctl', 'is-active', pth], capture_output=True, text=True).stdout.strip()
    dro = '/etc/systemd/system/%s.d/folder.conf' % pth
    dtxt = open(dro).read() if os.path.exists(dro) else ''
    check('restart.txt watcher on for new app (own folder, tmp/ made)', pst == 'active' and ('/home/%s/' % TA) in dtxt and os.path.isdir('/home/%s/%s/tmp' % (TA, ND)), (pst, dtxt))
    wdir = subprocess.run(['systemctl', 'show', '-P', 'WorkingDirectory', unit], capture_output=True, text=True).stdout.strip().rstrip('/')
    t0 = subprocess.run(['systemctl', 'show', '-P', 'ActiveEnterTimestampMonotonic', unit], capture_output=True, text=True).stdout.strip()
    for _ in range(3):
        tch = subprocess.run(['runuser', '-u', TA, '--', 'touch', wdir + '/tmp/restart.txt'], capture_output=True, text=True)
        time.sleep(1)
    time.sleep(13)
    t1 = subprocess.run(['systemctl', 'show', '-P', 'ActiveEnterTimestampMonotonic', unit], capture_output=True, text=True).stdout.strip()
    nrs = subprocess.run(['journalctl', '-u', 'onwebs-node-restart@%s.service' % unit, '--since', '-30s', '-o', 'cat', '--no-pager'], capture_output=True, text=True).stdout.count('restarting ')
    check('touch restart.txt (x3) restarts the app once', t1 != t0 and nrs == 1,
          (t0, t1, nrs, tch.returncode, tch.stderr))
    st, body = c.post('/apps', {'do': 'env', 'domain': ND, 'env': 'FOO=bar\nAPI_KEY=x y'})
    check('env saved', 'ذخیره شد' in body, alerts(body))
    st, body = c.get('/apps?app=' + ND)
    check('app detail: env + log', 'FOO=bar' in body and 'لاگ اپ' in body)
    st, body = c.post('/apps', {'do': 'action', 'domain': ND, 'act': 'restart'})
    check('app restart', 'وضعیت فعلی: active' in body, alerts(body))
    st, body = c.post('/apps', {'do': 'npm', 'domain': ND, 'cmd': 'install'})
    check('npm without package.json explained', 'package.json' in body, alerts(body))
    st, body = c.post('/apps', {'do': 'create', 'domain': 'node2-' + TD, 'dir': '', 'entry': 'app.js', 'mem_mb': '128', 'node': '/opt/node20'})
    check('second app over plan blocked', 'سقف پکیج' in body, alerts(body))
    st, body = c.get('/urls')
    check('node app in URL manager', ND in body and 'Node.js' in body)

    print('== caches')
    c.post('/files', {'dir': 'public_html', 'do': 'mkdir', 'name': 'wp-content'})
    c.post('/files', {'dir': 'public_html/wp-content', 'do': 'mkdir', 'name': 'cache'})
    c.post('/files', {'dir': 'public_html/wp-content/cache', 'do': 'touch', 'name': 'page.html'})
    st, body = c.get('/cache')
    check('cache page finds WordPress cache', 'public_html/wp-content/cache' in body)
    st, body = c.post('/cache', {'do': 'dirs', 'paths[]': 'public_html/wp-content/cache'})
    lst = helper('fs.list', {'user': TA, 'path': 'public_html/wp-content/cache'})['data']['entries']
    check('cache cleared', 'کش پاک شد' in body and not lst, alerts(body))
    st, body = c.post('/cache', {'do': 'dirs', 'paths[]': 'public_html'})
    check('non-cache folder refused', 'کش نیست' in body, alerts(body))
    st, body = c.post('/cache', {'do': 'opcache', 'php': '8.3'})
    check('opcache refresh', 'تازه شد' in body or 'یک دقیقه' in body, alerts(body))

    print('== terminal (admin only unless opened per account)')
    st, body = c.get('/terminal')
    check('client: no terminal by default', st == 200 and 'باز کردن ترمینال' not in body and 'ترمینال برای این اکانت باز نیست' in body, (st, alerts(body)))
    st, body = c.get('/')
    check('client sidebar hides terminal', 'href="/terminal"' not in body)
    r = helper('term.ticket', {'user': TA, 'ip': '127.0.0.1', 'by': 'client'})
    check('helper refuses client ticket when closed', not r.get('ok'), r)
    st, body = a.get('/terminal')
    check('owner terminal page lists accounts', st == 200 and TA in body and OA in body and 'دسترسی مشتری' in body)
    st, body = a.post('/terminal', {'acct': TA, 'enabled': '1'})
    check('owner opens terminal for client', 'می‌تواند ترمینال' in body, alerts(body))
    st, body = c.get('/terminal')
    check('client terminal then requires 2FA', st == 200 and 'ورود دومرحله‌ای' in body)
    st, body = c.get('/')
    check('client sidebar shows terminal', 'href="/terminal"' in body)
    ct = helper('term.ticket', {'user': TA, 'ip': '127.0.0.1', 'by': 'client'})['data']
    s, stt, rest = ws_open(CLIENT, 'https://' + CLIENT)
    ws_send(s, json.dumps({'ticket': ct, 'cols': 80, 'rows': 24}), 1)
    ws_send(s, 'echo CL$((1+1))\n')
    out = ws_read_until(s, rest, b'CL2')
    check('client terminal works when opened', b'CL2' in out, out[-200:])
    st, body = a.post('/terminal', {'acct': TA, 'enabled': '0'})
    check('closing access ends open client terminal', 'بسته شد' in body and '۱ ترمینال' in body, alerts(body))
    s.settimeout(10)
    try:
        gone = s.recv(65536) == b'' or True
    except Exception:
        gone = True
    s.close()
    live = subprocess.run(['systemctl', 'list-units', '--type=scope', '--state=running', '--plain', '--no-legend', 'onwebs-term-%s-c*' % TA], capture_output=True, text=True).stdout.strip()
    check('no client terminal left running', gone and live == '', live)
    ct = helper('term.ticket', {'user': TA, 'ip': '127.0.0.1', 'by': 'client'})
    check('client ticket refused again after closing', not ct.get('ok'))
    a.get('/account/%s/terminal' % TA)
    time.sleep(31 - int(time.time()) % 30)
    st, body = a.post('/account/%s/terminal' % TA, {'code': '123456'})
    check('terminal: wrong code refused', 'درست نیست' in body)
    st, body = a.post('/account/%s/terminal' % TA, {'code': totp(secret)})
    m = re.search(r'data-ticket="([A-Za-z0-9_-]+)"', body)
    check('terminal ticket after 2FA', bool(m), alerts(body))
    if m:
        s, stt, rest = ws_open(ADMIN, 'https://evil.example')
        check('terminal: foreign origin refused', stt == '403', stt)
        s.close()
        s, stt, rest = ws_open(ADMIN, 'https://' + ADMIN)
        check('terminal: websocket upgrade', stt == '101', stt)
        ws_send(s, json.dumps({'ticket': m.group(1), 'cols': 100, 'rows': 30}), 1)
        ws_send(s, 'echo "U=$(id -un) G=$(id -Gn) R=$(id -u)"; ls /home/%s >/dev/null 2>&1 && echo OTHER=yes || echo OTHER=no; echo END$((40+2))\n' % OA)
        out = ws_read_until(s, rest, b'END42').decode('utf-8', 'replace')
        check('terminal runs as account user, not root', ('U=' + TA) in out and 'R=0' not in out, out[-300:])
        check('terminal cannot read other accounts', 'OTHER=no' in out, out[-200:])
        ws_send(s, 'exit\n')
        s.close()
        s, stt, rest = ws_open(ADMIN, 'https://' + ADMIN)
        ws_send(s, json.dumps({'ticket': m.group(1), 'cols': 80, 'rows': 24}), 1)
        out = ws_read_until(s, rest, b'expired', 8)
        check('terminal ticket is single-use', b'expired' in out, out[:200])
        s.close()
    time.sleep(2)
    check('terminal session recorded', any(TA in f for f in os.listdir('/var/log/onwebs-panel/term')))

    print('== cleanup v1.1')
    st, body = c.post('/apps', {'do': 'delete', 'domain': ND, 'confirm': ND})
    check('node app deleted', 'اپ حذف شد' in body and subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True).stdout.strip() != 'active', alerts(body))
    check('restart.txt watcher removed with the app', subprocess.run(['systemctl', 'is-enabled', pth], capture_output=True, text=True).stdout.strip() != 'enabled'
          and not os.path.exists('/etc/systemd/system/%s.d' % pth))
    st, body = a.post('/account/%s/manage' % TA, {'do': 'plan', 'plan': ''})
    st, body = a.post('/plans', {'do': 'delete', 'slug': 'ze2e'})
    check('plan deleted', 'حذف شد' in body, alerts(body))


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
    check('2FA prompt after password', 'ورود دومرحله‌ای' in body and 'تأیید کد' in body)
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
    check('delete goes to trash', 'سطل زباله' in body, re.findall(r'class="alert[^"]*">([^<]+)', body))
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
    v11(a, c, secret)
    passkeys(a, c, pw2)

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
                    "DELETE FROM passkeys WHERE user_id IN (SELECT id FROM users WHERE username IN ('%s','%s')); DELETE FROM users WHERE username IN ('%s','%s'); DELETE FROM attempts;" % (TU, TA, TU, TA)], capture_output=True)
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

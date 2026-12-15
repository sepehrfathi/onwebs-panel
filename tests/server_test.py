#!/usr/bin/env python3
"""OnWebs Panel v1.6 — server page and multi-server test. SAFE on a production server with hosting off (HOSTING=0):
it creates no accounts, system users, volumes, vhosts or databases. It only:
  * adds a temporary panel owner "owptest<random>" (cli.php test-owner) and deletes it again at the end;
  * reads (srv.list, srv.logs, sys.health, f2b.status) on this server and on each remote of server.json;
  * makes deliberately refused calls to each remote agent (replay, bad signature, stale time, and ops it does not know:
    acct.create, site.wire, site.unwire, srv.overall). The agent blocks an address for 10 minutes after 20 counted
    refusals in 10 minutes; an agent of this version counts only replay, bad signature and stale time, 3 per run (an op
    it does not know is a version difference, refused with 403 but not counted), so run it at most 6 times in 10 minutes
    (or use --no-remote), or the panel loses that server for the next 10 minutes. An OLDER agent counts every refused
    op: the test finds it with one call (srv.overview), reports it and skips that server's other checks, so update the
    agents first (install.sh with AGENT_ONLY=1 there);
  * starts/restarts a unit only when server.json lists one named owp-test-*.service (it is then run as a throwaway
    transient unit with systemd-run, and stopped at the end); never any other unit.
  * v1.6 part C: reads site.list / srv.overview / srv.overall, runs site.wire only as a dry run (nginx -T, nothing
    written), checks that site.wire is refused for the panel user and by the agent, and feeds one synthetic traffic line
    straight to the parser function in memory (the live traffic log and the metrics database are never written).

Run as root on the server whose panel you test (the panel server), from the unpacked package, after install.sh:
    python3 -I tests/server_test.py
Options: --host <panel host> (default admin_host of panel.json), --port <port> (default admin_port), --no-remote
For the start/restart check add {"unit": "owp-test-dummy.service", "label": "test", "restart": true, "logs": true} to the
services of server.json while testing (and remove it afterwards: it shows as "not installed" when the test is not running).
"""
import argparse, base64, hashlib, hmac, http.client, json, os, re, secrets, socket, ssl, struct, subprocess, sys, time, urllib.parse

PJ = '/etc/onwebs-panel/panel.json'
SJ = '/etc/onwebs-panel/server.json'
SOCK = '/run/onwebs-panel/helper.sock'
CLI = '/opt/onwebs-panel/bin/cli.php'
OK, FAIL, SKIP = [], [], []


def check(name, cond, info=''):
    (OK if cond else FAIL).append(name)
    print(('  ✓ ' if cond else '  ✗ ') + name + ('' if cond else '  ' + str(info)[:400]))


def skip(name, why):
    SKIP.append(name)
    print('  - %s (skipped: %s)' % (name, why))


def helper(op, args=None):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(120)
    s.connect(SOCK)
    s.sendall(json.dumps({'op': op, 'args': args or {}, 'actor': 'server-test'}).encode() + b'\n')
    buf = b''
    while True:
        b = s.recv(65536)
        if not b:
            break
        buf += b
    s.close()
    return json.loads(buf)


def cli(*a, stdin=None):
    php = next((p for p in ('/usr/bin/php8.3', '/usr/bin/php') if os.path.exists(p)), 'php')
    return subprocess.run(['runuser', '-u', 'onwebs-panel', '--', php, CLI, *a], input=stdin, capture_output=True, text=True)


def totp(secret, at=None):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', int(at or time.time()) // 30), hashlib.sha1).digest()
    o = h[19] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)


class Browser:
    """HTTPS to 127.0.0.1:<port> with the panel's host name (SNI + Host), cookies, CSRF token, Origin header."""

    def __init__(self, host, port):
        self.host, self.port, self.cookies, self.csrf = host, port, {}, ''
        self.origin = 'https://' + host + ('' if port == 443 else ':%d' % port)

    def req(self, method, path, fields=None, origin=None):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE   # the panel may run with the snakeoil certificate on a test server
        c = http.client.HTTPSConnection(self.host, self.port, context=ctx, timeout=60)
        s = socket.create_connection(('127.0.0.1', self.port), 60)
        c.sock = ctx.wrap_socket(s, server_hostname=self.host)
        h = {'Host': self.host + ('' if self.port == 443 else ':%d' % self.port), 'User-Agent': 'onwebs-server-test',
             'Origin': origin if origin is not None else self.origin}
        if self.cookies:
            h['Cookie'] = '; '.join('%s=%s' % kv for kv in self.cookies.items())
        body = None
        if fields is not None:
            fields = dict(fields)
            fields.setdefault('_csrf', self.csrf)
            body = urllib.parse.urlencode(fields).encode()
            h['Content-Type'] = 'application/x-www-form-urlencoded'
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read().decode('utf-8', 'replace')
        for k, v in r.getheaders():
            if k.lower() == 'set-cookie':
                n, val = v.split(';', 1)[0].split('=', 1)
                self.cookies[n] = val
        m = re.search(r'name="_csrf" value="([a-f0-9]+)"', data)
        if m:
            self.csrf = m.group(1)
        c.close()
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data

    def get(self, path):
        st, hd, body = self.req('GET', path)
        if st in (301, 302, 303):
            return self.get(re.sub(r'^https://[^/]+', '', hd['location']))
        return st, body

    def post(self, path, fields, origin=None):
        st, hd, body = self.req('POST', path, fields, origin=origin)
        if st in (301, 302, 303):
            return self.get(re.sub(r'^https://[^/]+', '', hd['location']))
        return st, body


def helper_as_panel_user(op, args=None):
    """One call to the root helper made by the panel user (like PHP and the remote agent), not by root."""
    code = ('import json, socket, sys; s = socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect(%r); '
            's.sendall(json.dumps({"op": sys.argv[1], "args": json.loads(sys.argv[2]), "actor": "server-test"}).encode() + b"\\n"); '
            'b = b""\nwhile True:\n    x = s.recv(65536)\n    if not x: break\n    b += x\nprint(b.decode())') % SOCK
    p = subprocess.run(['runuser', '-u', 'onwebs-panel', '--', sys.executable, '-I', '-c', code, op, json.dumps(args or {})],
                       capture_output=True, text=True)
    try:
        return json.loads(p.stdout)
    except ValueError:
        return {'ok': False, 'error': 'no answer: ' + (p.stderr or p.stdout)[-300:]}


def load_paneld():
    """The installed root helper as a module (only its pure functions are used: nothing runs at import)."""
    import importlib.util
    for f in ('/usr/local/lib/onwebs-panel/paneld.py', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'helper', 'paneld.py')):
        if os.path.exists(f):
            spec = importlib.util.spec_from_file_location('paneld_under_test', f)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            return m
    return None


def part_c_local(b, sc):
    """v1.6 part C on this server: sites, the overview op, the parser on a synthetic query-free line, site.wire guards."""
    print('== sites and overview (v1.6 part C)')
    has_sites = 'sites' in sc
    r = helper('site.list', {'range': '24h'})
    check('site.list', r.get('ok') and isinstance(r['data'].get('sites'), list), r)
    if r.get('ok'):
        check('site.list has every site of server.json', [x['host'] for x in r['data']['sites']] == [x['host'] for x in sc.get('sites', [])],
              [x['host'] for x in r['data']['sites']])
        check('site.list reports the traffic log state', 'noq' in r['data'].get('log', {}), r['data'].get('log'))
    st, body = b.get('/sites')
    if has_sites:
        check('/sites renders', st == 200 and 'سایت' in body, (st, body[:200]))
        for x in sc['sites']:
            check('/sites shows %s' % x['host'], x['host'] in body)
        if sc['sites']:
            h0 = sc['sites'][0]['host']
            st, body = b.get('/sites/view?' + urllib.parse.urlencode({'host': h0, 'srv': ''}))
            check('/sites/view %s' % h0, st == 200 and 'صفحه‌های پربازدید' in body, (st, body[:200]))
            r = helper('site.visits', {'host': h0, 'range': '7d'})
            check('site.visits %s' % h0, r.get('ok') and len(r['data'].get('hours', [])) == 24, r.get('error'))
        st, body = b.get('/sites/view?host=not-listed.invalid-test.org')
        check('/sites/view refuses a host not in server.json (404)', st == 404 and 'در فهرست سایت‌های این سرور' in body, st)
    else:
        check('/sites is off without "sites" in server.json', st == 404, st)
    r = helper('srv.overview')
    check('srv.overview', r.get('ok') and all(k in r['data'] for k in ('units', 'disks', 'series', 'net_days', 'vdays', 'mem_total')), r.get('error'))
    if r.get('ok'):
        check('srv.overview lists the configured services', len(r['data']['units']) == len(sc.get('services', [])) or not sc.get('services'),
              len(r['data']['units']))
        check('srv.overview disks have inodes', all('files' in d or not d['mounted'] for d in r['data']['disks']), r['data']['disks'])
    # site.wire / site.unwire: root shell only
    for op in ('site.wire', 'site.unwire'):
        r = helper_as_panel_user(op, {'host': 'example.com', 'dry': True})
        check('%s refused for the panel user (PHP, agent)' % op, not r.get('ok') and r.get('error') == 'root only', r)
    r = helper('site.wire', {'host': 'not-listed.invalid-test.org', 'dry': True})
    check('site.wire (root, dry run) on a host nginx does not serve → refused, nothing written',
          not r.get('ok') and ('no enabled server block' in r.get('error', '') or 'TRAFFIC_LOG=noq' in r.get('error', '')), r)
    if has_sites and sc['sites'] and os.path.exists('/etc/nginx/snippets/onwebs-traffic-noq.conf'):
        h0 = sc['sites'][0]['host']
        r = helper('site.wire', {'host': h0, 'dry': True})
        check('site.wire dry run %s (report only)' % h0, r.get('ok') and r['data']['dry'] and not r['data']['changed'], r)
    else:
        skip('site.wire dry run on a listed site', 'no sites or TRAFFIC_LOG=noq not installed')
    # the parser on a synthetic ow_traffic_noq line (fed to the function in memory; no log, no database)
    P = load_paneld()
    if P is None or not hasattr(P, 'traffic_ingest'):
        skip('parser on a query-free line', 'paneld.py with traffic_ingest not found')
    else:
        acc = P.traffic_acc()
        t0 = time.time()
        line = '%.3f\towp-test.example\t200\t1234\tGET\t/a/page\t192.0.2.7\tMozilla/5.0 (X11) Chrome/120\thttps://ref.example.org/x' % t0
        P.traffic_ingest(line + '\n', {'owp-test.example': ('', 'owp-test.example')}, {}, acc)
        day = time.strftime('%Y-%m-%d', time.localtime(t0))
        check('parser counts an ow_traffic_noq line', acc['days'].get((day, 'owp-test.example'), [0])[:3] == [1, 1234, 1], acc['days'])
        check('parser keeps the page and the referer host', acc['tops'].get((day, 'owp-test.example', 'p', '/a/page')) == 1
              and acc['tops'].get((day, 'owp-test.example', 'r', 'ref.example.org')) == 1, acc['tops'])


def part_c_remote(b, sc, rm, secret):
    """v1.6 part C against one remote: the new read-only ops through the helper and the agent; site.wire never."""
    n = rm['name']
    r = helper('remote', {'server': n, 'op': 'srv.overview', 'args': {}})
    check('[%s] remote srv.overview' % n, r.get('ok') and 'units' in r['data'], r.get('error') or '')
    r = helper('remote', {'server': n, 'op': 'site.list', 'args': {'range': '24h'}})
    check('[%s] remote site.list' % n, r.get('ok') and isinstance(r['data'].get('sites'), list), r.get('error') or '')
    for op in ('site.wire', 'site.unwire', 'srv.overall'):
        r = helper('remote', {'server': n, 'op': op, 'args': {'host': 'example.com', 'dry': True}})
        check('[%s] %s refused by the panel helper' % (n, op), not r.get('ok'), r)
        st, j, _ = agent_call(rm, secret, op, {'host': 'example.com', 'dry': True})
        check('[%s] %s refused by the agent → 403' % (n, op), st == 403, (st, j))


def part_c_all(b, sc, olds=()):
    """v1.6 part C: the "همه" (all servers) choice of the switch on the dashboard, reports, server and sites pages."""
    print('== all servers (v1.6 part C)')
    if olds:   # srv.overall would ask the older agent again (one more counted refusal there)
        skip('all servers', 'older agent on ' + ', '.join(olds))
        return
    r = helper('srv.overall')
    names = [sc['name']] + [x['name'] for x in sc.get('remotes', [])]
    check('srv.overall answers for every server', r.get('ok') and [x['name'] for x in r['data']['servers']] == names, r.get('error') or r)
    if r.get('ok'):
        for x in r['data']['servers']:
            check('srv.overall [%s] ok' % x['name'], x.get('ok'), x.get('error'))
    st, body = b.post('/server/switch', {'server': '*', 'back': '/'})
    check('switch to all servers → overview', st == 200 and 'همه‌ی سرورها در یک نگاه' in body, body[:300])
    labels = [x.get('label') or x['name'] for x in [sc] + sc.get('remotes', [])]
    for lab in labels:
        check('overview shows %s' % lab, lab in body)
    st, body = b.get('/reports')
    check('reports of all servers', st == 200 and 'سرویس‌های همه‌ی سرورها' in body, st)
    st, body = b.get('/server')
    check('server page of all servers', st == 200 and 'سرویس‌های همه‌ی سرورها' in body, st)
    if 'sites' in sc:
        st, body = b.get('/sites')
        check('sites of all servers', st == 200 and 'سایت‌های همه‌ی سرورها' in body, st)
    st, body = b.post('/server/switch', {'server': '', 'back': '/'})
    check('switch back to this server', st == 200 and 'همه‌ی سرورها در یک نگاه' not in body, st)


def agent_call(r, secret, op, args=None, ts=None, nonce=None, sig=None, body=None):
    """One raw call to a remote agent (as the panel's root helper would make it)."""
    m = re.match(r'^https://([A-Za-z0-9.-]+)(?::(\d+))?/?$', r['url'])
    host, port = m.group(1), int(m.group(2) or 443)
    body = body if body is not None else json.dumps({'op': op, 'args': args or {}, 'from': 'server-test', 'actor': 'server-test'}).encode()
    ts = ts or str(int(time.time()))
    nonce = nonce or secrets.token_hex(16)
    sig = sig or hmac.new(secret, ('%s|%s|%s' % (ts, nonce, hashlib.sha256(body).hexdigest())).encode(), hashlib.sha256).hexdigest()
    ctx = ssl.create_default_context(cafile=r.get('ca_file'))
    c = http.client.HTTPSConnection(host, port, context=ctx, timeout=15)
    c.request('POST', '/v1/call', body=body, headers={'Content-Type': 'application/json', 'X-OWP-Ts': ts, 'X-OWP-Nonce': nonce, 'X-OWP-Sig': sig})
    rr = c.getresponse()
    data = rr.read()
    c.close()
    try:
        j = json.loads(data)
    except ValueError:
        j = None
    return rr.status, j, (ts, nonce, sig, body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--host')
    ap.add_argument('--port', type=int)
    ap.add_argument('--no-remote', action='store_true')
    o = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit('run as root')
    pj = json.load(open(PJ))
    host = o.host or pj.get('admin_host')
    port = o.port or int(pj.get('admin_port') or 443)
    hosting = pj.get('hosting') is not False
    sc = json.load(open(SJ)) if os.path.exists(SJ) else None
    print('panel https://%s:%d · hosting %s · server.json %s' % (host, port, 'on' if hosting else 'off', 'yes' if sc else 'no'))

    tu = 'owptest' + secrets.token_hex(3)
    pw = secrets.token_urlsafe(18)
    sec = base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')
    test_unit = next((x['unit'] for x in (sc or {}).get('services', []) if re.fullmatch(r'owp-test-[a-z0-9-]{1,40}\.service', x.get('unit', ''))), None)
    try:
        print('== temporary owner and login')
        p = cli('test-owner', tu, stdin=pw + '\n' + sec + '\n')
        check('cli.php test-owner', p.returncode == 0, p.stderr or p.stdout)
        b = Browser(host, port)
        st, body = b.get('/login')
        check('login page over %s:%d' % (host, port), st == 200 and 'name="_csrf"' in body, st)
        st, body = b.post('/login', {'username': tu, 'password': pw})
        check('password accepted → 2FA prompt', 'ورود دومرحله‌ای' in body, body[:200])
        st, body = b.post('/login/2fa', {'code': totp(sec)})
        check('dashboard after TOTP', st == 200 and 'سلامت سرویس‌ها' in body, body[:300])

        print('== Origin rules')
        wrong = 'https://' + host + (':%d' % (port + 1) if port != 443 else ':8443')
        st, _, _ = b.req('POST', '/server/switch', {'server': '', 'back': '/'}, origin=wrong)
        check('POST with Origin on another port → 400', st == 400, st)
        st, _, _ = b.req('POST', '/server/switch', {'server': '', 'back': '/'}, origin='https://example.invalid')
        check('POST with a foreign Origin → 400', st == 400, st)
        st, hd, _ = b.req('POST', '/server/switch', {'server': '', 'back': '/'})
        check('POST with the panel Origin (%s) → OK' % b.origin, st == 303, st)

        print('== hosting off is enforced by the root helper')
        if not hosting:
            r = helper('acct.create', {'user': 'X!', 'domain': 'invalid'})   # invalid on purpose: refused even if hosting were on
            check('acct.create refused', not r.get('ok') and 'hosting' in r.get('error', ''), r)
            r = helper('fs.list', {'user': 'nobody', 'path': '/'})
            check('fs.list refused', not r.get('ok') and 'hosting' in r.get('error', ''), r)
            r = helper('db.list', {})
            check('db.list refused', not r.get('ok') and 'hosting' in r.get('error', ''), r)
            r = helper('acct.list', {})
            check('acct.list empty', r.get('ok') and r.get('data') == {}, r)
            st, body = b.get('/accounts/new')
            check('/accounts/new page off', 'خاموش' in body, st)
        else:
            skip('hosting-off checks', 'hosting is on here')

        if not sc:
            skip('server page and remotes', 'no %s' % SJ)
            return
        print('== server page')
        st, body = b.get('/server')
        check('/server renders', st == 200 and 'hero-kicker">سرور ·' in body, (st, body[:200]))
        r = helper('srv.list')
        check('srv.list', r.get('ok') and isinstance(r['data'].get('services'), list), r)
        names = [x['unit'] for x in r['data']['services']] if r.get('ok') else []
        check('srv.list has every configured unit', names == [x['unit'] for x in sc.get('services', [])], names)
        if r.get('ok') and r['data']['services']:
            first = r['data']['services'][0]
            check('/server shows the first service', first['label'] in body or first['unit'] in body)
            check('srv.list never returns Environment', 'Environment' not in json.dumps(r['data']))
        lu = next((x['unit'] for x in sc.get('services', []) if x.get('logs')), None)
        if lu:
            r = helper('srv.logs', {'unit': lu, 'lines': 20})
            check('srv.logs %s' % lu, r.get('ok') and len(r['data']['lines']) <= 20, r)
            st, body = b.get('/server?' + urllib.parse.urlencode({'logs': lu, 'n': 50}))
            check('/server logs view', st == 200 and 'id="logs"' in body and 'class="alert error"' not in body.split('id="logs"', 1)[1][:400], st)
        else:
            skip('srv.logs', 'no unit with "logs": true')
        nolog = next((x['unit'] for x in sc.get('services', []) if not x.get('logs')), None)
        if nolog:
            r = helper('srv.logs', {'unit': nolog})
            check('srv.logs refused without "logs": true', not r.get('ok'), r)
        r = helper('srv.logs', {'unit': 'owp-not-configured.service'})
        check('srv.logs refused for an unlisted unit', not r.get('ok') and 'not configured' in r.get('error', ''), r)
        r = helper('srv.action', {'unit': 'owp-not-configured.service', 'do': 'restart', 'confirm': 'owp-not-configured.service'})
        check('srv.action refused for an unlisted unit', not r.get('ok'), r)
        r = helper('f2b.status')
        check('f2b.status', r.get('ok') and isinstance(r.get('data'), dict), r)
        r = helper('sys.health')
        check('sys.health has the configured services', r.get('ok') and sum(1 for u in r['data']['units'] if u.get('cfg')) == len(sc.get('services', [])), r.get('error'))
        if sc.get('disks'):
            check('sys.health has the configured disks with inodes', r.get('ok') and all('files' in d or not d['mounted'] for d in r['data'].get('disks', [])), r.get('data', {}).get('disks'))

        print('== test unit')
        if test_unit:
            subprocess.run(['systemctl', 'stop', test_unit], capture_output=True)
            p = subprocess.run(['systemd-run', '--unit', test_unit, '--description', 'OnWebs panel server_test dummy', '/bin/sleep', '600'], capture_output=True, text=True)
            check('transient %s started' % test_unit, p.returncode == 0, p.stderr)
            pid1 = subprocess.run(['systemctl', 'show', '-p', 'MainPID', '--value', test_unit], capture_output=True, text=True).stdout.strip()
            r = helper('srv.action', {'unit': test_unit, 'do': 'start', 'confirm': test_unit})
            check('srv.action start', r.get('ok') and r['data']['state'] == 'active', r)
            r = helper('srv.action', {'unit': test_unit, 'do': 'restart', 'confirm': 'wrong'})
            check('srv.action needs the typed name', not r.get('ok') and 'confirmation' in r.get('error', ''), r)
            r = helper('srv.action', {'unit': test_unit, 'do': 'restart', 'confirm': test_unit})
            pid2 = subprocess.run(['systemctl', 'show', '-p', 'MainPID', '--value', test_unit], capture_output=True, text=True).stdout.strip()
            check('srv.action restart (new process)', r.get('ok') and r['data']['state'] == 'active' and pid1 != pid2, (r, pid1, pid2))
            st, body = b.post('/server', {'server': '', 'unit': test_unit, 'do': 'restart', 'confirm': test_unit})
            check('restart from the server page', 'انجام شد' in body or 'ادامه دارد' in body, body[:300])
            pid3 = subprocess.run(['systemctl', 'show', '-p', 'MainPID', '--value', test_unit], capture_output=True, text=True).stdout.strip()
            st, body = b.post('/server', {'server': 'owp-other-server', 'unit': test_unit, 'do': 'restart', 'confirm': test_unit})
            pid4 = subprocess.run(['systemctl', 'show', '-p', 'MainPID', '--value', test_unit], capture_output=True, text=True).stdout.strip()
            check('a form shown for another server is refused', 'عوض شده' in body and pid3 == pid4, (body[:300], pid3, pid4))
        else:
            skip('start/restart', 'server.json lists no owp-test-*.service')

        part_c_local(b, sc)

        print('== remote servers')
        rems = sc.get('remotes', [])
        if o.no_remote or not rems:
            skip('remote checks', '--no-remote' if o.no_remote else 'no remotes in server.json')
            return
        olds = []
        for rm in rems:
            n = rm['name']
            r = helper('remote', {'server': n, 'op': 'sys.health', 'args': {}})
            check('[%s] remote sys.health through the helper' % n, r.get('ok') and 'hostname' in r['data'], r)
            # an older agent counts every op it does not know toward blocking this server's address: one probe, then stop
            r = helper('remote', {'server': n, 'op': 'srv.overview', 'args': {}})
            old = not r.get('ok') and r.get('error') == 'remote: op not allowed there'
            check('[%s] agent there is this version (knows srv.overview)' % n, not old,
                  'older agent: update it first (install.sh with AGENT_ONLY=1 on that server), then run this test again')
            if old:
                skip('[%s] the other remote checks' % n, 'older agent there (each refused call would count toward a block)')
                olds.append(n)
                continue
            r = helper('remote', {'server': n, 'op': 'srv.list', 'args': {}})
            check('[%s] remote srv.list' % n, r.get('ok') and 'services' in r['data'], r)
            rl = next((x['unit'] for x in (r.get('data') or {}).get('services', []) if x.get('logs')), None) if r.get('ok') else None
            if rl:
                r = helper('remote', {'server': n, 'op': 'srv.logs', 'args': {'unit': rl, 'lines': 20}})
                check('[%s] remote srv.logs %s' % (n, rl), r.get('ok') and isinstance(r['data'].get('lines'), list), r)
            else:
                skip('[%s] remote srv.logs' % n, 'no unit with "logs": true there')
            r = helper('remote', {'server': n, 'op': 'f2b.status', 'args': {}})
            check('[%s] remote f2b.status' % n, r.get('ok') and isinstance(r.get('data'), dict), r)
            r = helper('remote', {'server': n, 'op': 'acct.list', 'args': {}})
            check('[%s] non-allowlisted op refused by the panel helper' % n, not r.get('ok'), r)
            secret = open(rm['secret_file']).read().strip().encode()
            st, j, (ts, nonce, sig, body) = agent_call(rm, secret, 'sys.health')
            check('[%s] good signature → 200' % n, st == 200 and j and j.get('ok'), (st, j))
            st, j, _ = agent_call(rm, secret, 'sys.health', ts=ts, nonce=nonce, sig=sig, body=body)
            check('[%s] replay → 401' % n, st == 401, (st, j))
            st, j, _ = agent_call(rm, secret, 'sys.health', sig='0' * 64)
            check('[%s] bad signature → 401' % n, st == 401, (st, j))
            st, j, _ = agent_call(rm, secret, 'acct.create', {'user': 'x'})
            check('[%s] non-allowlisted op → 403/400' % n, st in (400, 403), (st, j))
            st, j, _ = agent_call(rm, secret, 'sys.health', ts=str(int(time.time()) - 300))
            check('[%s] stale timestamp → 401' % n, st == 401, (st, j))
            st, body = b.post('/server/switch', {'server': n, 'back': '/server'})
            check('[%s] server page of the remote' % n, st == 200 and 'hero-kicker">سرور ·' in body, (st, body[:200]))
            st, body = b.get('/')
            check('[%s] dashboard of the remote' % n, st == 200 and 'سلامت سرویس‌ها' in body, body[:200])
            st, body = b.get('/reports')
            check('[%s] reports of the remote' % n, st == 200 and 'گزارش کلی سرور' in body, (st, body[:200]))
            b.post('/server/switch', {'server': '', 'back': '/'})
            part_c_remote(b, sc, rm, secret)
        part_c_all(b, sc, olds)
    finally:
        print('== cleanup')
        if test_unit:
            subprocess.run(['systemctl', 'stop', test_unit], capture_output=True)
            subprocess.run(['systemctl', 'reset-failed', test_unit], capture_output=True)
        p = cli('delete-test-owner', tu)
        check('temporary owner deleted', p.returncode == 0, p.stderr)
        print('\n%d passed, %d failed, %d skipped' % (len(OK), len(FAIL), len(SKIP)))
        if FAIL:
            print('failed:', ', '.join(FAIL))


if __name__ == '__main__':
    main()
    sys.exit(1 if FAIL else 0)

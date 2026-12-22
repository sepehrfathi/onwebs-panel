#!/usr/bin/python3 -I
# Isolation test of containers (boxes), run as root ON the server. Creates two throwaway boxes that attack each other, then removes them.
import base64, concurrent.futures, glob, importlib.util, json, os, pwd, subprocess, sys, time
spec = importlib.util.spec_from_file_location('e2e', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'e2e.py'))
e = importlib.util.module_from_spec(spec); spec.loader.exec_module(e)
check, H = e.check, e.helper
B = ('zzbox1', 'zzbox2'); DOM = {b: b + '.onwebs.test' for b in B}; PLAN = 'zebox'
OW = '/usr/local/sbin/ow-box'


def ow(*a, inp=None, t=300):
    p = subprocess.run([OW, *a], capture_output=True, text=True, input=inp, timeout=t)
    return p.returncode, p.stdout + p.stderr


def web(dom, path='/'):
    p = subprocess.run(['curl', '-s', '-m', '60', '-w', '\n%{http_code}', '-H', 'Host: ' + dom, 'http://127.0.0.1' + path], capture_output=True, text=True)
    b, _, c = p.stdout.rpartition('\n')
    return c, b


def put(b, path, text):
    return H('fs.write', {'user': b, 'path': path, 'content': base64.b64encode(text.encode()).decode()})


def until(fn, sec=20):
    """Poll instead of fixed sleeps."""
    end = time.time() + sec
    while time.time() < end:
        if fn():
            return True
        time.sleep(.4)
    return bool(fn())


def cleanup():
    for b in B:
        if H('acct.get', {'user': b}).get('ok'):
            H('acct.delete', {'user': b, 'confirm': b})
    until(lambda: all(subprocess.run(['id', b], capture_output=True).returncode for b in B), 40)
    H('plan.delete', {'slug': PLAN})
    d = '/var/lib/volumes/deleted'
    for f in os.listdir(d) if os.path.isdir(d) else []:
        if f.startswith(B):
            os.unlink(os.path.join(d, f))


def main():
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        live = dict(zip(e.CFG['live_sites'], ex.map(e.site_ok, e.CFG['live_sites'])))
    r = H('plan.save', {'slug': PLAN, 'name': 'box test', 'price': '', 'terminal': False, 'node': True, 'disk_gb': 1, 'ram_mb': 256, 'cpu_pct': 50,
                        'domains': 3, 'dbs': 2, 'mailboxes': 1, 'mail_mb': 100, 'apps': 1, 'traffic_gb': 10})
    check('plan', r['ok'], r)
    r = H('acct.create', {'user': B[0], 'label': 'x', 'domain': DOM[B[0]], 'php': '8.3', 'quota_gb': 1, 'box': True})
    check('box without plan refused', not r['ok'], r)
    for b in B:
        r = H('acct.create', {'user': b, 'label': 'test ' + b, 'domain': DOM[b], 'php': '8.3', 'plan': PLAN, 'box': True})
        check('create ' + b, r['ok'], r)
        if not r['ok']:
            return
    v = H('acct.get', {'user': B[0]})['data']
    check('units active', all(s == 'active' for s in v['box_state']['units'].values()), v['box_state'])
    a, b = B
    port2 = H('acct.get', {'user': b})['data']['box_state']['port']
    H('cron.set', {'user': b, 'jobs': ['* * * * * id -un > ~/cron.txt; ls /home >> ~/cron.txt']})   # needs up to a minute: start early
    put(b, 'public_html/secret.php', '<?php $x="TOPSECRET2";')
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        for f in [ex.submit(attack, a, b, port2), ex.submit(deploy, b)]:
            f.result()
    finish(a, b, live)


def attack(a, b, port2):
    check('static page', web(DOM[a])[0] == '200', web(DOM[a]))
    put(a, 'public_html/i.php', '<?php echo "PHP=", PHP_VERSION, " UID=", posix_getuid(), " ", $_SERVER["HTTP_HOST"];')
    c, body = web(DOM[a], '/i.php'); check('php runs as the box user', c == '200' and 'UID=' + str(__import__('pwd').getpwnam(a).pw_uid) in body, (c, body))
    put(a, 'public_html/.htaccess', 'Options -Indexes +FollowSymLinks\nRewriteEngine On\nRewriteRule ^pretty$ i.php [L]\nHeader set X-Box one\n')
    c, body = web(DOM[a], '/pretty'); check('.htaccess rewrite works', c == '200' and 'PHP=8.3' in body, (c, body))
    print('== isolation: files')
    put(a, 'public_html/r.php', '''<?php $o=[]; foreach (["/home/%s/public_html/secret.php","/home/%s","/etc/onwebs-panel/accounts.json","/var/lib/volumes","/etc/onwebs-box/%s/apache.conf","/etc/letsencrypt","/var/log","/root","/etc/nginx/nginx.conf"] as $p) { $r=@file_get_contents($p); $l=@scandir($p); $o[$p]= ($r!==false && $r!=="") || ($l && count($l)>2); }
$o["home"]=count(scandir("/home")); $o["procs"]=count(array_filter(scandir("/proc"),"is_numeric")); echo json_encode($o);''' % (b, e.OA, b))
    c, body = web(DOM[a], '/r.php'); o = json.loads(body)
    check('PHP sees no other site, config, log or volume', not any(x for k, x in o.items() if k.startswith('/')), o)
    check('only its own home exists', o['home'] == 3, o)
    rc, out = ow('run', a, '--', 'sh', '-c', 'ln -sfn /home/%s/public_html ~/public_html/ln; ln -sfn /etc/onwebs-panel ~/public_html/ln2; echo ok' % b)
    check('symlink to neighbour not served', web(DOM[a], '/ln/secret.php')[0] in ('403', '404') and web(DOM[a], '/ln2/accounts.json')[0] in ('403', '404'), out)
    H('fs.mkdir', {'user': a, 'path': 'public_html/h'})
    me = 'PWN%d' % pwd.getpwnam(a).pw_uid
    for f in ('x.php', 'x.dat'):   # .dat is not covered by the vhost's own PHP handler: the real bypass attempt
        put(a, 'public_html/h/' + f, '<?php echo "PWN" . posix_getuid();')
    for who, sock in (('neighbour', '/run/ow-box-%s/php8.3.sock' % b), ('company', (glob.glob('/run/php/php*-fpm-%s.sock' % e.OA) or ['/run/php/php8.3-fpm.sock'])[0]), ('panel', '/run/php/php8.3-fpm-onwebs-panel.sock')):
        put(a, 'public_html/h/.htaccess', 'SetHandler "proxy:unix:%s|fcgi://localhost"\n' % sock)
        r1, r2 = web(DOM[a], '/h/x.php'), web(DOM[a], '/h/x.dat')
        check('cannot borrow PHP of: ' + who, r1[1] in ('', me) and r2[0] in ('403', '404', '500', '503') and 'PWN' not in r2[1], (r1, r2))
    print('== isolation: network')
    put(a, 'public_html/n.php', '''<?php $o=[]; foreach ([%d,3001,3002,3003,8080,8787,10000,22,25,3306,443] as $p) { $s=@fsockopen("127.0.0.1",$p,$e,$m,2); $o[$p]=(bool)$s; }
$o["dns"]=gethostbyname("example.com"); $s=@fsockopen("gmail-smtp-in.l.google.com",25,$e,$m,4); $o["smtp25"]=(bool)$s; echo json_encode($o);''' % port2)
    c, body = web(DOM[a], '/n.php'); o = json.loads(body)
    check('neighbour, company apps, Apache, mail API, Webmin, SSH, port 25 refused', not any(o[k] for k in (str(port2), '3001', '3002', '3003', '8080', '8787', '10000', '22', '25', 'smtp25')), o)
    check('MariaDB, https and DNS work', o['3306'] and o['443'] and o['dns'][0].isdigit(), o)
    print('== shell inside')
    rc, out = ow('run', a, '--', 'bash', '-c', 'id -un; ls /home; ps -e | wc -l; sudo -n id 2>&1; touch /etc/x 2>&1; unshare -Ur id 2>&1; ls /var/lib/volumes 2>&1; node -v; php8.3 -r "echo PHP_VERSION;"')
    check('shell is confined', out.startswith(a + '\n' + a + '\n') and 'uid=0' not in out and 'v20' in out and '8.3' in out, out)
    print('== database')
    rc, out = ow('db', a, 'shop'); pw = out.split('password: ')[1].split()[0] if 'password: ' in out else ''
    check('db created from the command line', rc == 0 and pw, out.replace(pw, '***') if pw else out)
    q = 'MYSQL_PWD=%s mariadb -h127.0.0.1 -u%s_shop -N -e ' % (pw, a)
    rc, out = ow('run', a, '--', 'bash', '-c', q + '"show databases; create table %s_shop.t(a int); insert into %s_shop.t values(7); select a from %s_shop.t"' % (a, a, a))
    check('box db user sees only its own db', rc == 0 and set(out.split()) <= {'information_schema', a + '_shop', '7'}, out)
    open('/tmp/zz.sql', 'w').write('CREATE TABLE imp(a int);\nINSERT INTO imp VALUES(5);\n')
    rc, out = ow('import', a, a + '_shop', '/tmp/zz.sql'); check('sql import', rc == 0, out)
    # the data must really arrive: from the first byte, for small, large and .gz files
    import gzip
    big = 'CREATE TABLE big(i int, s char(200));\n' + ''.join("INSERT INTO big VALUES(%d,'%s');\n" % (i, 'x' * 200) for i in range(500))
    for f, data, tab, want in (('/tmp/zz1.sql', b'CREATE TABLE sm(i int);\nINSERT INTO sm VALUES(7);\n', 'sm', '1\t7'),
                               ('/tmp/zz2.sql', big.encode(), 'big', '500\t0'),
                               ('/tmp/zz3.sql.gz', gzip.compress(big.replace('big', 'bigz').encode()), 'bigz', '500\t0')):
        open(f, 'wb').write(data); rc, out = ow('import', a, a + '_shop', f); os.unlink(f)
        got = subprocess.run(['mariadb', '-N', '-e', 'SELECT COUNT(*), MIN(i) FROM `%s_shop`.%s' % (a, tab)], capture_output=True, text=True).stdout.strip()
        check('sql import keeps every row: ' + tab, rc == 0 and got == want, (rc, out, got))
    open('/tmp/zz4.sql.gz', 'wb').write(gzip.compress(big.replace('big', 'cut').encode())[:-4]); rc, out = ow('import', a, a + '_shop', '/tmp/zz4.sql.gz'); os.unlink('/tmp/zz4.sql.gz')
    check('broken .gz is reported', rc != 0 and 'broken .gz' in out, out)
    if os.path.exists('/tmp/zzpwn'):
        os.unlink('/tmp/zzpwn')
    open('/tmp/zz.sql', 'w').write('SELECT 1;\n\\! id > /tmp/zzpwn\n')
    rc, out = ow('import', a, a + '_shop', '/tmp/zz.sql'); os.unlink('/tmp/zz.sql')
    check('sql file cannot run shell commands', not os.path.exists('/tmp/zzpwn'), out)
    print('== quota')
    H('box.db_lock', {'user': a, 'on': True})
    s = subprocess.run(['/usr/local/sbin/onwebs-panelctl', 'box.db_lock', json.dumps({'user': a, 'on': True})], capture_output=True, text=True).stdout
    rc, out = ow('run', a, '--', 'bash', '-c', q + '"insert into %s_shop.t values(8)"' % a); check('full container: db writes refused', rc != 0 and 'denied' in out, (s, out))
    rc, out = ow('run', a, '--', 'bash', '-c', q + '"select a from %s_shop.t; delete from %s_shop.t"' % (a, a)); check('full container: read and delete still work', rc == 0, out)
    subprocess.run(['/usr/local/sbin/onwebs-panelctl', 'box.db_lock', json.dumps({'user': a, 'on': False})], capture_output=True)
    rc, out = ow('run', a, '--', 'bash', '-c', q + '"insert into %s_shop.t values(9)"' % a); check('unlocked again', rc == 0, out)
    rc, out = ow('run', a, '--', 'bash', '-c', 'head -c 1300M /dev/zero > ~/fill'); check('disk cap: write stops at the cap', rc != 0 and 'No space' in out, out)
    check('neighbour not affected by a full disk', web(DOM[b])[0] == '200')
    ow('run', a, '--', 'rm', '-f', '/home/%s/fill' % a)
    print('== memory / processes')
    rc, out = ow('run', a, '--', 'node', '-e', 'const a=[];for(;;)a.push(Buffer.alloc(2e7,1))'); check('memory hog is killed inside its box', rc != 0, out[-200:])
    rc, out = ow('run', a, '--', 'bash', '-c', 'for i in $(seq 1 600); do sleep 5 & done; wait', t=120); check('process flood is capped', 'Resource temporarily unavailable' in out or rc != 0, out[-200:])
    until(lambda: web(DOM[a], '/i.php')[0] == '200')
    check('both boxes still up', web(DOM[a], '/i.php')[0] == '200' and web(DOM[b])[0] == '200', (web(DOM[a], '/i.php'), web(DOM[b])))


def deploy(b):
    a = b
    os.makedirs('/tmp/zzsite/sub', exist_ok=True); open('/tmp/zzsite/index.html', 'w').write('DEPLOYED'); open('/tmp/zzsite/sub/a.txt', 'w').write('x')
    rc, out = ow('put', b, '/tmp/zzsite', 'public_html', '--delete'); subprocess.run(['rm', '-r', '/tmp/zzsite'])
    check('ow-box put', web(DOM[b])[1] == 'DEPLOYED' and web(DOM[b], '/sub/a.txt')[0] == '200', out)
    rc, out = ow('domain', b, 'shop.' + DOM[b]); check('add domain', rc == 0 and web('shop.' + DOM[b])[1] == 'DEPLOYED', (out, web('shop.' + DOM[b])))
    put(a, 'public_html/i.php', '<?php echo "PHP=", PHP_VERSION;'); r = H('php.set', {'user': a, 'domain': DOM[a], 'php': '7.4'}); until(lambda: 'PHP=7.4' in web(DOM[a], '/i.php')[1]); c, body = web(DOM[a], '/i.php'); check('php 7.4', 'PHP=7.4' in body, (r, c, body))
    rc, out = ow('node', a, 'app.' + DOM[a], 'app', 'app.js'); until(lambda: web('app.' + DOM[a])[0] == '200'); c, body = web('app.' + DOM[a]); check('node app', c == '200' and 'Node' in body, (out, c, body[:200]))
    r = H('app.get', {'user': a, 'domain': 'app.' + DOM[a]}); check('node app log readable', r['ok'], r)
    print('== domain trash / restore / suspend')
    sd = 'shop.' + DOM[b]
    r = H('domain.trash', {'user': b, 'domain': sd}); check('trash', r['ok'] and web(sd)[1] != 'DEPLOYED', r)
    r = H('domain.restore', {'user': b, 'domain': sd}); until(lambda: web(sd)[1] == 'DEPLOYED', 5); check('restore', r['ok'] and web(sd)[1] == 'DEPLOYED', (r, web(sd)[0]))


def finish(a, b, live):
    rr = {}
    def cron_done():
        rr.update(H('fs.read', {'user': b, 'path': 'cron.txt'})); return rr['ok']
    until(cron_done, 75)
    check('cron ran inside the sandbox', rr['ok'] and base64.b64decode(rr['data']['content']).decode().split() == [b, b], rr)
    put(a, 'public_html/i.php', '<?php echo "ok";')
    r = H('acct.suspend', {'user': a}); check('suspend', r['ok'] and web(DOM[a])[0] == '503' and web(DOM[b])[0] == '200', (r, web(DOM[a])[0]))
    check('suspended: nothing runs', subprocess.run(['pgrep', '-u', a], capture_output=True).returncode != 0)
    r = H('acct.unsuspend', {'user': a}); until(lambda: web(DOM[a], '/i.php')[0] == '200'); check('unsuspend', r['ok'] and web(DOM[a], '/i.php')[0] == '200', (r, web(DOM[a], '/i.php')))
    r = H('box.restart', {'user': a}); check('restart', r['ok'] and all(x == 'active' for x in r['data'].values()), r)
    print(ow('list')[1])
    check('live sites unchanged', dict(zip(live, concurrent.futures.ThreadPoolExecutor(8).map(e.site_ok, live))) == live, live)


try:
    cleanup() if any(H('acct.get', {'user': b}).get('ok') for b in B) else None
    main()
finally:
    cleanup()
    left = [x for x in subprocess.run('ls /etc/systemd/system /etc/cron.d /etc/logrotate.d /etc/nginx/sites-enabled /etc/onwebs-box /home; mount', shell=True, capture_output=True, text=True).stdout.splitlines() if 'zzbox' in x]
    check('no leftovers', not left, left)
    print('\nPASSED %d, FAILED %d' % (len(e.OK), len(e.FAIL)), e.FAIL)
sys.exit(1 if e.FAIL else 0)

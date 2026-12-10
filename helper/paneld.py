#!/usr/bin/python3 -I
# onwebs-paneld — narrow, audited root helper for the OnWebs hosting panel (ویرا وب آریا).
# Listens on a systemd-provided unix socket. Only the panel's uid (and root, for CLI tests) may connect.
# One JSON request per connection: {"op": "...", "args": {...}, "actor": "..."} -> {"ok": true, "data": ...} | {"ok": false, "error": "..."}
# Every op is in OPS (allowlist); every argument is validated; every call is written to the audit log (secrets redacted).
import base64, datetime, fcntl, grp, hashlib, json, os, pwd, re, secrets, shutil, socket, stat, struct, subprocess, sys, tarfile, threading, time, zipfile

ETC = '/etc/onwebs-panel'
REG = ETC + '/accounts.json'
CONF = ETC + '/panel.json'
STATE = '/var/lib/onwebs-panel'
XFER = STATE + '/xfer'
AUDIT = '/var/log/onwebs-panel/audit.log'
ROLLBACK = '/root/rollback/panel'
VOLDIR = '/var/lib/volumes'
BACKUPS = '/var/backups/onwebs'
SUSP_DIR = ETC + '/suspended'
PANEL_USER = 'onwebs-panel'
PHP_VERSIONS = ('8.3', '7.4')
MAX_REQ = 4 * 1024 * 1024
MAX_EDIT = 2 * 1024 * 1024
MAX_DL = 2 * 1024 * 1024 * 1024
DISK_RESERVE_GB = 5
SECRET_KEYS = {'password', 'content', 'secret'}

RE_USER = re.compile(r'^[a-z][a-z0-9]{2,15}$')
RE_DOMAIN = re.compile(r'^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$')
RE_DBSUFFIX = re.compile(r'^[a-z0-9]{1,32}$')
RE_DBNAME = re.compile(r'^[a-z0-9_]{1,64}$')
RE_PASS = re.compile(r'^[A-Za-z0-9!@#%^*()_+=.,:~-]{10,64}$')
RE_XFER = re.compile(r'^[a-f0-9]{32}(\.[a-z0-9.]{1,12})?$')
RE_DOCROOT = re.compile(r'^[A-Za-z0-9._-]{1,64}(/[A-Za-z0-9._-]{1,64}){0,3}$')
RE_UNIT = re.compile(r'^[A-Za-z0-9@._-]{1,80}$')
RE_IP = re.compile(r'^[0-9a-fA-F:.]{3,45}$')
RE_LABEL = re.compile(r'^[^\x00-\x1f<>"\'`\\]{1,60}$')
RE_DATE = re.compile(r'^20\d\d-\d\d-\d\d$')
CRON_FIELD = re.compile(r'^[0-9*/,\-]{1,40}$')
CRON_AT = {'@reboot', '@yearly', '@annually', '@monthly', '@weekly', '@daily', '@midnight', '@hourly'}
CORE_UNITS = ['nginx', 'apache2', 'php8.3-fpm', 'php7.4-fpm', 'mariadb', 'postfix', 'dovecot', 'opendkim', 'fail2ban', 'cron']
LOCK = threading.Lock()


class Bad(Exception):
    pass


# ---------- small utilities ----------
def now():
    return datetime.datetime.now().strftime('%F %T')


def audit(actor, op, args, ok, err=''):
    red = {k: ('***' if k in SECRET_KEYS else (v if len(str(v)) < 300 else str(v)[:300] + '…')) for k, v in (args or {}).items()}
    line = json.dumps({'t': now(), 'actor': actor, 'op': op, 'args': red, 'ok': ok, 'err': err[:300]}, ensure_ascii=False)
    with open(AUDIT, 'a', encoding='utf-8') as f:
        f.write(line + '\n')


def run(cmd, input=None, check=True, timeout=600, env=None):
    p = subprocess.run(cmd, input=input, capture_output=True, timeout=timeout, env=env)
    if check and p.returncode != 0:
        msg = (p.stderr or p.stdout or b'').decode('utf-8', 'replace').strip().splitlines()
        raise Bad('command failed: %s: %s' % (os.path.basename(cmd[0]), (msg[-1] if msg else 'exit %d' % p.returncode)[:300]))
    return p


def backup_cfg(path):
    """Copy a config file to /root/rollback/panel/<date>/<path> before editing it."""
    if not os.path.exists(path):
        return
    d = os.path.join(ROLLBACK, datetime.datetime.now().strftime('%F_%H%M%S'))
    dst = d + path
    os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
    shutil.copy2(path, dst)


def write_cfg(path, text, mode=0o644):
    backup_cfg(path)
    tmp = path + '.panel-tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def load_json(path, default):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def reg():
    return load_json(REG, {'accounts': {}})


def save_reg(r):
    write_cfg(REG, json.dumps(r, ensure_ascii=False, indent=1), 0o640)


def conf():
    return load_json(CONF, {})


def acct(args, key='user'):
    u = args.get(key)
    if not isinstance(u, str) or not RE_USER.match(u):
        raise Bad('invalid account')
    a = reg()['accounts'].get(u)
    if not a:
        raise Bad('unknown account')
    return u, a


def s(args, key, rx=None, maxlen=4096, optional=False):
    v = args.get(key)
    if v is None and optional:
        return None
    if not isinstance(v, str) or len(v) > maxlen or '\x00' in v:
        raise Bad('invalid ' + key)
    if rx and not rx.match(v):
        raise Bad('invalid ' + key)
    return v


def i(args, key, lo, hi):
    v = args.get(key)
    if isinstance(v, str) and v.isdigit():
        v = int(v)
    if not isinstance(v, int) or isinstance(v, bool) or v < lo or v > hi:
        raise Bad('invalid ' + key)
    return v


def domain_of(a, d):
    for x in a['domains']:
        if x['name'] == d:
            return x
    raise Bad('domain not in this account')


def all_server_names():
    names = set()
    for f in os.listdir('/etc/nginx/sites-enabled'):
        try:
            txt = open(os.path.join('/etc/nginx/sites-enabled', f), encoding='utf-8', errors='replace').read()
        except OSError:
            continue
        for m in re.finditer(r'server_name\s+([^;]+);', txt):
            names.update(m.group(1).split())
    return names


def xfer_path(name):
    if not isinstance(name, str) or not RE_XFER.match(name):
        raise Bad('invalid transfer id')
    return os.path.join(XFER, name)


def new_xfer(ext=''):
    name = secrets.token_hex(16) + ext
    path = os.path.join(XFER, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    pu = pwd.getpwnam(PANEL_USER)
    os.fchown(fd, pu.pw_uid, pu.pw_gid)
    return name, path, fd


def clean_xfer():
    cut = time.time() - 6 * 3600
    for f in os.listdir(XFER):
        p = os.path.join(XFER, f)
        try:
            if os.lstat(p).st_mtime < cut:
                os.unlink(p)
        except OSError:
            pass


# ---------- running code as the site user (file manager, cron-safe ops) ----------
def as_user(user, fn, *a, extra_fds=()):
    """Fork, drop to the site user's uid/gid inside its home, run fn, return its JSON-able result."""
    pw = pwd.getpwnam(user)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 0
        try:
            os.close(r)
            os.setgroups([])
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
            os.umask(0o022)
            os.chdir(pw.pw_dir)
            out = {'ok': True, 'data': fn(pw.pw_dir, *a)}
        except Bad as e:
            out = {'ok': False, 'error': str(e)}
        except PermissionError:
            out = {'ok': False, 'error': 'permission denied'}
        except FileNotFoundError:
            out = {'ok': False, 'error': 'not found'}
        except FileExistsError:
            out = {'ok': False, 'error': 'already exists'}
        except Exception as e:  # noqa
            out = {'ok': False, 'error': type(e).__name__ + ': ' + str(e)[:200]}
        try:
            data = json.dumps(out).encode()
            while data:
                n = os.write(w, data)
                data = data[n:]
        except Exception:
            code = 1
        os._exit(code)
    os.close(w)
    for fd in extra_fds:
        try:
            os.close(fd)
        except OSError:
            pass
    chunks = []
    while True:
        b = os.read(r, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(r)
    os.waitpid(pid, 0)
    res = json.loads(b''.join(chunks) or b'{"ok":false,"error":"worker died"}')
    if not res['ok']:
        raise Bad(res['error'])
    return res['data']


def confine(home, rel, follow=True):
    """Resolve rel inside home. follow=False keeps the last component unresolved (for delete/rename of links)."""
    if not isinstance(rel, str) or '\x00' in rel or len(rel) > 1024:
        raise Bad('invalid path')
    rel = rel.strip().lstrip('/')
    parts = [p for p in rel.split('/') if p not in ('', '.')]
    if any(p == '..' for p in parts):
        raise Bad('invalid path')
    home = os.path.realpath(home)
    if follow or not parts:
        p = os.path.realpath(os.path.join(home, *parts))
    else:
        p = os.path.join(os.path.realpath(os.path.join(home, *parts[:-1])), parts[-1])
    if p != home and not p.startswith(home + '/'):
        raise Bad('path outside home')
    return p


def _fs_list(home, rel):
    d = confine(home, rel)
    out = []
    with os.scandir(d) as it:
        for e in it:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            t = 'link' if stat.S_ISLNK(st.st_mode) else 'dir' if stat.S_ISDIR(st.st_mode) else 'file'
            out.append({'name': e.name, 'type': t, 'size': st.st_size, 'mtime': int(st.st_mtime), 'mode': oct(st.st_mode & 0o7777)[2:]})
    out.sort(key=lambda x: (x['type'] != 'dir', x['name'].lower()))
    rp = os.path.realpath(home)
    return {'path': '' if d == rp else os.path.relpath(d, rp), 'entries': out[:5000], 'truncated': len(out) > 5000}


def _fs_read(home, rel):
    p = confine(home, rel)
    st = os.stat(p)
    if not stat.S_ISREG(st.st_mode):
        raise Bad('not a file')
    if st.st_size > MAX_EDIT:
        raise Bad('file too large for the editor (max 2MB)')
    with open(p, 'rb') as f:
        return {'content': base64.b64encode(f.read()).decode(), 'size': st.st_size}


def _fs_write(home, rel, content):
    p = confine(home, rel)
    if os.path.isdir(p):
        raise Bad('is a directory')
    tmp = p + '.~panel'
    with open(tmp, 'wb') as f:
        f.write(content)
    if os.path.exists(p):
        os.chmod(tmp, stat.S_IMODE(os.stat(p).st_mode))
    os.replace(tmp, p)
    return {'size': len(content)}


def _fs_mkdir(home, rel):
    os.mkdir(confine(home, rel), 0o755)
    return True


def _fs_touch(home, rel):
    p = confine(home, rel)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    os.close(fd)
    return True


def _fs_rename(home, src, dst):
    a = confine(home, src, follow=False)
    b = confine(home, dst, follow=False)
    if a == os.path.realpath(home):
        raise Bad('cannot move home')
    if os.path.lexists(b):
        raise Bad('target exists')
    os.rename(a, b)
    return True


def _fs_copy(home, src, dst):
    a = confine(home, src, follow=False)
    b = confine(home, dst, follow=False)
    if os.path.lexists(b):
        raise Bad('target exists')
    if os.path.isdir(a) and not os.path.islink(a):
        shutil.copytree(a, b, symlinks=True)
    else:
        shutil.copy2(a, b, follow_symlinks=False)
    return True


def _fs_delete(home, rels):
    n = 0
    for rel in rels:
        p = confine(home, rel, follow=False)
        if p == os.path.realpath(home):
            raise Bad('cannot delete home')
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.unlink(p)
        n += 1
    return n


def _fs_chmod(home, rel, mode):
    p = confine(home, rel)
    os.chmod(p, mode)
    return True


def _safe_members(names, dest):
    for n in names:
        t = os.path.realpath(os.path.join(dest, n))
        if t != dest and not t.startswith(dest + '/'):
            raise Bad('archive contains unsafe paths')


def _fs_extract(home, rel, dest_rel):
    p = confine(home, rel)
    dest = confine(home, dest_rel)
    if not os.path.isdir(dest):
        raise Bad('destination is not a folder')
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            _safe_members(z.namelist(), dest)
            for m in z.infolist():
                if (m.external_attr >> 16) & 0o170000 == 0o120000:
                    raise Bad('archive contains symlinks')
            z.extractall(dest)
            return len(z.namelist())
    if tarfile.is_tarfile(p):
        with tarfile.open(p) as t:
            ms = t.getmembers()
            _safe_members([m.name for m in ms], dest)
            for m in ms:
                if not (m.isfile() or m.isdir()):
                    raise Bad('archive contains links or devices')
            t.extractall(dest, filter='data')
            return len(ms)
    raise Bad('unsupported archive (zip, tar, tar.gz)')


def _fs_compress(home, rels, dest_rel):
    dest = confine(home, dest_rel, follow=False)
    if not dest.endswith('.zip') or os.path.lexists(dest):
        raise Bad('target must be a new .zip file')
    base = os.path.dirname(dest)
    n = 0
    with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as z:
        for rel in rels:
            p = confine(home, rel, follow=False)
            if os.path.isdir(p) and not os.path.islink(p):
                for root, dirs, files in os.walk(p):
                    for fn in files:
                        fp = os.path.join(root, fn)
                        if os.path.islink(fp) or fp == dest:
                            continue
                        z.write(fp, os.path.relpath(fp, base)); n += 1
            elif os.path.isfile(p) and not os.path.islink(p):
                z.write(p, os.path.relpath(p, base)); n += 1
    return n


def _fs_put(home, src_fd, dst_rel):
    p = confine(home, dst_rel, follow=False)
    if os.path.isdir(p):
        raise Bad('target is a folder')
    tmp = p + '.~upload'
    with os.fdopen(src_fd, 'rb') as src, open(tmp, 'wb') as dst:
        shutil.copyfileobj(src, dst, 1024 * 1024)
    os.replace(tmp, p)
    return os.path.getsize(p)


def _fs_get(home, rel, dst_fd):
    p = confine(home, rel)
    with os.fdopen(dst_fd, 'wb') as dst:
        if os.path.isdir(p):
            with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as z:
                total = 0
                for root, dirs, files in os.walk(p):
                    for fn in files:
                        fp = os.path.join(root, fn)
                        if os.path.islink(fp):
                            continue
                        total += os.path.getsize(fp)
                        if total > MAX_DL:
                            raise Bad('folder too large to download (max 2GB)')
                        z.write(fp, os.path.relpath(fp, os.path.dirname(p)))
            return {'name': os.path.basename(p) + '.zip'}
        if os.path.getsize(p) > MAX_DL:
            raise Bad('file too large (max 2GB)')
        with open(p, 'rb') as src:
            shutil.copyfileobj(src, dst, 1024 * 1024)
        return {'name': os.path.basename(p)}


def _cron_get(home):
    p = subprocess.run(['crontab', '-l'], capture_output=True)
    return p.stdout.decode('utf-8', 'replace') if p.returncode == 0 else ''


def _cron_set(home, text):
    p = subprocess.run(['crontab', '-'], input=text.encode(), capture_output=True)
    if p.returncode != 0:
        raise Bad('crontab rejected: ' + p.stderr.decode('utf-8', 'replace')[:200])
    return True


# ---------- ops: system ----------
def unit_state(u):
    p = run(['systemctl', 'is-active', u], check=False)
    return p.stdout.decode().strip() or 'unknown'


def op_sys_health(args, actor):
    units = list(CORE_UNITS)
    p = run(['systemctl', 'list-units', '--type=service', '--all', '--no-legend', '--plain', 'onwebs-node@*'], check=False)
    units += [l.split()[0].removesuffix('.service') for l in p.stdout.decode().splitlines() if l.strip()]
    for a in reg()['accounts'].values():
        for d in a['domains']:
            if d.get('unit') and d['unit'] not in units:
                units.append(d['unit'])
    out = [{'unit': u, 'state': unit_state(u)} for u in units]
    la = os.getloadavg()
    mem = {}
    for l in open('/proc/meminfo'):
        k, v = l.split(':', 1)
        mem[k] = int(v.split()[0]) * 1024
    st = os.statvfs('/')
    up = float(open('/proc/uptime').read().split()[0])
    return {'units': out, 'load': la, 'cpus': os.cpu_count(), 'mem_total': mem['MemTotal'], 'mem_avail': mem['MemAvailable'],
            'swap_total': mem['SwapTotal'], 'swap_free': mem['SwapFree'],
            'disk_total': st.f_blocks * st.f_frsize, 'disk_free': st.f_bavail * st.f_frsize, 'uptime': int(up),
            'kernel': os.uname().release, 'hostname': os.uname().nodename}


def op_svc_restart(args, actor):
    u = s(args, 'unit', RE_UNIT)
    allowed = set(CORE_UNITS) | {x['unit'] for x in op_sys_health({}, actor)['units']}
    if u not in allowed:
        raise Bad('unit not allowed')
    if u in ('nginx', 'apache2'):
        run(['nginx', '-t'] if u == 'nginx' else ['apache2ctl', 'configtest'])
        run(['systemctl', 'reload', u])
    else:
        run(['systemctl', 'restart', u])
    return unit_state(u)


DU_CACHE = {}


def du_bg(user, path):
    def work():
        p = run(['du', '-sxb', path], check=False, timeout=900)
        try:
            DU_CACHE[user] = (time.time(), int(p.stdout.split()[0]))
        except Exception:
            pass
    c = DU_CACHE.get(user)
    if not c or time.time() - c[0] > 3600:
        DU_CACHE.setdefault(user, (0, None))
        DU_CACHE[user] = (time.time(), DU_CACHE[user][1])
        threading.Thread(target=work, daemon=True).start()
    return DU_CACHE.get(user, (0, None))[1]


def php_socket(domain):
    f = '/etc/apache2/sites-available/%s.conf' % domain
    try:
        m = re.search(r'proxy:unix:(/run/php/php(\d\.\d)-fpm-[a-z0-9-]+\.sock)', open(f).read())
        return (m.group(1), m.group(2)) if m else (None, None)
    except OSError:
        return (None, None)


def cert_info(domain):
    f = '/etc/letsencrypt/live/%s/cert.pem' % domain
    if not os.path.exists(f):
        return None
    p = run(['openssl', 'x509', '-noout', '-enddate', '-in', f], check=False)
    m = re.search(r'notAfter=(.+)', p.stdout.decode())
    if not m:
        return None
    exp = datetime.datetime.strptime(m.group(1).strip(), '%b %d %H:%M:%S %Y %Z')
    return {'expires': exp.strftime('%F'), 'days': (exp - datetime.datetime.utcnow()).days}


def acct_view(u, a):
    v = dict(a)
    home = '/home/' + u
    if a.get('volume') and os.path.ismount(home):
        st = os.statvfs(home)
        v['disk_total'] = st.f_blocks * st.f_frsize
        v['disk_used'] = (st.f_blocks - st.f_bfree) * st.f_frsize
    else:
        v['disk_total'] = None
        v['disk_used'] = du_bg(u, home)
    doms = []
    for d in a['domains']:
        x = dict(d)
        if d.get('type') == 'php':
            x['php'] = php_socket(d['name'])[1]
        if d.get('unit'):
            x['unit_state'] = unit_state(d['unit'])
        x['ssl'] = cert_info(d['name'])
        doms.append(x)
    v['domains'] = doms
    return v


def op_acct_list(args, actor):
    return {u: acct_view(u, a) for u, a in sorted(reg()['accounts'].items())}


def op_acct_get(args, actor):
    u, a = acct(args)
    return acct_view(u, a)


# ---------- ops: account provisioning ----------
POOL_TMPL = """; {user} — OnWebs panel pool (PHP {ver})
[{name}]
user = {user}
group = {user}
listen = /run/php/php{ver}-fpm-{name}.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 12
pm.process_idle_timeout = 20s
pm.max_requests = 500
request_terminate_timeout = 300
php_admin_value[error_log] = /home/{user}/logs/php.error.log
php_admin_flag[log_errors] = on
php_admin_value[upload_max_filesize] = 64M
php_admin_value[post_max_size] = 64M
php_admin_value[memory_limit] = 256M
php_admin_value[max_execution_time] = 120
php_admin_value[date.timezone] = Asia/Tehran
php_admin_value[session.save_path] = /home/{user}/tmp/php-sessions
php_admin_value[upload_tmp_dir] = /home/{user}/tmp
php_admin_value[sys_temp_dir] = /home/{user}/tmp
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,show_source
php_admin_value[expose_php] = Off
"""

APACHE_TMPL = """# {domain} — OnWebs panel ({user})
<VirtualHost 127.0.0.1:8080>
    ServerName {domain}
    ServerAlias www.{domain}
    DocumentRoot /home/{user}/{docroot}
    DirectoryIndex index.php index.html
    <Directory /home/{user}>
        AllowOverride All
        Require all granted
    </Directory>
    <FilesMatch "\\.php$">
        <If "-f %{{REQUEST_FILENAME}}">
            SetHandler "proxy:unix:{sock}|fcgi://localhost"
        </If>
    </FilesMatch>
    ErrorLog ${{APACHE_LOG_DIR}}/{domain}.error.log
    CustomLog ${{APACHE_LOG_DIR}}/{domain}.access.log onwebs
</VirtualHost>
"""

NGINX_TMPL = """# {slug} — OnWebs panel ({user}). HTTP until SSL is issued from the panel; certbot then adds 443.
server {{
    listen 80;
    listen [::]:80;
    server_name {names};
    access_log /var/log/nginx/{slug}.access.log;
    error_log  /var/log/nginx/{slug}.error.log warn;
    client_max_body_size 128m;
    limit_conn onwebs_conn 80;
    location ^~ /.well-known/acme-challenge/ {{ root /var/www/letsencrypt; default_type text/plain; }}
    error_page 502 503 504 /__maintenance.html;
    location = /__maintenance.html {{ root /var/www/onwebs-maintenance; try_files /index.html =503; internal; add_header Retry-After 120 always; }}
    location / {{
        limit_req zone=onwebs_app burst=80 nodelay;
        proxy_pass http://127.0.0.1:8080;
        include snippets/onwebs-proxy.conf;
    }}
}}
"""

WELCOME = """<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{domain}</title><style>body{{font-family:system-ui,Tahoma,sans-serif;background:#f4f6fb;color:#1b2a4a;display:grid;place-items:center;min-height:100vh;margin:0}}
main{{text-align:center;padding:2rem}}h1{{color:#10377a;font-size:1.6rem}}p{{color:#5b6b88}}</style></head>
<body><main><h1>{domain}</h1><p>این سایت به‌زودی راه‌اندازی می‌شود.</p></main></body></html>
"""


def find_pool(user, ver):
    d = '/etc/php/%s/fpm/pool.d' % ver
    if not os.path.isdir(d):
        return None
    for f in sorted(os.listdir(d)):
        if not f.endswith('.conf'):
            continue
        txt = open(os.path.join(d, f)).read()
        if re.search(r'^user\s*=\s*%s\s*$' % re.escape(user), txt, re.M):
            m = re.search(r'^listen\s*=\s*(\S+)', txt, re.M)
            if m:
                return m.group(1)
    return None


def ensure_pool(user, ver):
    sock = find_pool(user, ver)
    if sock:
        return sock, False
    if not os.path.isdir('/etc/php/%s/fpm/pool.d' % ver):
        raise Bad('PHP %s is not installed' % ver)
    path = '/etc/php/%s/fpm/pool.d/%s.conf' % (ver, user)
    write_cfg(path, POOL_TMPL.format(user=user, name=user, ver=ver))
    return '/run/php/php%s-fpm-%s.sock' % (ver, user), True


def reload_fpm(ver):
    """Validate now; reload a moment later in the background so the panel's own PHP worker (same php-fpm master)
    can finish sending its response. php-fpm's process_control_timeout makes the reload graceful for all sites."""
    run(['php-fpm%s' % ver, '-t'])
    threading.Timer(1.5, lambda: run(['systemctl', 'reload', 'php%s-fpm' % ver], check=False)).start()


def reload_web(nginx=True, apache=True):
    if apache:
        run(['apache2ctl', 'configtest'])
        run(['systemctl', 'reload', 'apache2'])
    if nginx:
        run(['nginx', '-t'])
        run(['systemctl', 'reload', 'nginx'])


def write_apache(user, domain, docroot, sock):
    path = '/etc/apache2/sites-available/%s.conf' % domain
    write_cfg(path, APACHE_TMPL.format(domain=domain, user=user, docroot=docroot, sock=sock))
    run(['a2ensite', '-q', domain])


def nginx_names(a):
    out = []
    for d in a['domains']:
        out += [d['name'], 'www.' + d['name']]
    return ' '.join(out)


def check_new_domain(d):
    if d in all_server_names() or ('www.' + d) in all_server_names():
        raise Bad('domain already served on this server')
    for a in reg()['accounts'].values():
        if any(x['name'] == d for x in a['domains']):
            raise Bad('domain already belongs to an account')


def free_gb(path='/var/lib'):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize / 1024 ** 3


def op_acct_create(args, actor):
    u = s(args, 'user', RE_USER)
    label = s(args, 'label', RE_LABEL)
    d = s(args, 'domain', RE_DOMAIN)
    gb = i(args, 'quota_gb', 1, 200)
    ver = s(args, 'php', None)
    if ver not in PHP_VERSIONS:
        raise Bad('invalid php')
    if u in reg()['accounts']:
        raise Bad('account exists')
    try:
        pwd.getpwnam(u)
        raise Bad('system user exists')
    except KeyError:
        pass
    try:
        grp.getgrnam(u)
        raise Bad('system group exists')
    except KeyError:
        pass
    if os.path.exists('/home/' + u):
        raise Bad('/home/%s exists' % u)
    check_new_domain(d)
    if free_gb() - gb < DISK_RESERVE_GB:
        raise Bad('not enough free disk on the server')
    img = '%s/%s.img' % (VOLDIR, u)
    if os.path.exists(img):
        raise Bad('volume exists')
    home = '/home/' + u
    done = []
    try:
        os.makedirs(VOLDIR, exist_ok=True)
        run(['fallocate', '-l', '%dG' % gb, img]); done.append('img')
        os.chmod(img, 0o600)
        run(['mkfs.ext4', '-q', '-m', '0', '-L', u[:16], img])
        backup_cfg('/etc/fstab')
        with open('/etc/fstab', 'a') as f:
            f.write('%s %s ext4 loop,nodev,nosuid,noatime 0 2\n' % (img, home))
        done.append('fstab')
        os.makedirs(home)
        run(['systemctl', 'daemon-reload'], check=False)
        run(['mount', home]); done.append('mount')
        run(['groupadd', u])
        run(['useradd', '-g', u, '-d', home, '-M', '-s', '/usr/sbin/nologin', u]); done.append('user')
        for sub in ('public_html', 'logs', 'tmp/php-sessions'):
            os.makedirs(os.path.join(home, sub), exist_ok=True)
        shutil.rmtree(os.path.join(home, 'lost+found'), ignore_errors=True)
        with open(os.path.join(home, 'public_html/index.html'), 'w', encoding='utf-8') as f:
            f.write(WELCOME.format(domain=d))
        run(['chown', '-R', '%s:%s' % (u, u), home])
        os.chmod(home, 0o750); os.chmod(home + '/tmp', 0o700)
        run(['usermod', '-aG', u, 'www-data'])
        sock, _ = ensure_pool(u, ver); done.append('pool')
        write_apache(u, d, 'public_html', sock); done.append('apache')
        a = {'label': label, 'volume': img, 'system': False, 'suspended': False, 'created': now(),
             'nginx': ['site-' + u], 'db_prefix': u + '_', 'mail_domains': [d],
             'domains': [{'name': d, 'type': 'php', 'docroot': 'public_html'}]}
        write_cfg('/etc/nginx/sites-available/site-' + u, NGINX_TMPL.format(slug=u, user=u, names=nginx_names(a)))
        os.symlink('/etc/nginx/sites-available/site-' + u, '/etc/nginx/sites-enabled/site-' + u); done.append('nginx')
        reload_fpm(ver)
        reload_web()
        r = reg(); r['accounts'][u] = a; save_reg(r)
        return acct_view(u, a)
    except Exception:
        # best-effort rollback of a half-made account
        for step in reversed(done):
            try:
                if step == 'nginx':
                    os.unlink('/etc/nginx/sites-enabled/site-' + u)
                elif step == 'apache':
                    run(['a2dissite', '-q', d], check=False)
                elif step == 'pool':
                    p = '/etc/php/%s/fpm/pool.d/%s.conf' % (ver, u)
                    if os.path.exists(p):
                        os.unlink(p)
                elif step == 'user':
                    run(['userdel', u], check=False); run(['groupdel', u], check=False)
                elif step == 'mount':
                    run(['umount', home], check=False)
                elif step == 'fstab':
                    lines = [l for l in open('/etc/fstab') if not l.startswith(img + ' ')]
                    open('/etc/fstab', 'w').writelines(lines)
                elif step == 'img':
                    os.unlink(img)
            except Exception:
                pass
        try:
            os.rmdir(home)
        except OSError:
            pass
        run(['systemctl', 'reload', 'nginx'], check=False)
        run(['systemctl', 'reload', 'apache2'], check=False)
        raise


def op_domain_add(args, actor):
    u, a = acct(args)
    if a.get('system'):
        raise Bad('system account: edit by hand')
    d = s(args, 'domain', RE_DOMAIN)
    docroot = s(args, 'docroot', RE_DOCROOT)
    if '..' in docroot.split('/'):
        raise Bad('invalid docroot')
    ver = s(args, 'php', None)
    if ver not in PHP_VERSIONS:
        raise Bad('invalid php')
    check_new_domain(d)
    if len(a['nginx']) != 1:
        raise Bad('account has several nginx files: edit by hand')
    def mk(home, rel):
        p = confine(home, rel)
        os.makedirs(p, exist_ok=True)
        idx = os.path.join(p, 'index.html')
        if not os.listdir(p):
            with open(idx, 'w', encoding='utf-8') as f:
                f.write(WELCOME.format(domain=d))
        return True
    as_user(u, mk, docroot)
    sock, newpool = ensure_pool(u, ver)
    if newpool:
        reload_fpm(ver)
    write_apache(u, d, docroot, sock)
    a['domains'].append({'name': d, 'type': 'php', 'docroot': docroot})
    a.setdefault('mail_domains', []).append(d)
    nf = '/etc/nginx/sites-available/' + a['nginx'][0]
    txt = open(nf).read()
    txt2 = re.sub(r'server_name\s+[^;]+;', 'server_name ' + nginx_names(a) + ';', txt)
    write_cfg(nf, txt2)
    try:
        reload_web()
    except Bad:
        write_cfg(nf, txt)
        run(['a2dissite', '-q', d], check=False)
        reload_web()
        raise
    r = reg(); r['accounts'][u] = a; save_reg(r)
    return True


def op_acct_resize(args, actor):
    u, a = acct(args)
    if not a.get('volume'):
        raise Bad('account has no volume')
    gb = i(args, 'quota_gb', 1, 500)
    img = a['volume']
    cur = os.path.getsize(img)
    new = gb * 1024 ** 3
    if new <= cur:
        raise Bad('can only grow a volume (shrinking risks data loss)')
    if free_gb() - (new - cur) / 1024 ** 3 < DISK_RESERVE_GB:
        raise Bad('not enough free disk on the server')
    p = run(['losetup', '-j', img])
    m = re.match(r'^(/dev/loop\d+):', p.stdout.decode())
    if not m:
        raise Bad('volume not attached')
    dev = m.group(1)
    run(['truncate', '-s', str(new), img])
    run(['losetup', '-c', dev])
    run(['resize2fs', dev])
    return acct_view(u, a)


def op_php_set(args, actor):
    u, a = acct(args)
    d = s(args, 'domain', RE_DOMAIN)
    dd = domain_of(a, d)
    if dd.get('type') != 'php':
        raise Bad('not a PHP site')
    ver = s(args, 'php', None)
    if ver not in PHP_VERSIONS:
        raise Bad('invalid php')
    f = '/etc/apache2/sites-available/%s.conf' % d
    txt = open(f).read()
    sock, newpool = ensure_pool(u, ver)
    if newpool:
        reload_fpm(ver)
    txt2, n = re.subn(r'proxy:unix:/run/php/php\d\.\d-fpm-[a-z0-9-]+\.sock', 'proxy:unix:' + sock, txt)
    if n == 0:
        raise Bad('vhost has no PHP handler')
    write_cfg(f, txt2)
    try:
        reload_web(nginx=False)
    except Bad:
        write_cfg(f, txt)
        reload_web(nginx=False)
        raise
    return ver


SUSP_PAGE = '/var/www/onwebs-suspended'


def op_acct_suspend(args, actor):
    u, a = acct(args)
    if a.get('system'):
        raise Bad('system account cannot be suspended')
    if a.get('suspended'):
        return True
    os.makedirs(SUSP_DIR, mode=0o700, exist_ok=True)
    for nf in a['nginx']:
        src = '/etc/nginx/sites-available/' + nf
        txt = open(src).read()
        names = ' '.join(re.findall(r'server_name\s+([^;]+);', txt)[0].split())
        shutil.copy2(src, os.path.join(SUSP_DIR, nf))
        certs = ''
        m = re.search(r'ssl_certificate\s+(\S+);\s*\n\s*ssl_certificate_key\s+(\S+);', txt)
        if m:
            certs = '    listen 443 ssl;\n    listen [::]:443 ssl;\n    ssl_certificate %s;\n    ssl_certificate_key %s;\n' % (m.group(1), m.group(2))
        write_cfg(src, ('# SUSPENDED by OnWebs panel %s — original in %s/%s\nserver {\n    listen 80;\n    listen [::]:80;\n%s'
                        '    server_name %s;\n    root %s;\n    location ^~ /.well-known/acme-challenge/ { root /var/www/letsencrypt; }\n'
                        '    location = /index.html { internal; }\n    location / { return 503; }\n    error_page 503 /index.html;\n}\n') % (now(), SUSP_DIR, nf, certs, names, SUSP_PAGE))
    try:
        reload_web(apache=False)
    except Bad:
        for nf in a['nginx']:
            shutil.copy2(os.path.join(SUSP_DIR, nf), '/etc/nginx/sites-available/' + nf)
        reload_web(apache=False)
        raise
    for d in a['domains']:
        if d.get('unit'):
            run(['systemctl', 'stop', d['unit']], check=False)
    ct = '/var/spool/cron/crontabs/' + u
    if os.path.exists(ct):
        os.replace(ct, os.path.join(SUSP_DIR, 'crontab-' + u))
    run(['usermod', '-L', u], check=False)
    r = reg(); r['accounts'][u]['suspended'] = True; r['accounts'][u]['suspended_at'] = now(); save_reg(r)
    return True


def op_acct_unsuspend(args, actor):
    u, a = acct(args)
    if not a.get('suspended'):
        return True
    for nf in a['nginx']:
        saved = os.path.join(SUSP_DIR, nf)
        if os.path.exists(saved):
            write_cfg('/etc/nginx/sites-available/' + nf, open(saved).read())
    reload_web(apache=False)
    for nf in a['nginx']:
        try:
            os.unlink(os.path.join(SUSP_DIR, nf))
        except OSError:
            pass
    for d in a['domains']:
        if d.get('unit'):
            run(['systemctl', 'start', d['unit']], check=False)
    saved = os.path.join(SUSP_DIR, 'crontab-' + u)
    if os.path.exists(saved):
        os.replace(saved, '/var/spool/cron/crontabs/' + u)
    run(['usermod', '-U', u], check=False)
    r = reg(); r['accounts'][u]['suspended'] = False; r['accounts'][u].pop('suspended_at', None); save_reg(r)
    return True


def op_acct_delete(args, actor):
    """Terminate an account. Web/PHP/cron/DB access is removed; the disk image is KEPT in /var/lib/volumes/deleted/."""
    u, a = acct(args)
    if a.get('system'):
        raise Bad('system account cannot be deleted')
    if args.get('confirm') != u:
        raise Bad('confirmation does not match')
    home = '/home/' + u
    for nf in a['nginx']:
        for p in ('/etc/nginx/sites-enabled/' + nf, '/etc/nginx/sites-available/' + nf, os.path.join(SUSP_DIR, nf)):
            if os.path.exists(p) or os.path.islink(p):
                backup_cfg(p) if not os.path.islink(p) else None
                os.unlink(p)
    for d in a['domains']:
        if d.get('type') == 'php':
            run(['a2dissite', '-q', d['name']], check=False)
            p = '/etc/apache2/sites-available/%s.conf' % d['name']
            if os.path.exists(p):
                backup_cfg(p); os.unlink(p)
        if d.get('unit'):
            run(['systemctl', 'disable', '--now', d['unit']], check=False)
    for ver in PHP_VERSIONS:
        pd = '/etc/php/%s/fpm/pool.d' % ver
        if not os.path.isdir(pd):
            continue
        for f in os.listdir(pd):
            p = os.path.join(pd, f)
            if f.endswith('.conf') and re.search(r'^user\s*=\s*%s\s*$' % re.escape(u), open(p).read(), re.M):
                backup_cfg(p); os.unlink(p)
                reload_fpm(ver)
    reload_web()
    for ct in ('/var/spool/cron/crontabs/' + u, os.path.join(SUSP_DIR, 'crontab-' + u)):
        if os.path.exists(ct):
            os.unlink(ct)
    pre = a['db_prefix']
    os.makedirs(VOLDIR + '/deleted', mode=0o700, exist_ok=True)
    stamp = datetime.datetime.now().strftime('%Y%m%d%H%M%S')
    for dbn in mysql("SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE '%s';" % like_prefix(pre)).split():
        if RE_DBNAME.match(dbn) and dbn.startswith(pre):
            # keep a final dump next to the archived disk image, then drop
            run(['bash', '-c', 'set -o pipefail; mariadb-dump --single-transaction --routines --triggers "$1" | gzip > "$2"', '_', dbn,
                 '%s/deleted/%s-%s.sql.gz' % (VOLDIR, dbn, stamp)])
            mysql('DROP DATABASE `%s`;' % dbn)
    for l in mysql("SELECT user, host FROM mysql.user WHERE user LIKE '%s';" % like_prefix(pre)).splitlines():
        n, h = l.split('\t')
        if n.startswith(pre) and RE_DBNAME.match(n):
            mysql("DROP USER '%s'@'%s';" % (n, h))
    r = reg(); r['accounts'].pop(u, None); save_reg(r)
    vol = a.get('volume')

    def finish():
        # runs after the deferred php-fpm reload has stopped this user's pool workers
        time.sleep(6)
        run(['pkill', '-u', u], check=False)
        time.sleep(1)
        run(['pkill', '-9', '-u', u], check=False)
        with LOCK:
            try:
                finish_delete(u, home, vol)
            except Exception as e:  # noqa
                audit('paneld', 'acct.delete.finish', {'user': u}, False, str(e))
    threading.Thread(target=finish, daemon=True).start()
    return True


def finish_delete(u, home, vol):
    if vol:
        run(['umount', home], check=False)
        backup_cfg('/etc/fstab')
        lines = [l for l in open('/etc/fstab') if not l.startswith(vol + ' ')]
        with open('/etc/fstab', 'w') as f:
            f.writelines(lines)
        os.makedirs(VOLDIR + '/deleted', mode=0o700, exist_ok=True)
        if os.path.exists(vol):
            os.rename(vol, '%s/deleted/%s-%s.img' % (VOLDIR, u, datetime.datetime.now().strftime('%Y%m%d%H%M%S')))
        try:
            os.rmdir(home)
        except OSError:
            pass
    run(['gpasswd', '-d', 'www-data', u], check=False)
    run(['userdel', u])
    run(['groupdel', u], check=False)
    audit('paneld', 'acct.delete.finish', {'user': u}, True)


def op_acct_label(args, actor):
    u, a = acct(args)
    r = reg(); r['accounts'][u]['label'] = s(args, 'label', RE_LABEL); save_reg(r)
    return True


# ---------- ops: SSL ----------
def op_ssl_issue(args, actor):
    u, a = acct(args)
    d = s(args, 'domain', RE_DOMAIN)
    domain_of(a, d)
    if a.get('suspended'):
        raise Bad('account is suspended')
    email = conf().get('admin_email')
    names = ['-d', d]
    if args.get('www', True):
        names += ['-d', 'www.' + d]
    for nf in a['nginx']:
        backup_cfg('/etc/nginx/sites-available/' + nf)
    cmd = ['certbot', '--nginx', '-n', '--agree-tos', '--redirect', '--keep-until-expiring', '--cert-name', d] + names
    cmd += ['-m', email] if email else ['--register-unsafely-without-email']
    p = run(cmd, check=False, timeout=300)
    if p.returncode != 0:
        lines = [l for l in (p.stderr + p.stdout).decode('utf-8', 'replace').splitlines() if l.strip()]
        detail = ' | '.join(l.strip() for l in lines if 'Detail' in l or 'Error' in l or 'error' in l)[:400]
        raise Bad('certbot failed (is DNS pointed here?): ' + (detail or (lines[-1] if lines else '')))
    return cert_info(d)


# ---------- ops: databases ----------
def mysql(sql, db=None):
    cmd = ['mariadb', '--batch', '--skip-column-names']
    if db:
        cmd.append(db)
    return run(cmd, input=sql.encode()).stdout.decode()


def sqlstr(v):
    if not RE_PASS.match(v):
        raise Bad('invalid value')
    return "'" + v + "'"


def like_prefix(prefix):
    return prefix.replace('_', '\\_') + '%'


def db_name(args, a, key='db'):
    n = s(args, key, RE_DBNAME)
    if not n.startswith(a['db_prefix']) or len(n) <= len(a['db_prefix']):
        raise Bad('name must start with ' + a['db_prefix'])
    return n


def op_db_list(args, actor):
    u, a = acct(args)
    pre = a['db_prefix']
    dbs = []
    out = mysql("SELECT s.schema_name, IFNULL(SUM(t.data_length+t.index_length),0), COUNT(t.table_name) FROM information_schema.schemata s "
                "LEFT JOIN information_schema.tables t ON t.table_schema=s.schema_name WHERE s.schema_name LIKE '%s' GROUP BY s.schema_name ORDER BY 1;" % like_prefix(pre))
    for l in out.splitlines():
        n, size, tables = l.split('\t')
        dbs.append({'name': n, 'size': int(float(size)), 'tables': int(tables)})
    users = {}
    out = mysql("SELECT DISTINCT user FROM mysql.user WHERE user LIKE '%s' ORDER BY 1;" % like_prefix(pre))
    for n in out.split():
        users[n] = []
    if users:
        out = mysql("SELECT DISTINCT user, db FROM mysql.db WHERE user LIKE '%s';" % like_prefix(pre))
        for l in out.splitlines():
            n, d = l.split('\t')
            if n in users:
                users[n].append(d.replace('\\_', '_'))
    return {'prefix': pre, 'databases': dbs, 'users': [{'name': k, 'dbs': sorted(set(v))} for k, v in users.items()]}


def op_db_create(args, actor):
    u, a = acct(args)
    n = db_name(args, a)
    mysql('CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;' % n)
    return True


def op_db_drop(args, actor):
    u, a = acct(args)
    n = db_name(args, a)
    mysql('DROP DATABASE `%s`;' % n)
    return True


def dbuser_name(args, a):
    n = s(args, 'dbuser', RE_DBNAME)
    if not n.startswith(a['db_prefix']) or len(n) <= len(a['db_prefix']) or len(n) > 80:
        raise Bad('user must start with ' + a['db_prefix'])
    return n


DB_HOSTS = ('localhost', '127.0.0.1', '::1')


def op_dbuser_create(args, actor):
    u, a = acct(args)
    n = dbuser_name(args, a)
    pw = sqlstr(s(args, 'password'))
    mysql(''.join("CREATE USER '%s'@'%s' IDENTIFIED BY %s;" % (n, h, pw) for h in DB_HOSTS))
    return True


def op_dbuser_passwd(args, actor):
    u, a = acct(args)
    n = dbuser_name(args, a)
    pw = sqlstr(s(args, 'password'))
    hosts = mysql("SELECT host FROM mysql.user WHERE user='%s';" % n).split()
    if not hosts:
        raise Bad('no such user')
    mysql(''.join("ALTER USER '%s'@'%s' IDENTIFIED BY %s;" % (n, h, pw) for h in hosts if h in DB_HOSTS))
    return True


def op_dbuser_drop(args, actor):
    u, a = acct(args)
    n = dbuser_name(args, a)
    hosts = mysql("SELECT host FROM mysql.user WHERE user='%s';" % n).split()
    mysql(''.join("DROP USER '%s'@'%s';" % (n, h) for h in hosts if h in DB_HOSTS))
    return True


def op_db_grant(args, actor):
    u, a = acct(args)
    n = dbuser_name(args, a)
    d = db_name(args, a)
    hosts = mysql("SELECT host FROM mysql.user WHERE user='%s';" % n).split()
    if not hosts:
        raise Bad('no such user')
    mysql(''.join("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%s';" % (d, n, h) for h in hosts if h in DB_HOSTS))
    return True


def op_db_revoke(args, actor):
    u, a = acct(args)
    n = dbuser_name(args, a)
    d = db_name(args, a)
    hosts = mysql("SELECT host FROM mysql.user WHERE user='%s';" % n).split()
    mysql(''.join("REVOKE ALL PRIVILEGES ON `%s`.* FROM '%s'@'%s';" % (d, n, h) for h in hosts if h in DB_HOSTS))
    return True


def op_db_export(args, actor):
    u, a = acct(args)
    d = db_name(args, a)
    name, path, fd = new_xfer('.sql.gz')
    with os.fdopen(fd, 'wb') as out:
        dump = subprocess.Popen(['mariadb-dump', '--single-transaction', '--quick', '--routines', '--triggers', '--events', d], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        gz = subprocess.Popen(['gzip', '-6'], stdin=dump.stdout, stdout=out)
        dump.stdout.close()
        gz.wait(); err = dump.stderr.read(); dump.wait()
    if dump.returncode != 0:
        os.unlink(path)
        raise Bad('dump failed: ' + err.decode('utf-8', 'replace')[:200])
    return {'xfer': name, 'name': '%s-%s.sql.gz' % (d, datetime.date.today()), 'size': os.path.getsize(path)}


def op_db_import(args, actor):
    """Import runs as a throwaway MariaDB user that can only touch this one database (never as root)."""
    u, a = acct(args)
    d = db_name(args, a)
    src = xfer_path(args.get('xfer'))
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
    tmpu = 'imp_' + secrets.token_hex(6)
    tmpp = secrets.token_urlsafe(24).replace('-', 'a').replace('_', 'b')
    cnf = None
    try:
        mysql("CREATE USER '%s'@'localhost' IDENTIFIED BY '%s'; GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost';" % (tmpu, tmpp, d, tmpu))
        cnf = os.path.join('/run', 'onwebs-paneld-%s.cnf' % secrets.token_hex(8))
        cfd = os.open(cnf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(cfd, ('[client]\nuser=%s\npassword=%s\n' % (tmpu, tmpp)).encode()); os.close(cfd)
        with os.fdopen(fd, 'rb') as f:
            head = f.read(2); f.seek(0)
            cli = ['mariadb', '--defaults-extra-file=' + cnf, '--default-character-set=utf8mb4', d]
            if head == b'\x1f\x8b':
                gz = subprocess.Popen(['gzip', '-dc'], stdin=f, stdout=subprocess.PIPE)
                p = subprocess.run(cli, stdin=gz.stdout, capture_output=True, timeout=3600)
                gz.wait()
            else:
                p = subprocess.run(cli, stdin=f, capture_output=True, timeout=3600)
        if p.returncode != 0:
            raise Bad('import failed: ' + p.stderr.decode('utf-8', 'replace').strip()[:300])
        return True
    finally:
        mysql("DROP USER IF EXISTS '%s'@'localhost';" % tmpu)
        if cnf and os.path.exists(cnf):
            os.unlink(cnf)
        try:
            os.unlink(src)
        except OSError:
            pass


# ---------- ops: files (all run as the site user) ----------
def op_fs_list(args, actor):
    u, a = acct(args)
    return as_user(u, _fs_list, s(args, 'path', maxlen=1024))


def op_fs_read(args, actor):
    u, a = acct(args)
    return as_user(u, _fs_read, s(args, 'path', maxlen=1024))


def op_fs_write(args, actor):
    u, a = acct(args)
    try:
        content = base64.b64decode(s(args, 'content', maxlen=MAX_EDIT * 2), validate=True)
    except Exception:
        raise Bad('invalid content')
    return as_user(u, _fs_write, s(args, 'path', maxlen=1024), content)


def op_fs_mkdir(args, actor):
    u, a = acct(args); return as_user(u, _fs_mkdir, s(args, 'path', maxlen=1024))


def op_fs_touch(args, actor):
    u, a = acct(args); return as_user(u, _fs_touch, s(args, 'path', maxlen=1024))


def op_fs_rename(args, actor):
    u, a = acct(args); return as_user(u, _fs_rename, s(args, 'from', maxlen=1024), s(args, 'to', maxlen=1024))


def op_fs_copy(args, actor):
    u, a = acct(args); return as_user(u, _fs_copy, s(args, 'from', maxlen=1024), s(args, 'to', maxlen=1024))


def paths_arg(args):
    p = args.get('paths')
    if not isinstance(p, list) or not 1 <= len(p) <= 500 or not all(isinstance(x, str) and len(x) <= 1024 for x in p):
        raise Bad('invalid paths')
    return p


def op_fs_delete(args, actor):
    u, a = acct(args); return as_user(u, _fs_delete, paths_arg(args))


def op_fs_chmod(args, actor):
    u, a = acct(args)
    m = s(args, 'mode', re.compile(r'^[0-7]{3}$'))
    return as_user(u, _fs_chmod, s(args, 'path', maxlen=1024), int(m, 8))


def op_fs_extract(args, actor):
    u, a = acct(args); return as_user(u, _fs_extract, s(args, 'path', maxlen=1024), s(args, 'dest', maxlen=1024))


def op_fs_compress(args, actor):
    u, a = acct(args); return as_user(u, _fs_compress, paths_arg(args), s(args, 'dest', maxlen=1024))


def op_fs_upload(args, actor):
    u, a = acct(args)
    src = xfer_path(args.get('xfer'))
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        return as_user(u, _fs_put, fd, s(args, 'path', maxlen=1024), extra_fds=(fd,))
    finally:
        try:
            os.unlink(src)
        except OSError:
            pass


def op_fs_download(args, actor):
    u, a = acct(args)
    clean_xfer()
    name, path, fd = new_xfer()
    try:
        info = as_user(u, _fs_get, s(args, 'path', maxlen=1024), fd, extra_fds=(fd,))
    except Exception:
        os.unlink(path)
        raise
    info.update({'xfer': name, 'size': os.path.getsize(path)})
    return info


# ---------- ops: cron ----------
def op_cron_get(args, actor):
    u, a = acct(args)
    if a.get('system'):
        raise Bad('system account crons live in /etc/cron.d')
    txt = as_user(u, _cron_get)
    jobs = []
    for l in txt.splitlines():
        l = l.strip()
        if not l or l.startswith('#') or re.match(r'^[A-Z_]+=', l):
            continue
        jobs.append(l)
    return jobs


def op_cron_set(args, actor):
    u, a = acct(args)
    if a.get('system'):
        raise Bad('system account crons live in /etc/cron.d')
    if a.get('suspended'):
        raise Bad('account is suspended')
    jobs = args.get('jobs')
    if not isinstance(jobs, list) or len(jobs) > 50:
        raise Bad('invalid jobs')
    lines = ['# managed by OnWebs panel', 'SHELL=/bin/bash', 'MAILTO=""', 'PATH=/usr/local/bin:/usr/bin:/bin']
    for j in jobs:
        if not isinstance(j, str) or len(j) > 1000 or '\n' in j or '\r' in j or '\x00' in j:
            raise Bad('invalid job')
        parts = j.split()
        if parts and parts[0] in CRON_AT:
            if len(parts) < 2:
                raise Bad('invalid job: ' + j[:60])
        elif len(parts) < 6 or not all(CRON_FIELD.match(x) for x in parts[:5]):
            raise Bad('invalid schedule: ' + j[:60])
        lines.append(j)
    as_user(u, _cron_set, '\n'.join(lines) + '\n')
    return len(jobs)


# ---------- ops: logs ----------
def log_files(u, a):
    out = {}
    for d in a['domains']:
        for k in ('error', 'access'):
            p = '/var/log/apache2/%s.%s.log' % (d['name'], k)
            if os.path.exists(p):
                out['apache-%s-%s' % (d['name'], k)] = p
    for nf in a['nginx']:
        try:
            txt = open('/etc/nginx/sites-available/' + nf).read()
        except OSError:
            continue
        for m in re.finditer(r'(access|error)_log\s+(/var/log/nginx/[A-Za-z0-9._-]+\.log)', txt):
            out['nginx-%s-%s' % (nf, m.group(1))] = m.group(2)
        saved = os.path.join(SUSP_DIR, nf)
        if os.path.exists(saved):
            for m in re.finditer(r'(access|error)_log\s+(/var/log/nginx/[A-Za-z0-9._-]+\.log)', open(saved).read()):
                out['nginx-%s-%s' % (nf, m.group(1))] = m.group(2)
    logs = '/home/%s/logs' % u
    if os.path.isdir(logs):
        for f in sorted(os.listdir(logs))[:50]:
            p = os.path.join(logs, f)
            if f.endswith('.log') and os.path.isfile(p) and not os.path.islink(p):
                out['site-' + f] = p
    return out


def op_logs_list(args, actor):
    u, a = acct(args)
    return {k: os.path.getsize(v) for k, v in sorted(log_files(u, a).items())}


def op_logs_read(args, actor):
    u, a = acct(args)
    files = log_files(u, a)
    k = s(args, 'name', maxlen=200)
    if k not in files:
        raise Bad('unknown log')
    n = i(args, 'lines', 10, 1000)
    p = files[k]
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        f.seek(0, 2); size = f.tell()
        f.seek(max(0, size - 256 * 1024))
        data = f.read().decode('utf-8', 'replace').splitlines()
    return data[-n:]


# ---------- ops: backups ----------
def acct_backup_files(u, a, day):
    d = os.path.join(BACKUPS, day)
    out = []
    if not os.path.isdir(d):
        return out
    for f in sorted(os.listdir(d)):
        own = (f == 'sites-%s.tgz' % u) or (f.startswith('db-' + a['db_prefix']) and f.endswith('.sql.gz'))
        if own:
            out.append({'file': f, 'size': os.path.getsize(os.path.join(d, f))})
    return out


def op_backup_list(args, actor):
    u, a = acct(args)
    days = sorted([x for x in os.listdir(BACKUPS) if RE_DATE.match(x)], reverse=True) if os.path.isdir(BACKUPS) else []
    return [{'date': x, 'files': acct_backup_files(u, a, x)} for x in days]


def op_backup_all(args, actor):
    days = sorted([x for x in os.listdir(BACKUPS) if RE_DATE.match(x)], reverse=True) if os.path.isdir(BACKUPS) else []
    out = []
    for x in days:
        d = os.path.join(BACKUPS, x)
        files = [{'file': f, 'size': os.path.getsize(os.path.join(d, f))} for f in sorted(os.listdir(d))]
        out.append({'date': x, 'files': files, 'total': sum(f['size'] for f in files)})
    log = os.path.join(BACKUPS, 'backup.log')
    tail = open(log, encoding='utf-8', errors='replace').read().splitlines()[-12:] if os.path.exists(log) else []
    return {'days': out, 'log': tail}


def op_backup_fetch(args, actor):
    u, a = acct(args)
    day = s(args, 'date', RE_DATE)
    f = s(args, 'file', re.compile(r'^[A-Za-z0-9._-]{1,120}$'))
    if f not in [x['file'] for x in acct_backup_files(u, a, day)]:
        raise Bad('not a backup of this account')
    clean_xfer()
    name, path, fd = new_xfer()
    with os.fdopen(fd, 'wb') as out, open(os.path.join(BACKUPS, day, f), 'rb') as src:
        shutil.copyfileobj(src, out, 1024 * 1024)
    return {'xfer': name, 'name': '%s-%s' % (day, f), 'size': os.path.getsize(path)}


# ---------- ops: mail (read-only fallback until the webmail API is wired) ----------
def op_mail_list(args, actor):
    """Read-only fallback until the webmail HTTP API is live: mailboxes of this account's domains from onwebs_mail."""
    u, a = acct(args)
    out = {}
    for d in a.get('mail_domains', []):
        if not RE_DOMAIN.match(d):
            continue
        rows = mysql("SELECT m.email, m.quota_mb, m.active, IFNULL(q.bytes,0) FROM onwebs_mail.mailboxes m JOIN onwebs_mail.domains dd ON dd.id=m.domain_id "
                     "LEFT JOIN onwebs_mail.quota_usage q ON q.username=m.email WHERE dd.name='%s' ORDER BY m.email;" % d)
        out[d] = [{'email': e, 'quota_mb': int(qm), 'active': act == '1', 'bytes': int(b)} for e, qm, act, b in (l.split('\t') for l in rows.splitlines())]
    return out


# ---------- ops: security helpers ----------
def op_qr_svg(args, actor):
    t = s(args, 'text', re.compile(r'^otpauth://totp/[A-Za-z0-9%._@:-]{1,400}\?secret=[A-Z2-7]{16,64}&issuer=[A-Za-z0-9%._-]{1,300}(&[a-z]+=[A-Za-z0-9]{1,10}){0,3}$'))
    return run(['qrencode', '-t', 'SVG', '-m', '1', '-s', '6', '-o', '-', t]).stdout.decode()


def op_f2b_status(args, actor):
    out = {}
    for j in ('onwebs-panel', 'sshd', 'nginx-limit-req', 'nginx-botsearch', 'postfix-sasl', 'dovecot'):
        p = run(['fail2ban-client', 'status', j], check=False)
        m = re.search(r'Banned IP list:\s*(.*)', p.stdout.decode())
        if p.returncode == 0:
            out[j] = m.group(1).split() if m else []
    return out


def op_f2b_unban(args, actor):
    ip = s(args, 'ip', RE_IP)
    j = s(args, 'jail', RE_UNIT)
    run(['fail2ban-client', 'set', j, 'unbanip', ip], check=False)
    return True


def op_audit_tail(args, actor):
    if not os.path.exists(AUDIT):
        return []
    with open(AUDIT, 'rb') as f:
        f.seek(0, 2); f.seek(max(0, f.tell() - 64 * 1024))
        lines = f.read().decode('utf-8', 'replace').splitlines()[-80:]
    out = []
    for l in lines:
        try:
            j = json.loads(l)
            out.append('%s %s %s %s %s%s' % (j['t'], 'OK ' if j['ok'] else 'ERR', j['op'], j['actor'], json.dumps(j['args'], ensure_ascii=False), (' — ' + j['err']) if j.get('err') else ''))
        except Exception:
            continue
    return out


OPS = {
    'audit.tail': op_audit_tail,
    'sys.health': op_sys_health, 'svc.restart': op_svc_restart,
    'acct.list': op_acct_list, 'acct.get': op_acct_get, 'acct.create': op_acct_create, 'acct.resize': op_acct_resize,
    'acct.delete': op_acct_delete, 'acct.suspend': op_acct_suspend,'acct.unsuspend': op_acct_unsuspend, 'acct.label': op_acct_label, 'domain.add': op_domain_add,
    'php.set': op_php_set, 'ssl.issue': op_ssl_issue,
    'db.list': op_db_list, 'db.create': op_db_create, 'db.drop': op_db_drop, 'db.export': op_db_export, 'db.import': op_db_import,
    'db.grant': op_db_grant, 'db.revoke': op_db_revoke,
    'dbuser.create': op_dbuser_create, 'dbuser.passwd': op_dbuser_passwd, 'dbuser.drop': op_dbuser_drop,
    'fs.list': op_fs_list, 'fs.read': op_fs_read, 'fs.write': op_fs_write, 'fs.mkdir': op_fs_mkdir, 'fs.touch': op_fs_touch,
    'fs.rename': op_fs_rename, 'fs.copy': op_fs_copy, 'fs.delete': op_fs_delete, 'fs.chmod': op_fs_chmod,
    'fs.extract': op_fs_extract, 'fs.compress': op_fs_compress, 'fs.upload': op_fs_upload, 'fs.download': op_fs_download,
    'cron.get': op_cron_get, 'cron.set': op_cron_set,
    'logs.list': op_logs_list, 'logs.read': op_logs_read,
    'backup.list': op_backup_list, 'backup.all': op_backup_all, 'backup.fetch': op_backup_fetch,
    'mail.list': op_mail_list, 'qr.svg': op_qr_svg, 'f2b.status': op_f2b_status, 'f2b.unban': op_f2b_unban,
}
READONLY = {'audit.tail', 'sys.health', 'acct.list', 'acct.get', 'db.list', 'fs.list', 'fs.read', 'cron.get', 'logs.list', 'logs.read',
            'backup.list', 'backup.all', 'mail.list', 'qr.svg', 'f2b.status'}


def handle(conn):
    conn.settimeout(30)
    cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
    pid, uid, gid = struct.unpack('3i', cred)
    allowed = {0, pwd.getpwnam(PANEL_USER).pw_uid}
    if uid not in allowed:
        conn.sendall(b'{"ok":false,"error":"forbidden"}\n')
        return
    buf = b''
    while not buf.endswith(b'\n'):
        b = conn.recv(65536)
        if not b:
            break
        buf += b
        if len(buf) > MAX_REQ:
            conn.sendall(b'{"ok":false,"error":"request too large"}\n')
            return
    try:
        req = json.loads(buf)
        op = req.get('op'); args = req.get('args') or {}
        actor = str(req.get('actor') or ('root-cli' if uid == 0 else 'panel'))[:80]
        if op not in OPS or not isinstance(args, dict):
            raise Bad('unknown op')
    except (ValueError, Bad) as e:
        conn.sendall(json.dumps({'ok': False, 'error': str(e) or 'bad request'}).encode() + b'\n')
        return
    conn.settimeout(None)
    try:
        if op in READONLY:
            data = OPS[op](args, actor)
        else:
            with LOCK:
                data = OPS[op](args, actor)
        resp = {'ok': True, 'data': data}
        if op not in READONLY:
            audit(actor, op, args, True)
    except Bad as e:
        resp = {'ok': False, 'error': str(e)}
        audit(actor, op, args, False, str(e))
    except subprocess.TimeoutExpired:
        resp = {'ok': False, 'error': 'timeout'}
        audit(actor, op, args, False, 'timeout')
    except Exception as e:  # noqa
        resp = {'ok': False, 'error': 'internal error: ' + type(e).__name__}
        audit(actor, op, args, False, '%s: %s' % (type(e).__name__, e))
    conn.sendall(json.dumps(resp, ensure_ascii=False).encode() + b'\n')


def serve(sock):
    while True:
        conn, _ = sock.accept()
        def t(c=conn):
            try:
                handle(c)
            except Exception:
                pass
            finally:
                c.close()
        threading.Thread(target=t, daemon=True).start()


def main():
    os.umask(0o027)
    for d in (XFER, os.path.dirname(AUDIT), ROLLBACK):
        os.makedirs(d, exist_ok=True)
    if os.environ.get('LISTEN_FDS') == '1':
        sock = socket.socket(fileno=3)
    else:
        p = '/run/onwebs-panel/helper.sock'
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if os.path.exists(p):
            os.unlink(p)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(p); os.chmod(p, 0o660)
        os.chown(p, 0, grp.getgrnam(PANEL_USER).gr_gid)
        sock.listen(32)
    serve(sock)


if __name__ == '__main__':
    main()

#!/usr/bin/python3 -I
# onwebs-paneld — narrow, audited root helper for the OnWebs hosting panel (ویرا وب آریا).
# Listens on a systemd-provided unix socket. Only the panel's uid (and root, for CLI tests) may connect.
# One JSON request per connection: {"op": "...", "args": {...}, "actor": "..."} -> {"ok": true, "data": ...} | {"ok": false, "error": "..."}
# Every op is in OPS (allowlist); every argument is validated; every call is written to the audit log (secrets redacted).
import base64, datetime, fcntl, glob, grp, hashlib, json, os, pwd, re, secrets, shutil, socket, stat, struct, subprocess, sys, tarfile, threading, time, zipfile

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
BOXD = '/etc/onwebs-box'
BOX_SANDBOX = '/usr/local/lib/onwebs-panel/box-sandbox.conf'
OW_BOX = '/usr/local/sbin/ow-box'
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
            if e.name == TRASH and d == os.path.realpath(home):
                continue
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
    out = [{'unit': u, 'state': unit_state(u)} for u in tracked_units()]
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


def apache_conf(domain):
    """Apache vhost file of a domain: in the container's own folder for boxes, else in the shared Apache."""
    b = glob.glob('%s/*/sites/%s.conf' % (BOXD, domain))
    return b[0] if b else '/etc/apache2/sites-available/%s.conf' % domain


def php_socket(domain):
    f = apache_conf(domain)
    try:
        m = re.search(r'proxy:unix:(/run/(?:php|ow-box-[a-z0-9]+)/php(\d\.\d)[a-z0-9-]*\.sock)', open(f).read())
        return (m.group(1), m.group(2)) if m else (None, None)
    except OSError:
        return (None, None)


CERT_MAP = {'t': 0, 'map': {}}


def cert_map():
    """name -> (cert path, notAfter) over every Let's Encrypt certificate (certs are often named per site group, not per domain)."""
    live = '/etc/letsencrypt/live'
    try:
        stamp = max([os.path.getmtime(live)] + [os.path.getmtime(os.path.join(live, d, 'cert.pem')) for d in os.listdir(live) if os.path.exists(os.path.join(live, d, 'cert.pem'))])
    except OSError:
        return {}
    if CERT_MAP['t'] == stamp:
        return CERT_MAP['map']
    m = {}
    for d in os.listdir(live):
        f = os.path.join(live, d, 'cert.pem')
        if not os.path.exists(f):
            continue
        p = run(['openssl', 'x509', '-noout', '-enddate', '-ext', 'subjectAltName', '-in', f], check=False)
        txt = p.stdout.decode()
        e = re.search(r'notAfter=(.+)', txt)
        if not e:
            continue
        exp = datetime.datetime.strptime(e.group(1).strip(), '%b %d %H:%M:%S %Y %Z')
        for n in re.findall(r'DNS:([^,\s]+)', txt):
            if n not in m or m[n][1] < exp:
                m[n] = (f, exp)
    CERT_MAP.update(t=stamp, map=m)
    return m


def cert_info(domain):
    x = cert_map().get(domain)
    if not x:
        return None
    exp = x[1]
    return {'expires': exp.strftime('%F'), 'days': (exp - datetime.datetime.utcnow()).days, 'cert': os.path.basename(os.path.dirname(x[0]))}


def acct_home(u, a):
    """Home of an account: /home/<user>, or the 'home' key of a system account that lives elsewhere (e.g. /srv/<user>)."""
    h = a.get('home')
    return h if (a.get('system') and h and os.path.isabs(h)) else '/home/' + u


def acct_view(u, a):
    v = dict(a)
    home = acct_home(u, a)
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
    v['plan_info'] = plan_of(a)
    if a.get('box'):
        v['box_state'] = {'units': {x: unit_state(x) for x in box_units(u)}, 'port': a['web_port'], 'db_used': box_db_sizes().get(u, 0),
                          'db_locked': bool(a.get('db_locked'))}
        v['disk_files'] = v['disk_used']
        if v['disk_total']:
            v['disk_used'] = (v['disk_used'] or 0) + v['box_state']['db_used']   # the cap covers files + databases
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
    include snippets/onwebs-traffic.conf;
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
    if reg()['accounts'].get(user, {}).get('box'):
        return box_php(user, ver), False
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
    if reg()['accounts'].get(user, {}).get('box'):
        return box_site(user, domain, docroot, sock)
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
    plan = args.get('plan') or ''
    if plan:
        s(args, 'plan', RE_SLUG)
        if plan not in plans():
            raise Bad('unknown plan')
        gb = plans()[plan]['disk_gb']
    else:
        gb = i(args, 'quota_gb', 1, 500)
    ver = s(args, 'php', None)
    if ver not in PHP_VERSIONS:
        raise Bad('invalid php')
    is_box = args.get('box') is True
    if is_box and not plan:
        raise Bad('a container needs a plan')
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
        port = None
        if is_box:   # own Apache + PHP master inside the sandbox; the shared www-data never gets access to its files
            port = box_free_port(); done.append('box')
            box_setup(u, port, plans()[plan]['ram_mb'])
            box_site(u, d, 'public_html', box_php(u, ver, plans()[plan]['ram_mb']))
        else:
            run(['usermod', '-aG', u, 'www-data'])
            sock, _ = ensure_pool(u, ver); done.append('pool')
            write_apache(u, d, 'public_html', sock); done.append('apache')
        a = {'label': label, 'volume': img, 'system': False, 'suspended': False, 'created': now(),
             'nginx': ['site-' + u], 'db_prefix': u + '_', 'mail_domains': [d],
             'domains': [{'name': d, 'type': 'php', 'docroot': 'public_html'}]}
        if plan:
            a['plan'] = plan
        ntxt = NGINX_TMPL.format(slug=u, user=u, names=nginx_names(a))
        if is_box:
            a.update(box=True, web_port=port)
            ntxt = ntxt.replace('proxy_pass http://127.0.0.1:8080;', 'proxy_pass http://127.0.0.1:%d;' % port)
        write_cfg('/etc/nginx/sites-available/site-' + u, ntxt)
        os.symlink('/etc/nginx/sites-available/site-' + u, '/etc/nginx/sites-enabled/site-' + u); done.append('nginx')
        if not is_box:
            reload_fpm(ver)
        reload_web(apache=not is_box)
        r = reg(); r['accounts'][u] = a; save_reg(r); done.append('reg')
        apply_limits(u, a)
        if is_box:
            box_fw_sync()
            box_start(u)
        return acct_view(u, a)
    except Exception:
        # best-effort rollback of a half-made account
        for step in reversed(done):
            try:
                if step == 'reg':
                    r = reg(); r['accounts'].pop(u, None); save_reg(r)
                elif step == 'box':
                    box_remove(u)
                elif step == 'nginx':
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
    check_limit(a, 'domains', len(a['domains']))
    mainf = [x for x in a['nginx'] if x == 'site-' + u] or [x for x in a['nginx'] if not x.startswith('app-')]
    if len(mainf) != 1:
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
    nf = '/etc/nginx/sites-available/' + mainf[0]
    txt = open(nf).read()
    txt2 = re.sub(r'server_name\s+[^;]+;', 'server_name ' + nginx_names({'domains': [x for x in a['domains'] if x.get('type') != 'node']}) + ';', txt)
    write_cfg(nf, txt2)
    try:
        reload_web(apache=not a.get('box'))
        if a.get('box'):
            box_reload(u)
    except Bad:
        write_cfg(nf, txt)
        if a.get('box'):
            os.unlink(apache_conf(d))
        else:
            run(['a2dissite', '-q', d], check=False)
        reload_web(apache=not a.get('box'))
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
    f = apache_conf(d)
    txt = open(f).read()
    sock, newpool = ensure_pool(u, ver)
    if newpool:
        reload_fpm(ver)
    txt2, n = re.subn(r'proxy:unix:/run/(?:php|ow-box-[a-z0-9]+)/php\d\.\d[a-z0-9-]*\.sock', 'proxy:unix:' + sock, txt)
    if n == 0:
        raise Bad('vhost has no PHP handler')
    if a.get('box'):
        box_write(f, txt2, u)
        box_reload(u)
        return ver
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
    if a.get('box'):
        run(['systemctl', 'disable', '--now'] + box_units(u), check=False)
        run(['systemctl', 'kill', '--signal=SIGKILL', slice_name(u)], check=False)   # shells, cron jobs, npm runs
        if os.path.exists(box_cron_file(u)):
            os.unlink(box_cron_file(u))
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
    if a.get('box'):
        run(['systemctl', 'enable', '--now'] + box_units(u), check=False)
        box_cron_write(u)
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
            restart_watch(d['unit'], False)
            run(['systemctl', 'disable', '--now', d['unit']], check=False)
        if d.get('managed'):
            for p in ('/etc/systemd/system/%s.service' % d['unit'], d.get('envfile')):
                if p and os.path.exists(p):
                    backup_cfg(p); os.unlink(p)
    if a.get('box'):
        box_remove(u)
    sl = '/etc/systemd/system/' + slice_name(u)
    if os.path.exists(sl):
        backup_cfg(sl); os.unlink(sl)
    run(['systemctl', 'daemon-reload'], check=False)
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
    if a.get('box'):
        box_fw_sync()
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
    if args.get('www', True) and resolve('www.' + d) and all(x in server_ips() for x in resolve('www.' + d)):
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
    if limit(a, 'dbs') is not None:
        have = [x for x in mysql("SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE '%s';" % like_prefix(a['db_prefix'])).split() if x]
        check_limit(a, 'dbs', len(have))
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
    cap = ' WITH MAX_USER_CONNECTIONS 20' if a.get('box') else ''   # one container cannot use up the shared MariaDB
    mysql(''.join("CREATE USER '%s'@'%s' IDENTIFIED BY %s%s;" % (n, h, pw, cap) for h in DB_HOSTS))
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
    if a.get('db_locked'):
        raise Bad('container is full: free some space first')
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
    if a.get('db_locked'):
        raise Bad('container is full: free some space first')
    src = xfer_path(args.get('xfer'))
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
    # The SQL file is untrusted: the client's "\\!" would run a shell command. --sandbox refuses it, and the client runs as the
    # account's own user (not root) in case it ever got through.
    try:
        pw = pwd.getpwnam(u)
    except KeyError:   # a system account may have no Linux user of its own
        pw = pwd.getpwnam('nobody')
    drop = ['setpriv', '--reuid', str(pw.pw_uid), '--regid', str(pw.pw_gid), '--clear-groups', '--no-new-privs', '--']
    tmpu = 'imp_' + secrets.token_hex(6)
    tmpp = secrets.token_urlsafe(24).replace('-', 'a').replace('_', 'b')
    cnf = None
    try:
        mysql("CREATE USER '%s'@'localhost' IDENTIFIED BY '%s'; GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost';" % (tmpu, tmpp, d, tmpu))
        cnf = os.path.join('/run', 'onwebs-paneld-%s.cnf' % secrets.token_hex(8))
        cfd = os.open(cnf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(cfd, ('[client]\nuser=%s\npassword=%s\n' % (tmpu, tmpp)).encode()); os.fchown(cfd, pw.pw_uid, pw.pw_gid); os.close(cfd)
        with os.fdopen(fd, 'rb') as f:
            head = os.pread(f.fileno(), 2, 0)   # not f.read(): it buffers, and the client would miss the first 8 KB
            cli = drop + ['mariadb', '--defaults-file=' + cnf, '--sandbox', '--default-character-set=utf8mb4', d]
            if head == b'\x1f\x8b':
                gz = subprocess.Popen(['gzip', '-dc'], stdin=f, stdout=subprocess.PIPE)
                p = subprocess.run(cli, stdin=gz.stdout, capture_output=True, timeout=3600)
                gz.wait()
                if gz.returncode and p.returncode == 0:
                    raise Bad('import failed: broken .gz file')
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
    u, a = acct(args)
    if args.get('skip_trash'):
        return as_user(u, _fs_delete, paths_arg(args))
    return as_user(u, _trash_put, paths_arg(args), time.time())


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
    if a.get('box'):
        return [j['when'] + ' ' + j['cmd'] for j in box_cron_jobs(u)]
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
    if a.get('box'):
        out = []
        for j in jobs:
            k = 1 if j.split()[0] in CRON_AT else 5
            x = j.strip().split(None, k)
            out.append({'when': ' '.join(x[:k]), 'cmd': x[k]})
        box_write(box_dir(u) + '/cron.json', json.dumps(out, ensure_ascii=False, indent=1), None)
        box_cron_write(u)
        return len(jobs)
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
    if os.path.isdir(logs) and not os.path.islink(logs):
        for f in sorted(os.listdir(logs))[:50]:
            p = os.path.join(logs, f)
            if f.endswith('.log') and os.path.isfile(p) and not os.path.islink(p):
                out['site-' + f] = p
    return out


def _log_tail(home, rel, n):
    with open(confine(home, rel), 'rb') as f:
        f.seek(0, 2); size = f.tell()
        f.seek(max(0, size - 256 * 1024))
        return f.read().decode('utf-8', 'replace').splitlines()[-n:]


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
    if p.startswith('/home/') and not a.get('system'):
        return as_user(u, _log_tail, os.path.relpath(p, '/home/' + u), n)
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



# =====================================================================================================
# v1.1 — usage metrics & visits, forecasts, hosting plans, Node apps, caches, terminal tickets
# =====================================================================================================
import sqlite3

MDIR = '/var/lib/onwebs-panel-metrics'
MDB = MDIR + '/metrics.db'
TRAFFIC_LOG = '/var/log/nginx/ow-traffic.log'
PLANS = ETC + '/plans.json'
APPS_ENV = ETC + '/apps'
TERM_DIR = '/run/onwebs-panel/term'
NODE_ROOTS = ('/opt/node20', '/opt/node22', '/opt/node18')
LISTEN_PORT_CJS = '/usr/local/lib/onwebs-panel/listen-port.cjs'
RE_ENVKEY = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,63}$')
RE_ENTRY = re.compile(r'^[A-Za-z0-9._-]{1,80}(/[A-Za-z0-9._-]{1,80}){0,5}$')
RE_SLUG = re.compile(r'^[a-z][a-z0-9-]{1,30}$')
BOT_RX = re.compile(r'bot|crawl|spider|slurp|curl|wget|python|http-?client|go-http|headless|monitor|uptime|lighthouse|'
                    r'facebookexternalhit|preview|scan|fetch|java/|okhttp|axios|node-fetch|semrush|ahrefs|mj12|dataprovider|zgrab', re.I)
ASSET_RX = re.compile(r'\.(css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|json|xml|txt|pdf|zip|gz)$', re.I)
NOPV_RX = re.compile(r'^/(wp-json|wp-admin/admin-ajax\.php|_next/|api/|xmlrpc\.php|wp-cron\.php|\.well-known/|favicon|robots\.txt|sitemap)', re.I)
RANGES = {'24h': (86400, 300, 0), '7d': (7 * 86400, 3600, 1), '30d': (30 * 86400, 6 * 3600, 1), '365d': (365 * 86400, 86400, 1)}


# ---------- metrics storage ----------
def mdb():
    os.makedirs(MDIR, mode=0o700, exist_ok=True)
    c = sqlite3.connect(MDB, timeout=30)
    c.execute('PRAGMA journal_mode=WAL')
    c.executescript('''
    CREATE TABLE IF NOT EXISTS sys(ts INTEGER, r INTEGER, cpu REAL, load REAL, mem INTEGER, mem_total INTEGER, swap INTEGER,
        disk INTEGER, disk_total INTEGER, rx REAL, tx REAL, rd REAL, wr REAL, PRIMARY KEY(r, ts));
    CREATE TABLE IF NOT EXISTS unit(ts INTEGER, r INTEGER, name TEXT, cpu REAL, mem INTEGER, PRIMARY KEY(r, name, ts));
    CREATE TABLE IF NOT EXISTS acct(ts INTEGER, r INTEGER, name TEXT, cpu REAL, mem INTEGER, disk INTEGER, PRIMARY KEY(r, name, ts));
    CREATE TABLE IF NOT EXISTS web(ts INTEGER, r INTEGER, host TEXT, req INTEGER, bytes INTEGER, pv INTEGER, bots INTEGER,
        s4 INTEGER, s5 INTEGER, PRIMARY KEY(r, host, ts));
    CREATE TABLE IF NOT EXISTS day(day TEXT, host TEXT, req INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0, pv INTEGER DEFAULT 0,
        uv INTEGER DEFAULT 0, bots INTEGER DEFAULT 0, s4 INTEGER DEFAULT 0, s5 INTEGER DEFAULT 0, mobile INTEGER DEFAULT 0, PRIMARY KEY(day, host));
    CREATE TABLE IF NOT EXISTS vis(day TEXT, host TEXT, h TEXT, PRIMARY KEY(day, host, h));
    CREATE TABLE IF NOT EXISTS top(day TEXT, host TEXT, kind TEXT, k TEXT, n INTEGER, PRIMARY KEY(day, host, kind, k));
    CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS net(ts INTEGER, r INTEGER, rx INTEGER DEFAULT 0, tx INTEGER DEFAULT 0, PRIMARY KEY(r, ts));
    CREATE TABLE IF NOT EXISTS netday(day TEXT PRIMARY KEY, rx INTEGER DEFAULT 0, tx INTEGER DEFAULT 0);
    ''')
    return c


def st_get(c, k, default=None):
    r = c.execute('SELECT v FROM state WHERE k=?', (k,)).fetchone()
    return json.loads(r[0]) if r else default


def st_set(c, k, v):
    c.execute('INSERT INTO state(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', (k, json.dumps(v)))


def host_map():
    """host -> (account, canonical domain) for every domain in the registry (with and without www.)."""
    m = {}
    for u, a in reg()['accounts'].items():
        for d in a['domains']:
            m[d['name']] = (u, d['name'])
            m['www.' + d['name']] = (u, d['name'])
    return m


def unit_installed(u):
    """True if a unit file exists (e.g. php7.4-fpm is optional and absent on some servers)."""
    return any(os.path.exists('%s/%s.service' % (d, u)) for d in
               ('/etc/systemd/system', '/run/systemd/system', '/lib/systemd/system', '/usr/lib/systemd/system'))


def tracked_units():
    units = [u for u in CORE_UNITS if unit_installed(u)]
    p = run(['systemctl', 'list-units', '--type=service', '--all', '--no-legend', '--plain', 'onwebs-node@*', 'ow-app-*'], check=False)
    units += [l.split()[0].removesuffix('.service') for l in p.stdout.decode().splitlines() if l.strip()]
    for a in reg()['accounts'].values():
        for d in a['domains']:
            if d.get('unit') and d['unit'] not in units:
                units.append(d['unit'])
    for u, a in reg()['accounts'].items():
        if a.get('box') and not a.get('suspended'):
            units += box_units(u)
    return units


def unit_cgroups(units):
    """{unit: (cpu usage usec, memory bytes)} read from each unit's cgroup (works for units in custom slices too)."""
    out = {}
    if not units:
        return out
    p = run(['systemctl', 'show', '-p', 'Id,ControlGroup'] + [u + '.service' for u in units], check=False)
    for blk in p.stdout.decode().split('\n\n'):
        kv = dict(l.split('=', 1) for l in blk.splitlines() if '=' in l)
        cgp, uid = kv.get('ControlGroup'), kv.get('Id', '').removesuffix('.service')
        if not cgp or not uid:
            continue
        base = '/sys/fs/cgroup' + cgp
        try:
            usec = int([l for l in open(base + '/cpu.stat') if l.startswith('usage_usec')][0].split()[1])
            out[uid] = (usec, int(open(base + '/memory.current').read()))
        except (OSError, ValueError, IndexError):
            pass
    return out


def cg_read(unit):
    return unit_cgroups([unit]).get(unit)


def proc_by_uid(uids):
    """Sum CPU ticks and RSS per uid over live processes (approximate per-account usage)."""
    tick = os.sysconf('SC_CLK_TCK')
    page = os.sysconf('SC_PAGE_SIZE')
    out = {u: [0.0, 0] for u in uids.values()}
    rev = {v: k for k, v in uids.items()}
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        try:
            uid = os.stat('/proc/' + pid).st_uid
            if uid not in rev:
                continue
            f = open('/proc/%s/stat' % pid).read()
            parts = f[f.rindex(')') + 2:].split()
            ticks = int(parts[11]) + int(parts[12])
            rss = int(parts[21]) * page
        except (OSError, ValueError, IndexError):
            continue
        o = out[uid]
        o[0] += ticks / tick
        o[1] += rss
    return {rev[k]: v for k, v in out.items()}


def collect():
    """Run every minute by onwebs-panel-metrics.timer (as root)."""
    c = mdb()
    now_t = time.time()
    ts = int(now_t // 60 * 60)
    prev = st_get(c, 'prev', {})
    dt = now_t - prev.get('t', 0)
    cur = {'t': now_t}
    # cpu
    f = open('/proc/stat').readline().split()[1:]
    vals = [int(x) for x in f]
    idle = vals[3] + vals[4]
    total = sum(vals[:8])
    cur['cpu'] = [idle, total]
    cpu = None
    if 'cpu' in prev and total > prev['cpu'][1]:
        cpu = round(100.0 * (1 - (idle - prev['cpu'][0]) / (total - prev['cpu'][1])), 2)
    # memory, disk
    mem = {}
    for l in open('/proc/meminfo'):
        k, v = l.split(':', 1)
        mem[k] = int(v.split()[0]) * 1024
    sv = os.statvfs('/')
    disk_total = sv.f_blocks * sv.f_frsize
    disk_used = (sv.f_blocks - sv.f_bfree) * sv.f_frsize
    # network
    rx = tx = 0
    for l in open('/proc/net/dev').readlines()[2:]:
        name, data = l.split(':', 1)
        if name.strip() == 'lo':
            continue
        d = data.split()
        rx += int(d[0]); tx += int(d[8])
    cur['net'] = [rx, tx]
    # disk io (whole disks only)
    rd = wr = 0
    for l in open('/proc/diskstats'):
        p = l.split()
        if re.match(r'^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+)$', p[2]):
            rd += int(p[5]) * 512; wr += int(p[9]) * 512
    cur['io'] = [rd, wr]
    ok = 0 < dt < 600
    rate = lambda k, idx: round(max(0, (cur[k][idx] - prev[k][idx]) / dt), 1) if ok and k in prev else None
    c.execute('INSERT OR REPLACE INTO sys VALUES(?,0,?,?,?,?,?,?,?,?,?,?,?)',
              (ts, cpu if ok else None, round(os.getloadavg()[0], 2), mem['MemTotal'] - mem['MemAvailable'], mem['MemTotal'],
               mem['SwapTotal'] - mem['SwapFree'], disk_used, disk_total, rate('net', 0), rate('net', 1), rate('io', 0), rate('io', 1)))
    # services (cgroups)
    cur['units'] = {}
    for un, r in unit_cgroups(tracked_units()).items():
        cur['units'][un] = r[0]
        p0 = prev.get('units', {}).get(un)
        ucpu = round(max(0, (r[0] - p0) / 1e6 / dt * 100), 2) if ok and p0 is not None else None
        c.execute('INSERT OR REPLACE INTO unit VALUES(?,0,?,?,?)', (ts, un, ucpu, r[1]))
    # accounts (by uid)
    accts = reg()['accounts']
    uids = {}
    for u in accts:
        try:
            uids[u] = pwd.getpwnam(u).pw_uid
        except KeyError:
            pass
    usage = proc_by_uid(uids)
    cur['acct'] = {u: v[0] for u, v in usage.items()}
    disk_due = ts % 900 == 0 or not st_get(c, 'disk_seen')
    for u, (secs, rss) in usage.items():
        p0 = prev.get('acct', {}).get(u)
        acpu = round(max(0, (secs - p0) / dt * 100), 2) if ok and p0 is not None else None
        dk = None
        if disk_due:
            a = accts[u]
            home = acct_home(u, a)
            if a.get('volume') and os.path.ismount(home):
                s2 = os.statvfs(home)
                dk = (s2.f_blocks - s2.f_bfree) * s2.f_frsize
            else:
                pdu = run(['du', '-sxb', home], check=False, timeout=240)
                try:
                    dk = int(pdu.stdout.split()[0])
                except (ValueError, IndexError):
                    dk = None
        c.execute('INSERT OR REPLACE INTO acct VALUES(?,0,?,?,?,?)', (ts, u, acpu, rss, dk))
    if disk_due:
        st_set(c, 'disk_seen', 1)
    st_set(c, 'prev', cur)
    if ts % 300 == 0:
        try:
            box_quota_check()
        except Exception as e:
            st_set(c, 'box_err', '%s: %s' % (type(e).__name__, e))
    try:
        net_sample(c, ts)
    except Exception as e:
        st_set(c, 'net_err', '%s: %s' % (type(e).__name__, e))
    try:
        parse_traffic(c)
    except Exception as e:  # never let a bad log line stop the system metrics
        st_set(c, 'traffic_err', '%s: %s' % (type(e).__name__, e))
    rollup(c, ts)
    c.commit()
    c.close()


# ---------- whole-server network traffic (public interfaces, byte counters, survives reboots) ----------
NET_SKIP = re.compile(r'^(lo|docker\d*|veth.*|br-.*|virbr.*|tun.*|tap.*|wg.*|dummy.*|cni.*|flannel.*|kube.*|lxc.*|vnet.*)$')


def net_counters():
    out = {}
    for l in open('/proc/net/dev').readlines()[2:]:
        name, data = l.split(':', 1)
        name = name.strip()
        if NET_SKIP.match(name):
            continue
        d = data.split()
        out[name] = [int(d[0]), int(d[8])]
    return out


def local_hour(ts):
    off = time.localtime(ts).tm_gmtoff
    return (ts + off) // 3600 * 3600 - off


def net_add(c, ts, rx, tx):
    c.execute('INSERT INTO net(ts, r, rx, tx) VALUES(?,0,?,?) ON CONFLICT(r, ts) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx', (ts, rx, tx))
    c.execute('INSERT INTO net(ts, r, rx, tx) VALUES(?,1,?,?) ON CONFLICT(r, ts) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx', (local_hour(ts), rx, tx))
    c.execute('INSERT INTO netday(day, rx, tx) VALUES(?,?,?) ON CONFLICT(day) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx',
              (time.strftime('%Y-%m-%d', time.localtime(ts)), rx, tx))


def net_backfill(c, before):
    """Once: turn the per-minute rate samples the panel already kept (sys.rx/tx, bytes/s) into byte totals."""
    first_min = c.execute('SELECT MIN(ts) FROM sys WHERE r=0').fetchone()[0] or before
    rows = [(t, rx * 3600, tx * 3600) for t, rx, tx in c.execute('SELECT ts, rx, tx FROM sys WHERE r=1 AND ts<? AND rx IS NOT NULL', (first_min // 3600 * 3600,))]
    rows += [(t, rx * 60, tx * 60) for t, rx, tx in c.execute('SELECT ts, rx, tx FROM sys WHERE r=0 AND ts<? AND rx IS NOT NULL', (before,))]
    for t, rx, tx in rows:
        net_add(c, int(t), int(rx), int(tx))
    return min([r[0] for r in rows], default=before)


def net_sample(c, ts):
    cur = net_counters()
    prev = st_get(c, 'netc')
    st_set(c, 'netc', cur)
    if not st_get(c, 'net_since'):
        st_set(c, 'net_since', net_backfill(c, ts))
        return
    if prev is None:
        return
    rx = tx = 0
    for k, (r_, t_) in cur.items():
        p = prev.get(k)
        if p is None:
            continue   # new interface: start counting from the next sample
        rx += r_ - p[0] if r_ >= p[0] else r_   # counter reset (reboot, driver reload): count from zero
        tx += t_ - p[1] if t_ >= p[1] else t_
    net_add(c, ts, rx, tx)


def op_metrics_net(args, actor):
    c = mdb()
    try:
        now = int(time.time())
        def win(span, bucket, r):
            rows = [list(x) for x in c.execute('SELECT (ts/?)*? b, SUM(rx), SUM(tx) FROM net WHERE r=? AND ts>=? GROUP BY b ORDER BY b',
                                               (bucket, bucket, r, now - span))]
            return {'rows': rows, 'rx': sum(x[1] for x in rows), 'tx': sum(x[2] for x in rows), 'bucket': bucket, 'span': span}
        days = [list(x) for x in c.execute('SELECT day, rx, tx FROM netday ORDER BY day')]
        d30 = time.strftime('%Y-%m-%d', time.localtime(now - 29 * 86400))
        m30 = [[int(time.mktime(time.strptime(d, '%Y-%m-%d'))), rx, tx] for d, rx, tx in days if d >= d30]
        return {'h24': win(86400, 1800, 0), 'd7': win(7 * 86400, 3 * 3600, 1),
                'd30': {'rows': m30, 'rx': sum(x[1] for x in m30), 'tx': sum(x[2] for x in m30), 'bucket': 86400, 'span': 30 * 86400},
                'days': days, 'since': st_get(c, 'net_since'), 'ifaces': sorted(net_counters()), 'err': st_get(c, 'net_err')}
    finally:
        c.close()


def browser_of(ua):
    for k, rx in (('Edge', 'Edg/'), ('Opera', 'OPR/'), ('Samsung', 'SamsungBrowser'), ('Chrome', 'Chrome/'), ('Firefox', 'Firefox/'), ('Safari', 'Safari/')):
        if rx in ua:
            return k
    return 'سایر'


def parse_traffic(c):
    if not os.path.exists(TRAFFIC_LOG):
        return
    hm = host_map()
    subs = sub_hosts()
    pos = st_get(c, 'tr_pos', {})
    st = os.stat(TRAFFIC_LOG)
    chunks = []
    if pos.get('ino') and pos['ino'] != st.st_ino:
        old = TRAFFIC_LOG + '.1'
        if os.path.exists(old) and os.stat(old).st_ino == pos['ino']:
            chunks.append((old, pos.get('off', 0)))
        chunks.append((TRAFFIC_LOG, 0))
    else:
        off = pos.get('off', 0)
        if off > st.st_size:
            off = 0
        if not pos:
            off = max(0, st.st_size - 20 * 1024 * 1024)
        chunks.append((TRAFFIC_LOG, off))
    minute = {}
    days = {}
    vis = set()
    tops = {}
    def ingest(text, only=None):
        for line in text.splitlines():
            p = line.split('\t')
            if len(p) < 9:
                continue
            try:
                t = float(p[0]); status = int(p[2]); nbytes = int(p[3])
            except ValueError:
                continue
            host = p[1].lower().split(':')[0]
            hit = hm.get(host)
            if not hit:
                continue
            dom = hit[1]
            method, uri, ip, ua, ref = p[4], p[5], p[6], p[7], p[8]
            m_ts = int(t // 60 * 60)
            path_ = uri.split('?', 1)[0]
            dkey = time.strftime('%Y-%m-%d', time.localtime(t))
            bot = (ua in ('', '-')) or bool(BOT_RX.search(ua))
            pv = (not bot and method == 'GET' and 200 <= status < 400 and not ASSET_RX.search(path_) and not NOPV_RX.search(path_))
            keys = [dom]
            if dom in subs:
                sg = path_.split('/', 2)[1] if path_.startswith('/') and len(path_) > 1 else ''
                if sg in subs[dom]:
                    keys.append(dom + '/' + sg)
            for key in keys:
                row = minute.setdefault((m_ts, key), [0, 0, 0, 0, 0, 0])
                row[0] += 1; row[1] += nbytes; row[2] += pv; row[3] += bot; row[4] += 400 <= status < 500; row[5] += status >= 500
                dr = days.setdefault((dkey, key), [0, 0, 0, 0, 0, 0, 0])
                dr[0] += 1; dr[1] += nbytes; dr[2] += pv; dr[3] += bot; dr[4] += 400 <= status < 500; dr[5] += status >= 500
                if pv:
                    mob = bool(re.search(r'Mobile|Android|iPhone|iPad', ua))
                    dr[6] += mob
                    vis.add((dkey, key, hashlib.sha1(('%s|%s' % (ip, ua)).encode()).hexdigest()[:16]))
                    k = (dkey, key, 'p', path_[:150] or '/')
                    tops[k] = tops.get(k, 0) + 1
                    if ref not in ('', '-'):
                        rh = re.sub(r'^www\.', '', (urllib_host(ref) or ''))
                        if rh and rh != dom and hm.get(rh, (None, None))[1] != dom:
                            k = (dkey, key, 'r', rh[:100])
                            tops[k] = tops.get(k, 0) + 1
                    k = (dkey, key, 'b', browser_of(ua))
                    tops[k] = tops.get(k, 0) + 1
                elif status == 404 and not bot:
                    k = (dkey, key, 'e', path_[:150])
                    tops[k] = tops.get(k, 0) + 1

    end_off = 0
    seen = set(st_get(c, 'subs_seen', []))
    cur = {d + '/' + s_ for d, ss in subs.items() for s_ in ss}
    new = cur - seen
    if new and pos:
        cut = time.time() - 86400 * 40
        for old in sorted(glob.glob(TRAFFIC_LOG + '.*'), reverse=True) + [TRAFFIC_LOG]:
            try:
                if os.path.getmtime(old) < cut:
                    continue
                if old.endswith('.gz'):
                    import gzip
                    with gzip.open(old, 'rb') as g:
                        ingest(g.read(300 * 1024 * 1024).decode('utf-8', 'replace'), new)
                elif old == TRAFFIC_LOG:
                    with open(old, 'rb') as g:
                        ingest(g.read(chunks[-1][1] if chunks[-1][0] == TRAFFIC_LOG else 0).decode('utf-8', 'replace'), new)
                else:
                    with open(old, 'rb') as g:
                        ingest(g.read(300 * 1024 * 1024).decode('utf-8', 'replace'), new)
            except OSError:
                continue
    if cur != seen:
        st_set(c, 'subs_seen', sorted(cur))
    for path, off in chunks:
        with open(path, 'rb') as f:
            f.seek(off)
            data = f.read(200 * 1024 * 1024)
            last_nl = data.rfind(b'\n')
            if last_nl < 0:
                end_off = off
                continue
            data = data[:last_nl + 1]
            end_off = off + len(data)
        ingest(data.decode('utf-8', 'replace'))
    for (m_ts, dom), r in minute.items():
        c.execute('''INSERT INTO web VALUES(?,0,?,?,?,?,?,?,?) ON CONFLICT(r, host, ts) DO UPDATE SET req=req+excluded.req,
                     bytes=bytes+excluded.bytes, pv=pv+excluded.pv, bots=bots+excluded.bots, s4=s4+excluded.s4, s5=s5+excluded.s5''',
                  (m_ts, dom, *r))
    for (dk, dom), r in days.items():
        c.execute('''INSERT INTO day(day,host,req,bytes,pv,bots,s4,s5,mobile) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(day, host) DO UPDATE SET
                     req=req+excluded.req, bytes=bytes+excluded.bytes, pv=pv+excluded.pv, bots=bots+excluded.bots, s4=s4+excluded.s4,
                     s5=s5+excluded.s5, mobile=mobile+excluded.mobile''', (dk, dom, *r))
    c.executemany('INSERT OR IGNORE INTO vis VALUES(?,?,?)', list(vis))
    for (dk, dom) in {(v[0], v[1]) for v in vis}:
        n = c.execute('SELECT COUNT(*) FROM vis WHERE day=? AND host=?', (dk, dom)).fetchone()[0]
        c.execute('UPDATE day SET uv=? WHERE day=? AND host=?', (n, dk, dom))
    for (dk, dom, kind, k), n in tops.items():
        c.execute('INSERT INTO top VALUES(?,?,?,?,?) ON CONFLICT(day,host,kind,k) DO UPDATE SET n=n+excluded.n', (dk, dom, kind, k, n))
    st_set(c, 'tr_pos', {'ino': st.st_ino, 'off': end_off if chunks[-1][0] == TRAFFIC_LOG else 0})


def urllib_host(u):
    m = re.match(r'^[a-z][a-z0-9+.-]*://([^/:?#]+)', u, re.I)
    return m.group(1).lower() if m else None


def rollup(c, ts):
    """Hourly rows (r=1) from minute rows; prune old data. Idempotent per hour."""
    last = st_get(c, 'rolled', 0)
    hour_now = ts // 3600 * 3600
    start = max(last, hour_now - 72 * 3600) if last else hour_now - 72 * 3600
    h = start
    while h < hour_now:
        e = h + 3600
        c.execute('''INSERT OR REPLACE INTO sys SELECT ?,1,AVG(cpu),AVG(load),AVG(mem),MAX(mem_total),AVG(swap),MAX(disk),MAX(disk_total),
                     AVG(rx),AVG(tx),AVG(rd),AVG(wr) FROM sys WHERE r=0 AND ts>=? AND ts<? HAVING COUNT(*)>0''', (h, h, e))
        c.execute('INSERT OR REPLACE INTO unit SELECT ?,1,name,AVG(cpu),AVG(mem) FROM unit WHERE r=0 AND ts>=? AND ts<? GROUP BY name', (h, h, e))
        c.execute('INSERT OR REPLACE INTO acct SELECT ?,1,name,AVG(cpu),AVG(mem),MAX(disk) FROM acct WHERE r=0 AND ts>=? AND ts<? GROUP BY name', (h, h, e))
        c.execute('''INSERT OR REPLACE INTO web SELECT ?,1,host,SUM(req),SUM(bytes),SUM(pv),SUM(bots),SUM(s4),SUM(s5) FROM web
                     WHERE r=0 AND ts>=? AND ts<? GROUP BY host''', (h, h, e))
        h = e
    st_set(c, 'rolled', hour_now)
    if ts % 3600 < 60:   # hourly housekeeping
        trash_autopurge()
        c.execute('DELETE FROM sys WHERE r=0 AND ts<?', (ts - 3 * 86400,))
        c.execute('DELETE FROM unit WHERE r=0 AND ts<?', (ts - 3 * 86400,))
        c.execute('DELETE FROM acct WHERE r=0 AND ts<?', (ts - 3 * 86400,))
        c.execute('DELETE FROM web WHERE r=0 AND ts<?', (ts - 3 * 86400,))
        c.execute('DELETE FROM net WHERE r=0 AND ts<?', (ts - 3 * 86400,))
        for t in ('sys', 'unit', 'acct', 'web'):
            c.execute('DELETE FROM %s WHERE r=1 AND ts<?' % t, (ts - 800 * 86400,))
        yday = time.strftime('%Y-%m-%d', time.localtime(ts - 2 * 86400))
        c.execute('DELETE FROM vis WHERE day<?', (yday,))
        # keep the 40 biggest entries per day/site/kind once a day is over
        today = time.strftime('%Y-%m-%d', time.localtime(ts))
        c.execute('''DELETE FROM top WHERE day<? AND rowid IN (SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER
                     (PARTITION BY day, host, kind ORDER BY n DESC) rn FROM top WHERE day<?) WHERE rn>40)''', (today, today))
        c.execute('DELETE FROM top WHERE day<?', (time.strftime('%Y-%m-%d', time.localtime(ts - 400 * 86400)),))


# ---------- metrics queries ----------
def rng(args):
    r = args.get('range', '24h')
    if r not in RANGES:
        raise Bad('invalid range')
    return r, RANGES[r]


def series(c, sql_cols, table, where, params, span, bucket, res, agg='AVG'):
    since = int(time.time()) - span
    cols = ', '.join('%s(%s)' % (agg if not isinstance(x, tuple) else x[0], x if not isinstance(x, tuple) else x[1]) for x in sql_cols)
    q = 'SELECT (ts/%d)*%d AS b, %s FROM %s WHERE r=? AND ts>=? %s GROUP BY b ORDER BY b' % (bucket, bucket, cols, table, where)
    return [list(r) for r in c.execute(q, (res, since, *params))]


def linfit(pts):
    """Least squares on [(x, y)]; returns slope per x-unit, or None."""
    pts = [(x, y) for x, y in pts if y is not None]
    n = len(pts)
    if n < 2:
        return None
    mx = sum(p[0] for p in pts) / n
    my = sum(p[1] for p in pts) / n
    den = sum((p[0] - mx) ** 2 for p in pts)
    if den == 0:
        return None
    return sum((p[0] - mx) * (p[1] - my) for p in pts) / den


def disk_forecast(rows, total):
    """rows: [(ts, used)] newest last. Days until full at the recent growth rate."""
    rows = [(t, v) for t, v in rows if v is not None]
    if len(rows) < 3 or not total:
        return None
    span_h = (rows[-1][0] - rows[0][0]) / 3600
    gaps = [rows[i + 1][0] - rows[i][0] for i in range(len(rows) - 1)]
    if len(rows) >= 4 and min(gaps) >= 20 * 3600:
        # daily points: median day-to-day change, so one-off jumps (a migration copy, a big cleanup) don't set the trend
        d = sorted((rows[i + 1][1] - rows[i][1]) / (gaps[i] / 86400) for i in range(len(gaps)))
        slope = d[len(d) // 2] if len(d) % 2 else (d[len(d) // 2 - 1] + d[len(d) // 2]) / 2
    else:
        slope = linfit([(t / 86400, v) for t, v in rows])   # bytes/day
    used = rows[-1][1]
    out = {'used': used, 'total': total, 'per_day': slope, 'span_h': round(span_h, 1), 'confidence': 'high' if span_h >= 24 * 7 else ('mid' if span_h >= 48 else 'low')}
    if slope and slope > 1024 * 1024:   # growing more than 1 MB/day
        out['days_left'] = max(0, int((total - used) / slope))
    return out


def op_metrics_sys(args, actor):
    r, (span, bucket, res) = rng(args)
    c = mdb()
    try:
        cpus = os.cpu_count()
        s_ = series(c, ['cpu', 'load', 'mem', 'mem_total', 'swap', 'disk', 'disk_total', 'rx', 'tx', 'rd', 'wr'], 'sys', '', (), span, bucket, res)
        cpu_max = series(c, [('MAX', 'cpu')], 'sys', '', (), span, bucket, res)
        latest_u = c.execute('SELECT MAX(ts) FROM unit WHERE r=0').fetchone()[0] or 0
        units = [{'unit': n, 'cpu': cp, 'mem': m} for n, cp, m in c.execute('SELECT name, cpu, mem FROM unit WHERE r=0 AND ts=? ORDER BY mem DESC', (latest_u,))]
        since = int(time.time()) - span
        uavg = {n: (cp, m, mx) for n, cp, m, mx in c.execute(
            'SELECT name, AVG(cpu), AVG(mem), MAX(mem) FROM unit WHERE r=? AND ts>=? GROUP BY name', (res, since))}
        for u in units:
            a = uavg.get(u['unit'])
            if a:
                u['cpu_avg'], u['mem_avg'], u['mem_max'] = a
        latest_a = c.execute('SELECT MAX(ts) FROM acct WHERE r=0').fetchone()[0] or 0
        accts = {n: {'cpu': cp, 'mem': m} for n, cp, m in c.execute('SELECT name, cpu, mem FROM acct WHERE r=0 AND ts=?', (latest_a,))}
        for n, cp, m in c.execute('SELECT name, AVG(cpu), AVG(mem) FROM acct WHERE r=? AND ts>=? GROUP BY name', (res, since)):
            accts.setdefault(n, {}).update({'cpu_avg': cp, 'mem_avg': m})
        for n, dk in c.execute('SELECT name, disk FROM acct WHERE r=0 AND disk IS NOT NULL AND ts=(SELECT MAX(ts) FROM acct a2 WHERE a2.name=acct.name AND a2.r=0 AND a2.disk IS NOT NULL)'):
            accts.setdefault(n, {})['disk'] = dk
        day0 = time.strftime('%Y-%m-%d', time.localtime(since))
        hm = host_map()
        sites = []
        for host, req, by, pv, uv, s5 in c.execute('SELECT host, SUM(req), SUM(bytes), SUM(pv), SUM(uv), SUM(s5) FROM day WHERE day>=? GROUP BY host ORDER BY SUM(pv) DESC', (day0,)):
            if host not in hm:
                continue   # domain no longer on this server
            sites.append({'host': host, 'acct': hm.get(host, ('-',))[0], 'req': req, 'bytes': by, 'pv': pv, 'uv': uv, 's5': s5})
        for st in sites:
            accts.setdefault(st['acct'], {})
            accts[st['acct']]['bytes'] = accts[st['acct']].get('bytes', 0) + st['bytes']
            accts[st['acct']]['pv'] = accts[st['acct']].get('pv', 0) + st['pv']
        web = series(c, [('SUM', 'req'), ('SUM', 'bytes'), ('SUM', 'pv'), ('SUM', 's5')], 'web', "AND instr(host, '/')=0", (), span, bucket, res)
        # forecasts and capacity, always from the longest history available
        drow = [(t, v) for t, v in c.execute('SELECT (ts/86400)*86400, MAX(disk) FROM sys WHERE r=1 AND ts>=? GROUP BY ts/86400 ORDER BY 1', (int(time.time()) - 30 * 86400,))]
        if len(drow) < 3:
            drow = [(t, v) for t, v in c.execute('SELECT ts, disk FROM sys WHERE r=1 ORDER BY ts')] or [(t, v) for t, v in c.execute('SELECT ts, disk FROM sys WHERE r=0 AND ts % 600 = 0 ORDER BY ts')]
        st = os.statvfs('/')
        fc = {'disk': disk_forecast(drow, st.f_blocks * st.f_frsize)}
        w = int(time.time()) - 7 * 86400
        cpu7 = [x[0] for x in c.execute('SELECT cpu FROM sys WHERE r=0 AND cpu IS NOT NULL AND ts>=? ORDER BY cpu', (w,))]
        mem7 = [x[0] for x in c.execute('SELECT mem FROM sys WHERE r=0 AND ts>=? ORDER BY mem', (w,))]
        hist_h = (time.time() - (c.execute('SELECT MIN(ts) FROM sys').fetchone()[0] or time.time())) / 3600
        mem = {}
        for l in open('/proc/meminfo'):
            k, v = l.split(':', 1)
            mem[k] = int(v.split()[0]) * 1024
        pct = lambda arr, q: arr[min(len(arr) - 1, int(len(arr) * q))] if arr else None
        fc['cpu'] = {'p95': pct(cpu7, .95), 'avg': (sum(cpu7) / len(cpu7)) if cpu7 else None, 'max': cpu7[-1] if cpu7 else None, 'cores': cpus}
        fc['mem'] = {'p95': pct(mem7, .95), 'max': mem7[-1] if mem7 else None, 'total': mem['MemTotal'],
                     'swap_used': mem['SwapTotal'] - mem['SwapFree'], 'swap_total': mem['SwapTotal']}
        tw = c.execute("SELECT SUM(pv), SUM(bytes) FROM day WHERE instr(host, '/')=0 AND day>=?", (time.strftime('%Y-%m-%d', time.localtime(time.time() - 6 * 86400)),)).fetchone()
        lw = c.execute("SELECT SUM(pv), SUM(bytes) FROM day WHERE instr(host, '/')=0 AND day>=? AND day<?", (time.strftime('%Y-%m-%d', time.localtime(time.time() - 13 * 86400)),
                                                                                  time.strftime('%Y-%m-%d', time.localtime(time.time() - 6 * 86400)))).fetchone()
        fc['traffic'] = {'this_week_pv': tw[0], 'this_week_bytes': tw[1], 'last_week_pv': lw[0], 'last_week_bytes': lw[1]}
        fc['history_h'] = round(hist_h, 1)
        return {'range': r, 'bucket': bucket, 'cpus': cpus, 'sys': s_, 'cpu_max': cpu_max, 'units': units, 'accts': accts, 'sites': sites,
                'web': web, 'forecast': fc, 'traffic_err': st_get(c, 'traffic_err')}
    finally:
        c.close()


def op_metrics_acct(args, actor):
    u, a = acct(args)
    r, (span, bucket, res) = rng(args)
    names = [d['name'] for d in a['domains']]
    host = args.get('host') or ''
    if host and host not in names and not (host.split('/', 1)[0] in names and RE_SUB.match(host.split('/', 1)[-1] or '-')):
        raise Bad('domain not in this account')
    hosts = [host] if host else names
    c = mdb()
    try:
        since = int(time.time()) - span
        res_ = series(c, ['cpu', 'mem'], 'acct', 'AND name=?', (u,), span, bucket, res)
        disk = series(c, [('MAX', 'disk')], 'acct', 'AND name=? AND disk IS NOT NULL', (u,), span, max(bucket, 3600 if res else 900), res)
        ph = ','.join('?' * len(hosts))
        web = series(c, [('SUM', 'req'), ('SUM', 'bytes'), ('SUM', 'pv'), ('SUM', 's4'), ('SUM', 's5')], 'web', 'AND host IN (%s)' % ph, tuple(hosts), span, bucket, res)
        day0 = time.strftime('%Y-%m-%d', time.localtime(since))
        days = [list(x) for x in c.execute('SELECT day, SUM(pv), SUM(uv), SUM(req), SUM(bytes), SUM(bots), SUM(s4), SUM(s5), SUM(mobile) FROM day WHERE host IN (%s) AND day>=? GROUP BY day ORDER BY day' % ph, (*hosts, day0))]
        per = [list(x) for x in c.execute('SELECT host, SUM(pv), SUM(uv), SUM(req), SUM(bytes), SUM(s5) FROM day WHERE host IN (%s) AND day>=? GROUP BY host ORDER BY SUM(pv) DESC' % ph, (*hosts, day0))]
        tops = {}
        for kind in ('p', 'r', 'b', 'e'):
            tops[kind] = [list(x) for x in c.execute('SELECT %s, SUM(n) FROM top WHERE host IN (%s) AND day>=? AND kind=? GROUP BY 1 ORDER BY 2 DESC LIMIT 15'
                                                    % ('host || k' if not host and kind in ('p', 'e') and len(hosts) > 1 else 'k', ph), (*hosts, day0, kind))]
        month0 = time.strftime('%Y-%m-01')
        mb = c.execute('SELECT SUM(bytes), SUM(pv) FROM day WHERE host IN (%s) AND day>=?' % ','.join('?' * len(names)), (*names, month0)).fetchone()
        drows = [(t, v) for t, v in c.execute('SELECT (ts/86400)*86400, MAX(disk) FROM acct WHERE r=1 AND name=? AND disk IS NOT NULL GROUP BY 1 ORDER BY 1', (u,))]
        if len(drows) < 3:
            drows = [(t, v) for t, v in c.execute('SELECT ts, disk FROM acct WHERE name=? AND disk IS NOT NULL ORDER BY ts', (u,))]
        v = acct_view(u, a)
        total = v.get('disk_total') or (plan_of(a) or {}).get('disk_gb', 0) * 1024 ** 3
        return {'range': r, 'bucket': bucket, 'res': res_, 'disk': disk, 'web': web, 'days': days, 'per': per, 'tops': tops,
                'month_bytes': mb[0] or 0, 'month_pv': mb[1] or 0, 'forecast': disk_forecast(drows, total) if total else None,
                'disk_used': v.get('disk_used'), 'disk_total': v.get('disk_total'), 'plan': plan_of(a), 'hosts': names}
    finally:
        c.close()


def op_metrics_spark(args, actor):
    """Small 24h series for the dashboard."""
    c = mdb()
    try:
        return {'sys': series(c, ['cpu', 'mem', 'mem_total', 'rx', 'tx'], 'sys', '', (), 86400, 900, 0),
                'web': series(c, [('SUM', 'pv'), ('SUM', 'req')], 'web', "AND instr(host, '/')=0", (), 86400, 900, 0),
                'today': c.execute("SELECT SUM(pv), SUM(uv), SUM(req), SUM(bytes) FROM day WHERE instr(host, '/')=0 AND day=?", (time.strftime('%Y-%m-%d'),)).fetchone()}
    finally:
        c.close()


def op_metrics_rows(args, actor):
    """Small per-row series for list pages: visits per domain, CPU/RAM per account and per service (zero-filled buckets)."""
    rng = args.get('range') or '24h'
    if rng not in ('24h', '7d'):
        raise Bad('invalid range')
    span, bucket, res = (86400, 3600, 0) if rng == '24h' else (7 * 86400, 4 * 3600, 1)
    only = args.get('user')
    accts = reg()['accounts']
    if only:
        acct(args)
        accts = {only: accts[only]}
    hosts = {d['name'] for a in accts.values() for d in a['domains']}
    units = {d['unit'] for a in accts.values() for d in a['domains'] if d.get('unit')}
    now = int(time.time())
    first = (now - span) // bucket * bucket
    keys = list(range(first + bucket, now // bucket * bucket + bucket, bucket))
    idx = {k: i for i, k in enumerate(keys)}

    def fill(rows, pick):
        out = {}
        for r in rows:
            i = idx.get(r[0])
            if i is None:
                continue
            for name, v in pick(r):
                out.setdefault(name, [0] * len(keys))[i] = v or 0
        return out
    c = mdb()
    try:
        since = keys[0]
        w = c.execute('SELECT (ts/?)*? b, host, SUM(pv), SUM(req), SUM(bytes), SUM(s5) FROM web WHERE r=? AND ts>=? GROUP BY b, host', (bucket, bucket, res, since)).fetchall()
        w = [r for r in w if r[1].split('/', 1)[0] in hosts]
        pv = fill(w, lambda r: [(r[1], r[2])])
        tot = {}
        for r in w:
            x = tot.setdefault(r[1], [0, 0, 0, 0])
            for j in range(4):
                x[j] += r[2 + j] or 0
        a = c.execute('SELECT (ts/?)*? b, name, AVG(cpu), AVG(mem) FROM acct WHERE r=? AND ts>=? GROUP BY b, name', (bucket, bucket, res, since)).fetchall()
        a = [r for r in a if r[1] in accts]
        u = c.execute('SELECT (ts/?)*? b, name, AVG(cpu), AVG(mem) FROM unit WHERE r=? AND ts>=? GROUP BY b, name', (bucket, bucket, res, since)).fetchall()
        u = [r for r in u if r[1] in units or not only]
        last = {}
        for tbl, names in (('acct', accts), ('unit', units)):
            for name, cpu, mem in c.execute('SELECT name, cpu, mem FROM %s WHERE r=0 AND ts=(SELECT MAX(ts) FROM %s WHERE r=0)' % (tbl, tbl)):
                if name in names or (tbl == 'unit' and not only):
                    last[tbl + ':' + name] = [round(cpu or 0, 2), mem or 0]
        return {'range': rng, 'bucket': bucket, 'n': len(keys), 'hosts': pv, 'host_tot': tot,
                'acct_cpu': fill(a, lambda r: [(r[1], round(r[2] or 0, 2))]), 'acct_mem': fill(a, lambda r: [(r[1], int(r[3] or 0))]),
                'unit_cpu': fill(u, lambda r: [(r[1], round(r[2] or 0, 2))]), 'unit_mem': fill(u, lambda r: [(r[1], int(r[3] or 0))]),
                'last': last}
    finally:
        c.close()


# ---------- hosting plans ----------
PLAN_INT = {'disk_gb': (1, 2000), 'ram_mb': (128, 65536), 'cpu_pct': (10, 3200), 'domains': (1, 500), 'dbs': (0, 500),
            'mailboxes': (0, 5000), 'mail_mb': (10, 102400), 'apps': (0, 50), 'traffic_gb': (0, 100000)}


def plans():
    return load_json(PLANS, {'plans': {}})['plans']


def plan_of(a):
    p = a.get('plan')
    return dict(plans().get(p, {}), slug=p) if p and p in plans() else None


def limit(a, key):
    p = plan_of(a)
    return p.get(key) if p else None


def op_plan_list(args, actor):
    used = {}
    for u, a in reg()['accounts'].items():
        if a.get('plan'):
            used[a['plan']] = used.get(a['plan'], 0) + 1
    return {k: dict(v, slug=k, used=used.get(k, 0)) for k, v in plans().items()}


def op_plan_save(args, actor):
    slug = s(args, 'slug', RE_SLUG)
    p = {'name': s(args, 'name', RE_LABEL), 'price': s(args, 'price', re.compile(r'^[^\x00-\x1f<>"\'`\\]{0,60}$'), optional=True) or '',
         'terminal': bool(args.get('terminal')), 'node': bool(args.get('node', True))}
    for k, (lo, hi) in PLAN_INT.items():
        p[k] = i(args, k, lo, hi)
    allp = load_json(PLANS, {'plans': {}})
    allp['plans'][slug] = p
    write_cfg(PLANS, json.dumps(allp, ensure_ascii=False, indent=1), 0o640)
    for u, a in reg()['accounts'].items():   # re-apply limits to accounts already on this plan
        if a.get('plan') == slug:
            apply_limits(u, a)
    return p


def op_plan_delete(args, actor):
    slug = s(args, 'slug', RE_SLUG)
    if any(a.get('plan') == slug for a in reg()['accounts'].values()):
        raise Bad('plan in use')
    allp = load_json(PLANS, {'plans': {}})
    allp['plans'].pop(slug, None)
    write_cfg(PLANS, json.dumps(allp, ensure_ascii=False, indent=1), 0o640)
    return True


SLICE_TMPL = """# OnWebs panel: resource limits for account {user} (plan: {plan})
[Unit]
Description=OnWebs account {user}
Before=slices.target

[Slice]
{limits}"""


def slice_name(u):
    return 'onwebs-u-%s.slice' % u


def apply_limits(u, a):
    """Write the account's systemd slice (Node apps + terminal share it) and size its PHP pools from the plan."""
    p = plan_of(a)
    lim = ''
    if p:
        lim = 'MemoryMax=%dM\nMemoryHigh=%dM\nCPUQuota=%d%%\nTasksMax=%d\n' % (p['ram_mb'], int(p['ram_mb'] * .9), p['cpu_pct'], 64 + p['ram_mb'] // 8)
        if a.get('box'):   # web, PHP, apps, cron and shells all live in this slice; own sites of the company win when the server is busy
            lim = lim.replace('TasksMax=%d' % (64 + p['ram_mb'] // 8), 'TasksMax=400') + 'MemorySwapMax=%dM\nCPUWeight=50\nIOWeight=50\n' % (p['ram_mb'] // 2)
    path = '/etc/systemd/system/' + slice_name(u)
    txt = SLICE_TMPL.format(user=u, plan=(p or {}).get('slug', '-'), limits=lim)
    if not os.path.exists(path) or open(path).read() != txt:
        write_cfg(path, txt)
        run(['systemctl', 'daemon-reload'])
        if lim:
            run(['systemctl', 'set-property', '--runtime', slice_name(u)] + [x for x in lim.split('\n') if x], check=False)
    if p and a.get('box'):
        box_php_size(u, p['ram_mb'])
    elif p and not a.get('system'):
        children = max(4, min(40, p['ram_mb'] // 64))
        for ver in PHP_VERSIONS:
            f = '/etc/php/%s/fpm/pool.d/%s.conf' % (ver, u)
            if os.path.exists(f):
                txt = open(f).read()
                t2 = re.sub(r'^pm\.max_children\s*=.*$', 'pm.max_children = %d' % children, txt, flags=re.M)
                if t2 != txt:
                    write_cfg(f, t2)
                    reload_fpm(ver)


def op_acct_set_plan(args, actor):
    u, a = acct(args)
    slug = args.get('plan') or ''
    if a.get('box') and not slug:
        raise Bad('a container needs a plan')
    if slug:
        s(args, 'plan', RE_SLUG)
        if slug not in plans():
            raise Bad('unknown plan')
        p = plans()[slug]
        if a.get('volume'):
            cur = os.path.getsize(a['volume'])
            if p['disk_gb'] * 1024 ** 3 > cur:
                op_acct_resize({'user': u, 'quota_gb': p['disk_gb']}, actor)
    r = reg()
    if slug:
        r['accounts'][u]['plan'] = slug
    else:
        r['accounts'][u].pop('plan', None)
    save_reg(r)
    apply_limits(u, r['accounts'][u])
    return plan_of(r['accounts'][u])


def check_limit(a, key, count):
    lim = limit(a, key)
    if lim is not None and count >= lim:
        raise Bad('plan limit reached: ' + key)


# ---------- DNS check (is the customer's domain pointed at this server?) ----------
def server_ips():
    ips = set()
    p = run(['ip', '-o', 'addr', 'show', 'scope', 'global'], check=False)
    for m in re.finditer(r'inet6?\s+([0-9a-fA-F:.]+)/', p.stdout.decode()):
        ips.add(m.group(1))
    return ips


def resolve(name):
    """A records as the world sees them: ask public resolvers directly (the local stub cache can hold stale answers after a move)."""
    for srv in ('8.8.8.8', '1.1.1.1', '217.218.155.155'):
        try:
            p = subprocess.run(['dig', '+short', '+time=2', '+tries=1', 'A', name, '@' + srv], capture_output=True, text=True, timeout=6)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if p.returncode == 0:
            ips = sorted({x for x in p.stdout.split() if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', x)})
            return ips
    try:
        return sorted({x[4][0] for x in socket.getaddrinfo(name, None, socket.AF_INET, proto=socket.IPPROTO_TCP)})
    except OSError:
        return []


def op_dns_check(args, actor):
    u, a = acct(args)
    mine = server_ips()
    out = {}
    for d in a['domains']:
        n = d['name']
        r1, r2 = resolve(n), resolve('www.' + n)
        out[n] = {'a': r1, 'www': r2, 'ok': bool(r1) and all(x in mine for x in r1), 'www_ok': bool(r2) and all(x in mine for x in r2)}
    return {'domains': out, 'server_ips': sorted(x for x in mine if ':' not in x) or sorted(mine)}


# ---------- Node apps ----------
APP_UNIT = """# OnWebs panel: Node app {domain} (account {user}). Edit from the panel; manual edits are overwritten.
[Unit]
Description=OnWebs Node app {domain} ({user})
After=network-online.target mariadb.service
Wants=network-online.target
RequiresMountsFor=/home/{user}
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
User={user}
Group={user}
Slice={slice}
WorkingDirectory=/home/{user}/{dir}
EnvironmentFile={envfile}
Environment=PATH={node}/bin:/usr/local/bin:/usr/bin:/bin HOME=/home/{user}
ExecStart={exec}
Restart=always
RestartSec=3
MemoryMax={mem}M
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=tmpfs
BindPaths=/home/{user}
ReadWritePaths=/home/{user}
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
StandardOutput=append:/home/{user}/logs/{slug}.log
StandardError=append:/home/{user}/logs/{slug}.log

[Install]
WantedBy=multi-user.target
"""

APP_NGINX = """# {slug} — OnWebs panel Node app {domain} ({user}) -> 127.0.0.1:{port}. HTTP until SSL is issued from the panel.
server {{
    listen 80;
    listen [::]:80;
    server_name {names};
    access_log /var/log/nginx/{slug}.access.log;
    include snippets/onwebs-traffic.conf;
    error_log  /var/log/nginx/{slug}.error.log warn;
    client_max_body_size 128m;
    limit_conn onwebs_conn 80;
    location ^~ /.well-known/acme-challenge/ {{ root /var/www/letsencrypt; default_type text/plain; }}
    error_page 502 503 504 /__maintenance.html;
    location = /__maintenance.html {{ root /var/www/onwebs-maintenance; try_files /index.html =503; internal; add_header Retry-After 120 always; }}
    location / {{
        limit_req zone=onwebs_app burst=80 nodelay;
        proxy_pass http://127.0.0.1:{port};
        include snippets/onwebs-proxy.conf;
    }}
}}
"""

HELLO_APP = """// Sample app created by the OnWebs panel. Replace with your own code (upload a zip in the file manager), then restart.
const http = require('http');
const port = process.env.PORT || 3000;
http.createServer((req, res) => {
  res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8'});
  res.end('<!doctype html><meta charset="utf-8"><h1 style="font-family:sans-serif">{domain}</h1><p>Node ' + process.version + '</p>');
}).listen(port, '127.0.0.1');
"""


def node_versions():
    out = {}
    for r in NODE_ROOTS:
        if os.path.exists(r + '/bin/node'):
            p = run([r + '/bin/node', '--version'], check=False)
            out[r] = p.stdout.decode().strip()
    return out


def app_slug(u, d):
    return ('ow-app-%s-%s' % (u, re.sub(r'[^a-z0-9]+', '-', d)))[:90].rstrip('-')


def used_ports():
    ports = set()
    for a in reg()['accounts'].values():
        for d in a['domains']:
            if d.get('port'):
                ports.add(int(d['port']))
    p = run(['ss', '-ltnH'], check=False)
    for m in re.finditer(r':(\d+)\s', p.stdout.decode()):
        ports.add(int(m.group(1)))
    return ports


def app_entry(a, d):
    x = domain_of(a, d)
    if x.get('type') != 'node' or not x.get('unit'):
        raise Bad('not a Node app')
    return x


def unit_props(unit):
    p = run(['systemctl', 'show', unit, '-p', 'ActiveState,SubState,ActiveEnterTimestamp,NRestarts,MemoryCurrent,MainPID,UnitFileState,EnvironmentFiles,StandardOutput,FragmentPath'], check=False)
    out = {}
    for l in p.stdout.decode().splitlines():
        if '=' in l:
            k, v = l.split('=', 1)
            out[k] = v
    return out


def app_files(u, x):
    """(env file, log file, unit props) of an app, also for apps set up by hand before the panel (onwebs-node@*, *-node)."""
    pr = unit_props(x['unit'])
    env = x.get('envfile')
    if not env:
        m = re.match(r'^(/\S+)', pr.get('EnvironmentFiles', ''))
        env = m.group(1) if m else None
    log = None
    frag = pr.get('FragmentPath') or ''
    txt = open(frag).read() if frag and os.path.exists(frag) else ''
    m = re.search(r'^StandardOutput=append:(\S+)', txt, re.M)
    if m:
        log = m.group(1).replace('%i', x['unit'].split('@', 1)[1] if '@' in x['unit'] else '')
    return env, log, pr


def read_env(path):
    out = []
    try:
        for l in open(path, encoding='utf-8'):
            l = l.rstrip('\n')
            if l.strip() and not l.lstrip().startswith('#') and '=' in l:
                k, v = l.split('=', 1)
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in '"\'':
                    v = v[1:-1]
                out.append([k.strip(), v])
    except OSError:
        pass
    return out


def env_text(pairs):
    lines = ['# managed by the OnWebs panel']
    for k, v in pairs:
        lines.append('%s="%s"' % (k, v.replace('\\', '\\\\').replace('"', '\\"')))
    return '\n'.join(lines) + '\n'


def tail_file(path, n=200):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return []
    with os.fdopen(fd, 'rb') as f:
        f.seek(0, 2); size = f.tell()
        f.seek(max(0, size - 128 * 1024))
        return f.read().decode('utf-8', 'replace').splitlines()[-n:]


def write_app_unit(u, x):
    node = x.get('node') or NODE_ROOTS[0]
    entry = x.get('entry') or 'app.js'
    exe = ('%s/bin/npm start' % node) if entry == 'npm start' else ('%s/bin/node -r %s %s' % (node, LISTEN_PORT_CJS, entry))
    txt = APP_UNIT.format(domain=x['name'], user=u, slice=slice_name(u), dir=x['dir'], envfile=x['envfile'], node=node, exec=exe,
                          mem=x.get('mem_mb', 512), slug=x['slug'])
    if reg()['accounts'].get(u, {}).get('box'):
        txt = box_app_unit(u, x, txt)
    write_cfg('/etc/systemd/system/%s.service' % x['unit'], txt)
    run(['systemctl', 'daemon-reload'])


NODE_RESTART = '/usr/local/lib/onwebs-panel/node-restart'


def restart_watch(unit, on):
    """tmp/restart.txt watcher (onwebs-node-restart@<inst>.path) for a Node app unit; never fails the caller."""
    inst = unit[len('onwebs-node@'):] if unit.startswith('onwebs-node@') else unit
    inst = inst[:-8] if inst.endswith('.service') else inst
    if os.path.exists(NODE_RESTART) and re.match(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$', inst):
        run([NODE_RESTART, 'enable' if on else 'disable', inst], check=False, timeout=60)


def op_app_list(args, actor):
    u, a = acct(args)
    out = []
    for x in a['domains']:
        if x.get('type') != 'node' or not x.get('unit'):
            continue
        env, log, pr = app_files(u, x)
        cg = cg_read(x['unit'])
        out.append({'name': x['name'], 'unit': x['unit'], 'port': x.get('port'), 'dir': x.get('dir') or x.get('docroot'),
                    'entry': x.get('entry'), 'mem_mb': x.get('mem_mb'), 'node': x.get('node'), 'managed': bool(x.get('managed')),
                    'state': pr.get('ActiveState'), 'sub': pr.get('SubState'), 'since': pr.get('ActiveEnterTimestamp'),
                    'restarts': pr.get('NRestarts'), 'enabled': pr.get('UnitFileState'), 'mem': cg[1] if cg else None,
                    'env_editable': bool(env), 'log': bool(log)})
    return {'apps': out, 'node': node_versions(), 'limit_apps': limit(a, 'apps'), 'limit_ram': limit(a, 'ram_mb'),
            'node_allowed': (plan_of(a) or {}).get('node', True)}


def op_app_get(args, actor):
    u, a = acct(args)
    x = app_entry(a, s(args, 'domain', RE_DOMAIN))
    env, log, pr = app_files(u, x)
    return {'env': read_env(env) if env else None, 'log': tail_file(log, i(args, 'lines', 20, 1000) if 'lines' in args else 200) if log and not os.path.islink(os.path.dirname(log)) else
            run(['journalctl', '-u', x['unit'], '-n', '200', '--no-pager', '-o', 'short-iso'], check=False).stdout.decode('utf-8', 'replace').splitlines()}


def op_app_create(args, actor):
    u, a = acct(args)
    if a.get('suspended'):
        raise Bad('account is suspended')
    p = plan_of(a)
    if p and not p.get('node', True):
        raise Bad('plan does not include Node apps')
    apps = [x for x in a['domains'] if x.get('type') == 'node']
    check_limit(a, 'apps', len(apps))
    check_limit(a, 'domains', len(a['domains']))
    d = s(args, 'domain', RE_DOMAIN)
    check_new_domain(d)
    rel = s(args, 'dir', RE_DOCROOT)
    if '..' in rel.split('/') or rel in ('logs', 'tmp'):
        raise Bad('invalid docroot')
    entry = s(args, 'entry', None, 100)
    if entry != 'npm start' and (not RE_ENTRY.match(entry) or '..' in entry.split('/')):
        raise Bad('invalid entry')
    mem = i(args, 'mem_mb', 64, 16384)
    ram = limit(a, 'ram_mb')
    if ram is not None:
        mem = min(mem, ram)
    node = args.get('node') or NODE_ROOTS[0]
    if node not in node_versions():
        raise Bad('invalid node version')
    taken = used_ports()
    port = next((pt for pt in range(3100, 4000) if pt not in taken), None)
    if not port:
        raise Bad('no free port')
    slug = app_slug(u, d)

    def mk(home, rel_, entry_, dom):
        pth = confine(home, rel_)
        os.makedirs(pth, exist_ok=True)
        os.makedirs(os.path.join(home, 'logs'), exist_ok=True)
        if entry_ != 'npm start' and not os.listdir(pth):
            with open(os.path.join(pth, entry_), 'w', encoding='utf-8') as f:
                f.write(HELLO_APP.replace('{domain}', dom))
        return True
    as_user(u, mk, rel, entry, d)
    os.makedirs(APPS_ENV, mode=0o700, exist_ok=True)
    envfile = '%s/%s.env' % (APPS_ENV, slug)
    write_cfg(envfile, env_text([['NODE_ENV', 'production'], ['PORT', str(port)], ['HOSTNAME', '127.0.0.1']]), 0o600)
    x = {'name': d, 'type': 'node', 'unit': slug, 'port': port, 'dir': rel, 'entry': entry, 'mem_mb': mem, 'node': node,
         'envfile': envfile, 'slug': slug, 'managed': True}
    apply_limits(u, a)
    write_app_unit(u, x)
    nf = 'app-%s' % slug[7:]
    write_cfg('/etc/nginx/sites-available/' + nf, APP_NGINX.format(slug=nf, domain=d, user=u, port=port, names='%s www.%s' % (d, d)))
    os.symlink('/etc/nginx/sites-available/' + nf, '/etc/nginx/sites-enabled/' + nf)
    try:
        reload_web(apache=False)
    except Bad:
        os.unlink('/etc/nginx/sites-enabled/' + nf)
        reload_web(apache=False)
        raise
    run(['systemctl', 'enable', '--now', slug + '.service'], check=False)
    restart_watch(slug, True)
    r = reg()
    r['accounts'][u]['domains'].append(x)
    r['accounts'][u]['nginx'].append(nf)
    r['accounts'][u].setdefault('mail_domains', []).append(d)
    save_reg(r)
    if a.get('box'):
        box_fw_sync()
    return x


def op_app_action(args, actor):
    u, a = acct(args)
    x = app_entry(a, s(args, 'domain', RE_DOMAIN))
    do = args.get('do')
    if do not in ('start', 'stop', 'restart'):
        raise Bad('invalid action')
    if a.get('suspended') and do != 'stop':
        raise Bad('account is suspended')
    run(['systemctl', do, x['unit']], timeout=120)
    if do == 'start':
        run(['systemctl', 'enable', x['unit']], check=False)
    elif do == 'stop':
        run(['systemctl', 'disable', x['unit']], check=False)
    time.sleep(1.5)
    return unit_state(x['unit'])


def op_app_env(args, actor):
    u, a = acct(args)
    x = app_entry(a, s(args, 'domain', RE_DOMAIN))
    env, _, _ = app_files(u, x)
    if not env:
        raise Bad('this app has no editable env file')
    pairs = args.get('env')
    if not isinstance(pairs, list) or len(pairs) > 200:
        raise Bad('invalid env')
    keep = {k: v for k, v in read_env(env)}
    out = []
    seen = set()
    for pr in pairs:
        if not (isinstance(pr, list) and len(pr) == 2 and all(isinstance(z, str) for z in pr)):
            raise Bad('invalid env')
        k, v = pr
        if not RE_ENVKEY.match(k) or len(v) > 4096 or '\n' in v or '\x00' in v:
            raise Bad('invalid env: ' + k[:40])
        if k in ('PORT',) or k in seen:
            continue
        seen.add(k)
        out.append([k, v])
    if 'PORT' in keep:
        out.insert(0, ['PORT', keep['PORT']])
    write_cfg(env, env_text(out), 0o600)
    run(['systemctl', 'restart', x['unit']], check=False)
    return True


def op_app_config(args, actor):
    u, a = acct(args)
    d = s(args, 'domain', RE_DOMAIN)
    x = app_entry(a, d)
    if not x.get('managed'):
        raise Bad('app set up by hand: change it on the server')
    entry = s(args, 'entry', None, 100)
    if entry != 'npm start' and (not RE_ENTRY.match(entry) or '..' in entry.split('/')):
        raise Bad('invalid entry')
    mem = i(args, 'mem_mb', 64, 16384)
    ram = limit(a, 'ram_mb')
    if ram is not None:
        mem = min(mem, ram)
    node = args.get('node') or x.get('node')
    if node not in node_versions():
        raise Bad('invalid node version')
    r = reg()
    for y in r['accounts'][u]['domains']:
        if y['name'] == d:
            y.update({'entry': entry, 'mem_mb': mem, 'node': node})
            x = y
    write_app_unit(u, x)
    save_reg(r)
    run(['systemctl', 'restart', x['unit']], check=False)
    return x


def op_app_npm(args, actor):
    u, a = acct(args)
    x = app_entry(a, s(args, 'domain', RE_DOMAIN))
    cmd = args.get('cmd')
    if cmd not in ('install', 'ci', 'build', 'prune'):
        raise Bad('invalid command')
    node = x.get('node') or NODE_ROOTS[0]
    pw = pwd.getpwnam(u)
    wd = confine(pw.pw_dir, x.get('dir') or x.get('docroot') or '')
    if not os.path.exists(os.path.join(wd, 'package.json')):
        raise Bad('package.json not found in the app folder')
    argv = {'install': ['install', '--no-audit', '--no-fund'], 'ci': ['ci', '--no-audit', '--no-fund'],
            'build': ['run', 'build'], 'prune': ['prune', '--omit=dev']}[cmd]
    if a.get('box'):
        p = run([OW_BOX, 'run', u, '--dir', os.path.relpath(wd, pw.pw_dir), '--max', '900', '--node', node, '--', node + '/bin/npm'] + argv, check=False, timeout=960, input=b'')
        return {'code': p.returncode, 'out': (p.stdout + p.stderr).decode('utf-8', 'replace').splitlines()[-120:]}
    sl = slice_name(u)
    full = ['systemd-run', '--quiet', '--wait', '--pipe', '--collect', '--slice=' + sl, '-p', 'User=' + u, '-p', 'Group=' + u,
            '-p', 'WorkingDirectory=' + wd, '-p', 'NoNewPrivileges=true', '-p', 'RuntimeMaxSec=900',
            '--setenv=HOME=' + pw.pw_dir, '--setenv=PATH=%s/bin:/usr/local/bin:/usr/bin:/bin' % node,
            '--setenv=npm_config_cache=%s/.npm' % pw.pw_dir, node + '/bin/npm'] + argv
    p = run(full, check=False, timeout=960, input=b'')
    out = (p.stdout + p.stderr).decode('utf-8', 'replace').splitlines()[-120:]
    return {'code': p.returncode, 'out': out}


def op_app_delete(args, actor):
    u, a = acct(args)
    d = s(args, 'domain', RE_DOMAIN)
    x = app_entry(a, d)
    if args.get('confirm') != d:
        raise Bad('confirmation does not match')
    if not x.get('managed'):
        raise Bad('app set up by hand: change it on the server')
    restart_watch(x['unit'], False)
    run(['systemctl', 'disable', '--now', x['unit']], check=False)
    for p in ('/etc/systemd/system/%s.service' % x['unit'], x.get('envfile')):
        if p and os.path.exists(p):
            backup_cfg(p); os.unlink(p)
    nf = 'app-%s' % x['slug'][7:]
    for p in ('/etc/nginx/sites-enabled/' + nf, '/etc/nginx/sites-available/' + nf):
        if os.path.islink(p):
            os.unlink(p)
        elif os.path.exists(p):
            backup_cfg(p); os.unlink(p)
    run(['systemctl', 'daemon-reload'])
    reload_web(apache=False)
    r = reg()
    acc = r['accounts'][u]
    acc['domains'] = [y for y in acc['domains'] if y['name'] != d]
    acc['nginx'] = [y for y in acc['nginx'] if y != nf]
    save_reg(r)
    return True


# ---------- caches ----------
CACHE_DIRS = [('wp-content/cache', 'کش وردپرس'), ('wp-content/litespeed', 'کش LiteSpeed'), ('wp-content/et-cache', 'کش Divi'),
              ('storage/framework/cache/data', 'کش لاراول'), ('storage/framework/views', 'ویوهای کامپایل‌شده‌ی لاراول'),
              ('var/cache', 'کش Symfony'), ('.next/cache', 'کش Next.js'), ('node_modules/.cache', 'کش ابزارهای Node')]


def _cache_scan(home, roots):
    out = []
    for dom, rel in roots:
        base = confine(home, rel)
        for sub, label in CACHE_DIRS:
            p = os.path.join(base, sub)
            if os.path.isdir(p) and not os.path.islink(p):
                size = 0; n = 0
                for dp, dn, fn in os.walk(p):
                    for f in fn:
                        try:
                            size += os.lstat(os.path.join(dp, f)).st_size; n += 1
                        except OSError:
                            pass
                    if n > 200000:
                        break
                out.append({'domain': dom, 'path': os.path.relpath(p, home), 'label': label, 'size': size, 'files': n})
    return out


def _cache_clear(home, rels):
    done = 0
    for rel in rels:
        p = confine(home, rel)
        if not any(rel.endswith('/' + sub) or rel == sub for sub, _ in CACHE_DIRS):
            raise Bad('not a cache folder')
        for e in os.listdir(p):
            q = os.path.join(p, e)
            if os.path.islink(q) or os.path.isfile(q):
                os.unlink(q)
            elif os.path.isdir(q):
                shutil.rmtree(q)
            done += 1
    return done


def cache_roots(a):
    out = []
    for d in a['domains']:
        rel = d.get('dir') or d.get('docroot')
        if rel:
            out.append((d['name'], rel))
    return out


def op_cache_list(args, actor):
    u, a = acct(args)
    vers = sorted({php_socket(d['name'])[1] for d in a['domains'] if d.get('type') == 'php'} - {None})
    return {'dirs': as_user(u, _cache_scan, cache_roots(a)), 'php': vers}


def op_cache_clear(args, actor):
    u, a = acct(args)
    paths = args.get('paths')
    if not isinstance(paths, list) or not paths or len(paths) > 50 or not all(isinstance(p, str) for p in paths):
        raise Bad('invalid path')
    allowed = {x['path'] for x in as_user(u, _cache_scan, cache_roots(a))}
    if any(p not in allowed for p in paths):
        raise Bad('not a cache folder')
    return as_user(u, _cache_clear, paths)


OPCACHE_LAST = {}


def op_cache_opcache(args, actor):
    """Graceful php-fpm reload = fresh OPcache for that PHP version (OPcache is per php-fpm master)."""
    u, a = acct(args)
    ver = s(args, 'php', None)
    if ver not in PHP_VERSIONS:
        raise Bad('invalid php')
    if not any(php_socket(d['name'])[1] == ver for d in a['domains'] if d.get('type') == 'php') and not args.get('owner'):
        raise Bad('no site of this account uses that PHP version')
    if time.time() - OPCACHE_LAST.get(ver, 0) < 60:
        raise Bad('just cleared, try again in a minute')
    if a.get('box'):
        run(['systemctl', 'restart', box_php_unit(u, ver)])
        return True
    OPCACHE_LAST[ver] = time.time()
    reload_fpm(ver)
    return True


# ---------- terminal (tickets consumed by onwebs-termd) ----------
def op_term_ticket(args, actor):
    u, a = acct(args)
    ip = s(args, 'ip', RE_IP)
    if a.get('suspended'):
        raise Bad('account is suspended')
    by = 'owner' if args.get('by') == 'owner' else 'client'
    if by == 'client' and not a.get('terminal'):
        raise Bad('terminal not enabled for this account')
    apply_limits(u, a)
    os.makedirs(TERM_DIR, mode=0o700, exist_ok=True)
    now_ = time.time()
    for f in os.listdir(TERM_DIR):
        try:
            if json.load(open(os.path.join(TERM_DIR, f)))['exp'] < now_:
                os.unlink(os.path.join(TERM_DIR, f))
        except Exception:
            pass
    t = secrets.token_urlsafe(32)
    h = hashlib.sha256(t.encode()).hexdigest()
    fd = os.open(os.path.join(TERM_DIR, h), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump({'user': u, 'ip': ip, 'exp': now_ + 60, 'actor': actor, 'by': by}, f)
    return t


def term_scopes(u, who='c'):
    """Running terminal scopes of an account; who='c' = opened by the client, 'o' = by the owner, '' = all."""
    pat = 'onwebs-term-%s-%s*' % (u, who) if u else 'onwebs-term-*'
    p = run(['systemctl', 'list-units', '--type=scope,service', '--state=running', '--plain', '--no-legend', pat], check=False)
    return [ln.split()[0] for ln in p.stdout.decode().splitlines() if ln.strip()]


def op_acct_set_terminal(args, actor):
    """Owner switch: may this account's client open a terminal? Switching off closes the client's open terminals now."""
    u, a = acct(args)
    on = args.get('enabled') is True
    r = reg()
    if on:
        r['accounts'][u]['terminal'] = True
    else:
        r['accounts'][u].pop('terminal', None)
    save_reg(r)
    closed = 0
    if not on:
        for sc in term_scopes(u, 'c'):
            run(['systemctl', 'kill', '--signal=SIGKILL', sc], check=False, timeout=20)   # bash ignores SIGTERM; end it now
            closed += 1
    return {'terminal': on, 'closed': closed}


def op_term_sessions(args, actor):
    """Terminal overview for the owner: who may open one, what is open now, recent recorded sessions."""
    d = '/var/log/onwebs-panel/term'
    rec = []
    if os.path.isdir(d):
        for f in sorted(os.listdir(d), key=lambda f: os.path.getmtime(os.path.join(d, f)), reverse=True)[:40]:
            if f.endswith('.log'):
                fp = os.path.join(d, f)
                rec.append({'file': f, 'size': os.path.getsize(fp), 'mtime': int(os.path.getmtime(fp))})
    live = {}
    for sc in term_scopes('', ''):
        m = re.match(r'onwebs-term-([a-z][a-z0-9]{2,15})-([co])', sc)
        if m:
            live.setdefault(m.group(1), {'c': 0, 'o': 0})[m.group(2)] += 1
    accts = [{'user': u, 'label': a.get('label') or u, 'terminal': bool(a.get('terminal')), 'suspended': bool(a.get('suspended')),
              'system': bool(a.get('system')), 'domain': a['domains'][0]['name'] if a['domains'] else '', 'live': live.get(u, {'c': 0, 'o': 0})}
             for u, a in sorted(reg()['accounts'].items())]
    return {'accounts': accts, 'recent': rec}

# ---------- Trash (two-step delete, like cPanel): files go to ~/.trash, domains are switched off and parked ----------
TRASH = '.trash'
TRASH_DAYS = 30


def _trash_put(home, rels, t):
    tdir = os.path.join(os.path.realpath(home), TRASH)
    os.makedirs(tdir, mode=0o700, exist_ok=True)
    n = 0
    for rel in rels:
        p = confine(home, rel, follow=False)
        rp = os.path.realpath(home)
        if p == rp:
            raise Bad('cannot delete home')
        if p == tdir or p.startswith(tdir + '/'):
            raise Bad('already in trash')
        tid = '%d-%s' % (int(t), secrets.token_hex(4))
        os.makedirs(os.path.join(tdir, tid), mode=0o700)
        os.rename(p, os.path.join(tdir, tid, os.path.basename(p)))
        with open(os.path.join(tdir, tid + '.json'), 'w', encoding='utf-8') as f:
            json.dump({'orig': os.path.relpath(p, rp), 't': int(t), 'name': os.path.basename(p)}, f, ensure_ascii=False)
        n += 1
    return n


def _trash_list(home):
    tdir = os.path.join(os.path.realpath(home), TRASH)
    out = []
    if not os.path.isdir(tdir):
        return out
    for f in os.listdir(tdir):
        if not f.endswith('.json'):
            continue
        tid = f[:-5]
        try:
            m = json.load(open(os.path.join(tdir, f), encoding='utf-8'))
        except (OSError, ValueError):
            continue
        p = os.path.join(tdir, tid, m.get('name', ''))
        size = 0; isdir = os.path.isdir(p) and not os.path.islink(p)
        if isdir:
            for dp, dn, fn in os.walk(p):
                for x in fn:
                    try:
                        size += os.lstat(os.path.join(dp, x)).st_size
                    except OSError:
                        pass
        else:
            try:
                size = os.lstat(p).st_size
            except OSError:
                continue
        out.append({'id': tid, 'orig': m.get('orig'), 't': m.get('t'), 'dir': isdir, 'size': size})
    out.sort(key=lambda x: -x['t'])
    return out


RE_TID = re.compile(r'^\d{9,11}-[0-9a-f]{8}$')


def _trash_restore(home, tids):
    tdir = os.path.join(os.path.realpath(home), TRASH)
    out = []
    for tid in tids:
        if not RE_TID.match(tid):
            raise Bad('invalid item')
        m = json.load(open(os.path.join(tdir, tid + '.json'), encoding='utf-8'))
        src = os.path.join(tdir, tid, m['name'])
        dst = confine(home, m['orig'], follow=False)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.lexists(dst):
            dst = dst + '.restored-' + time.strftime('%Y%m%d%H%M%S')
        os.rename(src, dst)
        os.rmdir(os.path.join(tdir, tid))
        os.unlink(os.path.join(tdir, tid + '.json'))
        out.append(os.path.relpath(dst, os.path.realpath(home)))
    return out


def _trash_purge(home, tids, older_than=None):
    tdir = os.path.join(os.path.realpath(home), TRASH)
    if not os.path.isdir(tdir):
        return 0
    if tids == '*':
        tids = [f[:-5] for f in os.listdir(tdir) if f.endswith('.json')]
    n = 0
    for tid in tids:
        if not RE_TID.match(tid):
            raise Bad('invalid item')
        if older_than and int(tid.split('-')[0]) > older_than:
            continue
        d = os.path.join(tdir, tid)
        if os.path.isdir(d):
            shutil.rmtree(d)
        try:
            os.unlink(d + '.json')
        except FileNotFoundError:
            pass
        n += 1
    return n


def tids_arg(args):
    v = args.get('ids')
    if v == '*':
        return '*'
    if not isinstance(v, list) or not v or len(v) > 500 or not all(isinstance(x, str) and RE_TID.match(x) for x in v):
        raise Bad('invalid item')
    return v


def op_trash_list(args, actor):
    u, a = acct(args)
    return {'files': as_user(u, _trash_list), 'domains': a.get('trash_domains', []), 'days': TRASH_DAYS}


def op_trash_restore(args, actor):
    u, a = acct(args)
    return as_user(u, _trash_restore, tids_arg(args))


def op_trash_purge(args, actor):
    u, a = acct(args)
    return as_user(u, _trash_purge, tids_arg(args))


def trash_autopurge():
    """Hourly from the collector: files older than TRASH_DAYS leave the trash for good."""
    cut = int(time.time()) - TRASH_DAYS * 86400
    for u in reg()['accounts']:
        try:
            if os.path.isdir('/home/%s/%s' % (u, TRASH)):
                as_user(u, _trash_purge, '*', cut)
        except Exception:
            pass


# ----- domains -----
def nginx_files_for(d):
    """[(file in sites-available, set of all names in it)] for enabled nginx files that serve d."""
    out = []
    for f in sorted(os.listdir('/etc/nginx/sites-enabled')):
        p = os.path.join('/etc/nginx/sites-enabled', f)
        try:
            txt = open(p, encoding='utf-8').read()
        except OSError:
            continue
        names = set()
        for m in re.finditer(r'server_name\s+([^;]+);', txt):
            names.update(m.group(1).split())
        if d in names or ('www.' + d) in names:
            out.append((f, os.path.realpath(p), names))
    return out


def op_domain_trash(args, actor):
    """Step 1 of deleting a domain: the site stops being served (nginx/Apache/Node unit off); files and settings stay."""
    u, a = acct(args)
    d = s(args, 'domain', RE_DOMAIN)
    x = domain_of(a, d)
    rm = {d, 'www.' + d}
    changes = []
    try:
        for f, real, names in nginx_files_for(d):
            if not (names - rm):
                backup_cfg(real)
                os.unlink('/etc/nginx/sites-enabled/' + f)
                changes.append({'kind': 'nginx_off', 'file': f, 'real': real})
            else:
                txt = open(real, encoding='utf-8').read()
                anchors = []

                def strip(m):
                    toks = m.group(1).split()
                    keep = [t for t in toks if t not in rm]
                    if len(keep) != len(toks):
                        anchors.append(keep[0])
                    return 'server_name ' + ' '.join(keep) + ';'
                t2 = re.sub(r'server_name\s+([^;]+);', strip, txt)
                write_cfg(real, t2)
                changes.append({'kind': 'nginx_names', 'real': real, 'anchors': anchors, 'names': sorted(n for n in rm if n in names)})
        if a.get('box'):
            if os.path.exists(box_dir(u) + '/sites/%s.conf' % d):
                os.replace(box_dir(u) + '/sites/%s.conf' % d, box_dir(u) + '/sites-off/%s.conf' % d)
                changes.append({'kind': 'apache'})
                box_reload(u)
        elif os.path.exists('/etc/apache2/sites-enabled/%s.conf' % d):
            run(['a2dissite', '-q', d])
            changes.append({'kind': 'apache'})
        reload_web(apache=not a.get('box'))
    except Exception:
        _domain_undo(changes)
        raise
    if x.get('unit'):
        restart_watch(x['unit'], False)
        run(['systemctl', 'disable', '--now', x['unit']], check=False)
    r = reg()
    acc = r['accounts'][u]
    acc['domains'] = [y for y in acc['domains'] if y['name'] != d]
    acc.setdefault('trash_domains', []).append({'domain': x, 't': int(time.time()), 'changes': changes, 'by': actor})
    save_reg(r)
    return True


def _domain_undo(changes):
    for ch in reversed(changes):
        try:
            if ch['kind'] == 'nginx_off':
                if not os.path.lexists('/etc/nginx/sites-enabled/' + ch['file']):
                    os.symlink(ch['real'], '/etc/nginx/sites-enabled/' + ch['file'])
            elif ch['kind'] == 'nginx_names':
                txt = open(ch['real'], encoding='utf-8').read()
                anchors = list(ch['anchors'])

                def add(m):
                    toks = m.group(1).split()
                    if anchors and anchors[0] in toks and not set(ch['names']) & set(toks):
                        anchors.pop(0)
                        toks += ch['names']
                    return 'server_name ' + ' '.join(toks) + ';'
                write_cfg(ch['real'], re.sub(r'server_name\s+([^;]+);', add, txt))
            elif ch['kind'] == 'apache':
                pass
        except Exception:
            pass
    if any(ch['kind'] == 'apache' for ch in changes):
        pass


def op_domain_restore(args, actor):
    u, a = acct(args)
    d = s(args, 'domain', RE_DOMAIN)
    items = [t for t in a.get('trash_domains', []) if t['domain']['name'] == d]
    if not items:
        raise Bad('not found')
    it = items[-1]
    if d in all_server_names() or ('www.' + d) in all_server_names():
        raise Bad('domain already served on this server')
    for b in reg()['accounts'].values():
        if any(y['name'] == d for y in b['domains']):
            raise Bad('domain already belongs to an account')
    _domain_undo(it['changes'])
    if any(ch['kind'] == 'apache' for ch in it['changes']):
        if a.get('box'):
            os.replace(box_dir(u) + '/sites-off/%s.conf' % d, box_dir(u) + '/sites/%s.conf' % d)
            box_reload(u)
        else:
            run(['a2ensite', '-q', d], check=False)
    reload_web(apache=not a.get('box'))
    x = it['domain']
    if x.get('unit'):
        run(['systemctl', 'enable', '--now', x['unit']], check=False)
        restart_watch(x['unit'], True)
    r = reg()
    acc = r['accounts'][u]
    acc['domains'].append(x)
    acc['trash_domains'] = [t for t in acc.get('trash_domains', []) if t is not None and t['domain']['name'] != d]
    save_reg(r)
    return True


def op_domain_purge(args, actor):
    """Step 2: forget the domain for good. Its folder goes to the file trash (still restorable for TRASH_DAYS) unless keep_files."""
    u, a = acct(args)
    d = s(args, 'domain', RE_DOMAIN)
    if args.get('confirm') != d:
        raise Bad('confirmation does not match')
    items = [t for t in a.get('trash_domains', []) if t['domain']['name'] == d]
    if not items:
        raise Bad('not found')
    x = items[-1]['domain']
    for ch in items[-1]['changes']:
        if ch['kind'] == 'nginx_off' and ch['file'].startswith('app-'):
            if os.path.exists(ch['real']):
                backup_cfg(ch['real']); os.unlink(ch['real'])
    if a.get('box') and os.path.exists(box_dir(u) + '/sites-off/%s.conf' % d):
        os.unlink(box_dir(u) + '/sites-off/%s.conf' % d)
    ap = '/etc/apache2/sites-available/%s.conf' % d
    if os.path.exists(ap) and not os.path.exists('/etc/apache2/sites-enabled/%s.conf' % d):
        backup_cfg(ap); os.unlink(ap)
    if x.get('managed'):
        for p in ('/etc/systemd/system/%s.service' % x['unit'], x.get('envfile')):
            if p and os.path.exists(p):
                backup_cfg(p); os.unlink(p)
        run(['systemctl', 'daemon-reload'], check=False)
    moved = 0
    folder = x.get('dir') or x.get('docroot')
    if folder and not args.get('keep_files') and folder not in ('public_html',):
        others = {y.get('dir') or y.get('docroot') for y in a['domains']}
        if folder not in others:
            try:
                moved = as_user(u, _trash_put, [folder], time.time())
            except Bad:
                moved = 0
    r = reg()
    acc = r['accounts'][u]
    acc['trash_domains'] = [t for t in acc.get('trash_domains', []) if t['domain']['name'] != d]
    acc['nginx'] = [f for f in acc.get('nginx', []) if not (f.startswith('app-') and any(ch.get('file') == f for ch in items[-1]['changes']))]
    if d in acc.get('mail_domains', []) and not args.get('keep_mail', True):
        acc['mail_domains'].remove(d)
    save_reg(r)
    return {'folder_to_trash': bool(moved)}


# ---------- sub-services: separate apps living in sub-folders of one domain (example.com/app, example.com/shop ...) ----------
SUB_SKIP = {'assets', 'css', 'js', 'img', 'images', 'image', 'fonts', 'font', 'uploads', 'upload', 'media', 'static', 'vendor',
            'node_modules', 'cgi-bin', '.well-known', '__macosx', 'wp-admin', 'wp-content', 'wp-includes', 'storage', 'cache', 'tmp',
            'temp', 'logs', 'log', 'includes', 'inc', 'lib', 'libs', 'config', 'backup', 'backups', 'private', 'dist', 'build'}
RE_SUB = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$')
RE_SUBPATH = re.compile(r'^/[A-Za-z0-9._~%/+-]{0,200}$')
SUB_INDEX = ('index.php', 'index.html', 'index.htm')
SUB_LOGIN = ('login.php', 'login.html', 'signin.php', 'login')


def _sub_scan(path):
    """(has index, php files, login page relative path) of one folder: breadth-first, 3 levels, no symlinks, bounded."""
    has_index, php, login, seen = False, 0, None, 0
    queue = [(path, '', 0)]
    while queue:
        p, rel, depth = queue.pop(0)
        try:
            entries = sorted(os.scandir(p), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            seen += 1
            if seen > 3000:
                return has_index, php, login
            if e.is_symlink():
                continue
            n = e.name.lower()
            if e.is_file(follow_symlinks=False):
                if depth == 0 and n in SUB_INDEX:
                    has_index = True
                if n.endswith('.php'):
                    php += 1
                if login is None and n in SUB_LOGIN[:3]:
                    login = rel + e.name
            elif e.is_dir(follow_symlinks=False) and depth < 2 and n not in SUB_SKIP and not n.startswith('.') and n not in ('dev', 'tt', 'test', 'old', 'views', 'templates', 'partials', 'src', 'app'):
                queue.append((e.path, rel + e.name + '/', depth + 1))
    return has_index, php, login


def sub_apps(u, x, home=None):
    """Sub-folder apps of one domain. Auto-detected only when the domain root itself has no index page (a container of apps);
    owner/client overrides live in the domain's 'subs' map: {sub: {label, entry, hidden, manual}}."""
    if x.get('type') not in ('php', 'static') or not (x.get('docroot') or x.get('dir')):
        return []
    over = x.get('subs') or {}
    try:
        home = home or pwd.getpwnam(u).pw_dir
        root = confine(home, x.get('docroot') or x.get('dir'))
    except Exception:
        return []
    out = {}
    try:
        top = {e.name: e for e in os.scandir(root)}
    except OSError:
        top = {}
    container = not any(n in top for n in SUB_INDEX)
    if container:
        for name, e in sorted(top.items()):
            if e.is_symlink() or not e.is_dir(follow_symlinks=False) or not RE_SUB.match(name) or name.lower() in SUB_SKIP:
                continue
            has_index, php, login = _sub_scan(e.path)
            if not (has_index or php or login):
                continue
            if has_index:
                login = None   # its own index page routes the app (/<sub>/login is probed later); login files deeper down are templates
            out[name] = {'sub': name, 'kind': 'php' if php else 'static', 'entry': '/%s/%s' % (name, login) if login else '/%s/' % name,
                         'front': bool(php and has_index), 'auto': True}
    for name, o in over.items():
        r = out.setdefault(name, {'sub': name, 'kind': 'php', 'entry': '/%s/' % name, 'front': False, 'auto': False})
        if not r['auto'] and not o.get('manual'):
            out.pop(name)
            continue
        if o.get('entry'):
            r['entry'] = o['entry']; r['front'] = False
        r['label'] = o.get('label') or ''
        r['hidden'] = bool(o.get('hidden'))
    return [dict({'label': '', 'hidden': False}, **v) for _, v in sorted(out.items())]


def sub_hosts(accts=None):
    """{domain: {sub, ...}} of visible sub-services (for the traffic parser)."""
    m = {}
    for u, a in (accts or reg()['accounts']).items():
        try:
            home = pwd.getpwnam(u).pw_dir
        except KeyError:
            continue
        for x in a['domains']:
            subs = {s_['sub'] for s_ in sub_apps(u, x, home) if not s_['hidden']}
            if subs:
                m[x['name']] = subs
    return m


def sub_probe(dom, sub):
    """Front-controller apps (index.php routes): is /<sub>/login a page? Cached 6 h."""
    c = mdb()
    try:
        cache = st_get(c, 'subprobe', {})
        k = dom + '/' + sub
        if k in cache and cache[k][0] > time.time() - 6 * 3600:
            return cache[k][1]
        p = run(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', '-m', '4', '--resolve', '%s:443:127.0.0.1' % dom,
                 '-A', 'onwebs-panel monitor', 'https://%s/%s/login' % (dom, sub)], check=False, timeout=8)
        ok = p.stdout.decode().strip() == '200'
        cache[k] = [int(time.time()), ok]
        st_set(c, 'subprobe', cache)
        c.commit()
        return ok
    except Exception:
        return False
    finally:
        c.close()


def op_url_sub_set(args, actor):
    """Name, entry page, hide/show, or add by hand a sub-folder service of a domain."""
    u, a = acct(args)
    d = s(args, 'domain', RE_DOMAIN)
    x = domain_of(a, d)
    sub = args.get('sub')
    if not isinstance(sub, str) or not RE_SUB.match(sub):
        raise Bad('invalid folder name')
    if x.get('type') not in ('php', 'static'):
        raise Bad('only PHP or static sites have sub-folder services')
    r = reg()
    xx = [y for y in r['accounts'][u]['domains'] if y['name'] == d][0]
    subs = xx.setdefault('subs', {})
    o = subs.get(sub, {})
    if args.get('remove'):
        subs.pop(sub, None)
    else:
        if 'label' in args:
            lb = str(args.get('label') or '').strip()
            if len(lb) > 60 or any(ch in lb for ch in '<>"\n\r\t'):
                raise Bad('invalid label')
            o['label'] = lb
        if 'entry' in args:
            en = str(args.get('entry') or '').strip()
            if en and (not RE_SUBPATH.match(en) or '..' in en or not (en == '/' + sub or en.startswith('/' + sub + '/'))):
                raise Bad('entry must be a path inside this folder')
            o['entry'] = en
        if 'hidden' in args:
            o['hidden'] = bool(args.get('hidden'))
        if args.get('manual'):
            home = pwd.getpwnam(u).pw_dir
            if not os.path.isdir(confine(home, os.path.join(xx.get('docroot') or xx.get('dir'), sub))):
                raise Bad('folder not found')
            o['manual'] = True
        subs[sub] = {k: v for k, v in o.items() if v not in ('', False, None)}
    if not subs:
        xx.pop('subs', None)
    save_reg(r)
    return True


def op_url_list(args, actor):
    """Everything served, for the URL manager: every domain of every account (or one account) with type, folder, state, SSL, DNS."""
    accts = reg()['accounts']
    only = args.get('user')
    if only:
        acct(args)
    mine = server_ips()
    out = []
    c = None
    try:
        c = mdb()
        today = time.strftime('%Y-%m-%d')
        pv = {h: (p, u_) for h, p, u_ in c.execute('SELECT host, pv, uv FROM day WHERE day=?', (today,))}
    except Exception:
        pv = {}
    finally:
        if c:
            c.close()
    for u, a in sorted(accts.items()):
        if only and u != only:
            continue
        for x in a['domains']:
            d = x['name']
            ips = resolve(d)
            row = {'acct': u, 'label': a.get('label') or u, 'system': bool(a.get('system')), 'domain': d, 'type': x.get('type'),
                   'folder': x.get('dir') or x.get('docroot'), 'unit': x.get('unit'), 'port': x.get('port'), 'managed': bool(x.get('managed')),
                   'ssl': cert_info(d), 'dns': ips, 'dns_ok': bool(ips) and all(ip in mine for ip in ips),
                   'today': pv.get(d), 'suspended': bool(a.get('suspended')),
                   'main': a['domains'][0]['name'] == d and not a.get('system')}
            if x.get('type') == 'php':
                row['php'] = php_socket(d)[1]
            if x.get('unit'):
                row['state'] = unit_state(x['unit'])
            out.append(row)
            for sa in sub_apps(u, x):
                if sa['front'] and sub_probe(d, sa['sub']):
                    sa['entry'] = '/%s/login' % sa['sub']
                out.append({'acct': u, 'label': row['label'], 'system': row['system'], 'domain': d + '/' + sa['sub'], 'parent': d,
                            'sub': sa['sub'], 'name': sa['label'], 'entry': sa['entry'], 'hidden': sa['hidden'], 'auto': sa['auto'],
                            'type': 'sub', 'kind': sa['kind'], 'folder': (x.get('docroot') or x.get('dir')) + '/' + sa['sub'],
                            'ssl': row['ssl'], 'dns': ips, 'dns_ok': row['dns_ok'], 'today': pv.get(d + '/' + sa['sub']),
                            'suspended': row['suspended'], 'main': False, 'php': row.get('php')})
        for t in a.get('trash_domains', []):
            out.append({'acct': u, 'label': a.get('label') or u, 'domain': t['domain']['name'], 'type': t['domain'].get('type'),
                        'folder': t['domain'].get('dir') or t['domain'].get('docroot'), 'trashed': t['t']})
    return out


# =====================================================================================================
# v1.7 — isolated containers ("boxes") for reselling
# A box is an account whose web server (Apache), PHP master, Node apps, cron jobs and shells all run as its own user in one
# systemd slice (hard RAM/CPU/process caps), each in the sandbox of box-sandbox.conf: private /tmp, /dev, IPC and user namespace,
# read-only system, no other home folder, no other process visible. Nothing is shared with other customers except nginx (front
# proxy) and MariaDB (own databases/users, connection cap). An nftables rule set limits what a box may reach on this server.
# =====================================================================================================
BOX_WEB = """# OnWebs panel: container {user} — web server. Generated; edit from the panel.
[Unit]
Description=OnWebs container {user}: web server
After=network-online.target onwebs-box-fw.service
Requires=onwebs-box-fw.service
RequiresMountsFor=/home/{user}
StartLimitIntervalSec=300
StartLimitBurst=20

[Service]
Type=simple
{sandbox}RuntimeDirectory=ow-box-{user}
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
UMask=0022
{extra}Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""

BOX_APACHE = """# container {user}: its own Apache, run as {user}. Generated.
ServerRoot /etc/apache2
ServerName {user}.box.internal
PidFile /run/ow-box-{user}/web.pid
Mutex file:/run/ow-box-{user} default
Listen 127.0.0.1:{port}
IncludeOptional mods-enabled/*.load
ServerLimit 4
StartServers 1
MinSpareThreads 10
MaxSpareThreads 50
ThreadsPerChild 25
MaxRequestWorkers 100
MaxConnectionsPerChild 5000
Timeout 300
KeepAlive On
KeepAliveTimeout 5
TypesConfig /etc/mime.types
AddType application/x-httpd-php-source .phps
AddOutputFilterByType DEFLATE text/html text/plain text/css text/xml application/javascript application/json image/svg+xml
DirectoryIndex index.php index.html
ServerTokens Prod
ServerSignature Off
TraceEnable Off
RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 127.0.0.1 ::1
SetEnvIf X-Forwarded-Proto "^https$" HTTPS=on
LogLevel warn
ErrorLog /home/{user}/logs/web.error.log
<Directory />
    Options SymLinksIfOwnerMatch
    AllowOverride None
    Require all denied
</Directory>
<FilesMatch "^\\.(env|git|ht|user\\.ini)">
    Require all denied
</FilesMatch>
<VirtualHost 127.0.0.1:{port}>
    ServerName default.box.internal
    <Location />
        Require all denied
    </Location>
</VirtualHost>
IncludeOptional {dir}/sites/*.conf
"""

BOX_SITE = """# {domain} — container {user}
<VirtualHost 127.0.0.1:{port}>
    ServerName {domain}
    ServerAlias www.{domain}
    DocumentRoot /home/{user}/{docroot}
    <Directory /home/{user}>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    <FilesMatch "\\.php$">
        <If "-f %{{REQUEST_FILENAME}}">
            SetHandler "proxy:unix:{sock}|fcgi://localhost"
        </If>
    </FilesMatch>
    ErrorLog /home/{user}/logs/{domain}.error.log
</VirtualHost>
"""

BOX_FPM = """; container {user}: its own PHP {ver} master, run as {user}. Generated.
[global]
error_log = /home/{user}/logs/php-fpm.log
process_control_timeout = 10s
daemonize = no
[{user}]
listen = /run/ow-box-{user}/php{ver}.sock
listen.mode = 0600
pm = ondemand
pm.max_children = {children}
pm.process_idle_timeout = 20s
pm.max_requests = 500
request_terminate_timeout = 300
catch_workers_output = yes
php_admin_value[error_log] = /home/{user}/logs/php.error.log
php_admin_flag[log_errors] = on
php_admin_value[upload_max_filesize] = 64M
php_admin_value[post_max_size] = 64M
php_admin_value[memory_limit] = {mem}M
php_admin_value[max_execution_time] = 120
php_admin_value[date.timezone] = Asia/Tehran
php_admin_value[session.save_path] = /home/{user}/tmp/php-sessions
php_admin_value[upload_tmp_dir] = /home/{user}/tmp
php_admin_value[sys_temp_dir] = /home/{user}/tmp
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,show_source
php_admin_value[expose_php] = Off
"""

BOX_LOGROTATE = """/home/{user}/logs/*.log {{
    su {user} {user}
    size 10M
    rotate 2
    compress
    missingok
    notifempty
    copytruncate
}}
"""


def box_dir(u):
    return BOXD + '/' + u


def box_write(path, text, u):
    """Config file readable by the box's own user (it reads it from inside the sandbox) but never writable by it. u=None: root only."""
    write_cfg(path, text, 0o640 if u else 0o600)
    os.chown(path, 0, grp.getgrnam(u).gr_gid if u else 0)


def box_php_unit(u, ver):
    return 'ow-box-%s-php%s' % (u, ver)


def box_units(u):
    return ['ow-box-%s-web' % u] + [box_php_unit(u, v) for v in PHP_VERSIONS if os.path.exists('%s/php%s.conf' % (box_dir(u), v))]


def box_cron_file(u):
    return '/etc/cron.d/onwebs-box-' + u


def box_sandbox(u, skip=()):
    out = ''
    for l in open(BOX_SANDBOX):
        l = l.strip()
        if l and not l.startswith('#') and l.split('=', 1)[0] not in skip:
            out += l.replace('{user}', u) + '\n'
    return out


def box_free_port():
    taken = used_ports() | {int(a['web_port']) for a in reg()['accounts'].values() if a.get('web_port')}
    for pt in range(4100, 4400):
        if pt not in taken:
            return pt
    raise Bad('no free port')


def box_setup(u, port, ram):
    d = box_dir(u)
    os.makedirs(BOXD, exist_ok=True)
    os.chmod(BOXD, 0o755)
    for x in (d, d + '/sites', d + '/sites-off'):
        os.makedirs(x, exist_ok=True)
        os.chmod(x, 0o750)
        os.chown(x, 0, grp.getgrnam(u).gr_gid)
    box_write(d + '/apache.conf', BOX_APACHE.format(user=u, port=port, dir=d), u)
    write_cfg('/etc/systemd/system/ow-box-%s-web.service' % u, BOX_WEB.format(user=u, sandbox=box_sandbox(u),
              extra='ExecStart=/usr/sbin/apache2 -f %s/apache.conf -DFOREGROUND\nExecReload=/bin/kill -USR1 $MAINPID\n' % d))
    write_cfg('/etc/logrotate.d/onwebs-box-' + u, BOX_LOGROTATE.format(user=u))
    run(['systemctl', 'daemon-reload'])


def box_php_children(ram):
    return max(3, min(40, ram // 64)), max(64, min(256, ram // 2))


def box_php(u, ver, ram=None):
    """Socket of the box's PHP master for this version; creates and starts the master when the version is new to the box."""
    if ver not in PHP_VERSIONS or not os.path.exists('/usr/sbin/php-fpm' + ver):
        raise Bad('PHP %s is not installed' % ver)
    conf_ = '%s/php%s.conf' % (box_dir(u), ver)
    if not os.path.exists(conf_):
        ram = ram or limit(reg()['accounts'].get(u, {}), 'ram_mb') or 512
        n, mem = box_php_children(ram)
        box_write(conf_, BOX_FPM.format(user=u, ver=ver, children=n, mem=mem), u)
        unit = box_php_unit(u, ver)
        write_cfg('/etc/systemd/system/%s.service' % unit, BOX_WEB.format(user=u, sandbox=box_sandbox(u),
                  extra='ExecStart=/usr/sbin/php-fpm%s --nodaemonize --fpm-config %s -d opcache.memory_consumption=48\n' % (ver, conf_)).replace(': web server', ': PHP ' + ver).replace('— web server', '— PHP ' + ver))
        run(['systemctl', 'daemon-reload'])
        if reg()['accounts'].get(u, {}).get('box'):
            run(['systemctl', 'enable', '--now', unit])
    return '/run/ow-box-%s/php%s.sock' % (u, ver)


def box_php_size(u, ram):
    n, mem = box_php_children(ram)
    for ver in PHP_VERSIONS:
        f = '%s/php%s.conf' % (box_dir(u), ver)
        if os.path.exists(f):
            txt = open(f).read()
            t2 = re.sub(r'^pm\.max_children\s*=.*$', 'pm.max_children = %d' % n, txt, flags=re.M)
            t2 = re.sub(r'^(php_admin_value\[memory_limit\]) = .*$', r'\1 = %dM' % mem, t2, flags=re.M)
            if t2 != txt:
                box_write(f, t2, u)
                run(['systemctl', 'try-restart', box_php_unit(u, ver)], check=False)


def box_site(u, domain, docroot, sock):
    port = re.search(r'^Listen 127\.0\.0\.1:(\d+)', open(box_dir(u) + '/apache.conf').read(), re.M).group(1)
    box_write('%s/sites/%s.conf' % (box_dir(u), domain), BOX_SITE.format(user=u, domain=domain, docroot=docroot, sock=sock, port=port), u)


def box_reload(u):
    p = run([OW_BOX, 'run', u, '--', '/usr/sbin/apache2', '-t', '-f', box_dir(u) + '/apache.conf'], check=False, timeout=60)
    if p.returncode != 0:
        raise Bad('container web config test failed: ' + p.stderr.decode('utf-8', 'replace').strip()[-300:])
    run(['systemctl', 'reload-or-restart', 'ow-box-%s-web' % u])


def box_start(u):
    run(['systemctl', 'enable', '--now'] + box_units(u))
    for _ in range(20):
        time.sleep(.5)
        if all(unit_state(x) == 'active' for x in box_units(u)) and all(
                os.path.exists('/run/ow-box-%s/%s.sock' % (u, x.rsplit('-', 1)[1])) for x in box_units(u)[1:]):
            return
    raise Bad('container did not start')


def box_remove(u):
    units = box_units(u)
    run(['systemctl', 'disable', '--now'] + units, check=False)
    run(['systemctl', 'kill', '--signal=SIGKILL', slice_name(u)], check=False)
    for p in ['/etc/systemd/system/%s.service' % x for x in units] + ['/etc/logrotate.d/onwebs-box-' + u, box_cron_file(u)]:
        if os.path.exists(p):
            backup_cfg(p); os.unlink(p)
    if RE_USER.match(u) and os.path.isdir(box_dir(u)):
        for r_, _, fs in os.walk(box_dir(u)):
            for f in fs:
                backup_cfg(os.path.join(r_, f))
        shutil.rmtree(box_dir(u))
    shutil.rmtree('/run/ow-box-' + u, ignore_errors=True)
    run(['systemctl', 'daemon-reload'], check=False)


def box_app_unit(u, x, txt):
    """Same sandbox for a Node app of a box. Output goes to the journal: systemd would open a log file in the customer's folder as root."""
    head, rest = txt.split('[Service]\n', 1)
    keep = [l for l in rest.splitlines() if re.match(r'^(Type|WorkingDirectory|EnvironmentFile|Environment|ExecStart|Restart|RestartSec|MemoryMax|\[Install\]|WantedBy)', l)]
    k = keep.index('[Install]')
    return head + '[Service]\n' + '\n'.join(keep[:k]) + '\nUMask=0022\n' + box_sandbox(u) + '\n' + '\n'.join(keep[k:]) + '\n'


# ---------- box: cron (jobs run through ow-box, inside the sandbox and the slice) ----------
def box_cron_jobs(u):
    return load_json(box_dir(u) + '/cron.json', [])


def box_cron_write(u):
    jobs = box_cron_jobs(u)
    f = box_cron_file(u)
    if not jobs:
        if os.path.exists(f):
            os.unlink(f)
        return
    txt = '# container %s — generated by the OnWebs panel; commands are in %s/cron.json\nSHELL=/bin/sh\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nMAILTO=""\n' % (u, box_dir(u))
    for n, j in enumerate(jobs):
        txt += '%s root %s cron %s %d >/dev/null 2>&1\n' % (j['when'], OW_BOX, u, n)
    write_cfg(f, txt, 0o644)


# ---------- box: firewall ----------
def box_fw_sync():
    """What boxes may reach on this server: DNS, the public web ports, MariaDB, mail submission with login, and their own ports.
    Everything else on localhost (other sites' apps, admin tools) is refused, and so is direct outgoing port 25 (spam)."""
    rows, uids = [], []
    for u, a in reg()['accounts'].items():
        if not a.get('box'):
            continue
        uid = pwd.getpwnam(u).pw_uid
        uids.append(str(uid))
        own = {str(a['web_port'])} | {str(d['port']) for d in a['domains'] if d.get('port')}
        rows.append('        meta skuid %d tcp dport { %s } accept' % (uid, ', '.join(sorted(own))))
    txt = '#!/usr/sbin/nft -f\n# generated by the OnWebs panel (paneld box_fw_sync)\ntable inet onwebs_box\ndelete table inet onwebs_box\ntable inet onwebs_box {\n'
    if uids:
        txt += ('    chain out {\n        type filter hook output priority -10; policy accept;\n        meta skuid { %s } jump box\n    }\n'
                '    chain box {\n        ct state established,related accept\n        oifname "lo" jump local\n'
                '        tcp dport 25 reject\n    }\n'
                '    chain local {\n        udp dport 53 accept\n        tcp dport { 53, 80, 443, 465, 587, 993, 3306 } accept\n%s\n        reject\n    }\n') % (', '.join(uids), '\n'.join(rows))
    txt += '}\n'
    write_cfg(BOXD + '/firewall.nft', txt, 0o600)
    run(['nft', '-c', '-f', BOXD + '/firewall.nft'])
    run(['systemctl', 'enable', 'onwebs-box-fw.service'], check=False)
    run(['systemctl', 'reload-or-restart', 'onwebs-box-fw.service'])


# ---------- box: one space cap for files + databases ----------
def box_db_sizes():
    c = getattr(box_db_sizes, 'c', None)
    if c and time.time() - c[0] < 60:
        return c[1]
    out = {}
    pre = {a['db_prefix']: u for u, a in reg()['accounts'].items() if a.get('box')}
    if pre:
        for l in mysql("SELECT table_schema, SUM(data_length+index_length) FROM information_schema.tables WHERE table_type='BASE TABLE' GROUP BY 1;").splitlines():
            n, z = l.split('\t')
            for p_, u in pre.items():
                if n.startswith(p_):
                    out[u] = out.get(u, 0) + int(float(z)) if z != 'NULL' else out.get(u, 0)
    box_db_sizes.c = (time.time(), out)
    return out


def box_quota_check():
    """Every 5 minutes: files + databases over the container's cap -> its databases become read/delete-only until there is room again."""
    sizes = box_db_sizes()
    for u, a in reg()['accounts'].items():
        home = '/home/' + u
        if not a.get('box') or not os.path.ismount(home):
            continue
        st = os.statvfs(home)
        cap = st.f_blocks * st.f_frsize
        files = (st.f_blocks - st.f_bfree) * st.f_frsize
        db = sizes.get(u, 0)
        over = db > 100 * 1048576 and files + db > cap
        if a.get('db_locked') and (db <= 100 * 1048576 or files + db < cap * .97):
            box_db_lock(u, a, False)
        elif over and not a.get('db_locked'):
            box_db_lock(u, a, True)


def box_db_lock(u, a, on):
    # the collector is a separate process: ask the helper so that the registry has one writer
    sk = socket.socket(socket.AF_UNIX)
    sk.connect('/run/onwebs-panel/helper.sock')
    sk.sendall(json.dumps({'op': 'box.db_lock', 'args': {'user': u, 'on': on}, 'actor': 'quota'}).encode() + b'\n')
    sk.recv(65536)
    sk.close()


def op_box_db_lock(args, actor):
    if actor not in ('quota', 'root-cli') and not actor.startswith('cli:'):
        raise Bad('unknown op')
    u, a = acct(args)
    if not a.get('box'):
        raise Bad('not a container')
    on = args.get('on') is True
    for l in mysql("SELECT user, host, db FROM mysql.db WHERE user LIKE '%s';" % like_prefix(a['db_prefix'])).splitlines():
        n, h, d = l.split('\t')
        d = d.replace('\\\\', '\\').replace('\\_', '_')
        if not (n.startswith(a['db_prefix']) and d.startswith(a['db_prefix']) and RE_DBNAME.match(d) and RE_DBNAME.match(n)):
            continue
        if on:
            mysql("REVOKE ALL PRIVILEGES ON `%s`.* FROM '%s'@'%s'; GRANT SELECT, DELETE, DROP, LOCK TABLES, SHOW VIEW ON `%s`.* TO '%s'@'%s';" % (d, n, h, d, n, h))
        else:
            mysql("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%s';" % (d, n, h))
    for l in mysql("SELECT id, user FROM information_schema.processlist;").splitlines():   # open connections keep the old rights
        pid, n = l.split('\t')
        if n.startswith(a['db_prefix']):
            try:
                mysql('KILL %d;' % int(pid))
            except Bad:
                pass
    r = reg()
    if on:
        r['accounts'][u]['db_locked'] = now()
    else:
        r['accounts'][u].pop('db_locked', None)
    save_reg(r)
    return on


def op_box_restart(args, actor):
    u, a = acct(args)
    if not a.get('box'):
        raise Bad('not a container')
    if a.get('suspended'):
        raise Bad('account is suspended')
    units = box_units(u) + [d['unit'] for d in a['domains'] if d.get('unit')]
    run(['systemctl', 'reset-failed'] + units, check=False)
    run(['systemctl', 'restart'] + units, timeout=120)
    time.sleep(1.5)
    return {x: unit_state(x) for x in units}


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
    'metrics.sys': op_metrics_sys, 'metrics.net': op_metrics_net, 'metrics.acct': op_metrics_acct, 'metrics.spark': op_metrics_spark, 'metrics.rows': op_metrics_rows,
    'plan.list': op_plan_list, 'plan.save': op_plan_save, 'plan.delete': op_plan_delete, 'acct.set_plan': op_acct_set_plan,
    'dns.check': op_dns_check,
    'app.list': op_app_list, 'app.get': op_app_get, 'app.create': op_app_create, 'app.action': op_app_action, 'app.env': op_app_env,
    'app.config': op_app_config, 'app.npm': op_app_npm, 'app.delete': op_app_delete,
    'cache.list': op_cache_list, 'cache.clear': op_cache_clear, 'cache.opcache': op_cache_opcache,
    'term.ticket': op_term_ticket, 'term.sessions': op_term_sessions, 'acct.set_terminal': op_acct_set_terminal,
    'trash.list': op_trash_list, 'trash.restore': op_trash_restore, 'trash.purge': op_trash_purge,
    'domain.trash': op_domain_trash, 'domain.restore': op_domain_restore, 'domain.purge': op_domain_purge, 'url.list': op_url_list,
    'url.sub_set': op_url_sub_set, 'box.restart': op_box_restart, 'box.db_lock': op_box_db_lock,
}
READONLY = {'audit.tail', 'sys.health', 'acct.list', 'acct.get', 'db.list', 'fs.list', 'fs.read', 'cron.get', 'logs.list', 'logs.read',
            'backup.list', 'backup.all', 'mail.list', 'qr.svg', 'f2b.status', 'metrics.sys', 'metrics.net', 'metrics.acct', 'metrics.spark', 'metrics.rows',
            'plan.list', 'dns.check', 'app.list', 'app.get', 'cache.list', 'term.sessions', 'trash.list', 'url.list'}
NOLOCK = {'app.npm', 'cache.clear', 'trash.purge'}   # long-running, touch only the account's own files: don't block other ops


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
        if op in READONLY or op in NOLOCK:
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
    if len(sys.argv) > 1 and sys.argv[1] == 'collect':
        os.umask(0o077)
        collect()
        return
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

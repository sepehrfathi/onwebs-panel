#!/usr/bin/python3 -I
# onwebs-termd — web terminal for the OnWebs hosting panel (ویرا وب آریا).
# nginx proxies wss://<panel>/term/ws here (unix socket). The browser's first message must carry a one-time ticket that the
# root helper (paneld, op term.ticket) issued after the panel re-checked the user's 2FA code. The shell never runs as root:
# it runs as the hosting account's own Linux user, inside that account's systemd slice (plan CPU/RAM limits), with
# no_new_privs, a clean environment, an idle timeout and a session cap. Every session's output is recorded (root-only).
import base64, datetime, fcntl, grp, hashlib, json, os, pwd, re, select, signal, socket, struct, subprocess, termios, threading, time

SOCK = '/run/onwebs-panel/term.sock'
TICKETS = '/run/onwebs-panel/term'
CONF = '/etc/onwebs-panel/panel.json'
REG = '/etc/onwebs-panel/accounts.json'
AUDIT = '/var/log/onwebs-panel/audit.log'
REC = '/var/log/onwebs-panel/term'
IDLE = 15 * 60
MAX_SESSION = 4 * 3600
MAX_PER_USER = 3
RE_USER = re.compile(r'^[a-z][a-z0-9]{2,15}$')
GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
ACTIVE = {}
ALOCK = threading.Lock()


def now():
    return datetime.datetime.now().strftime('%F %T')


def audit(actor, op, args, ok, err=''):
    with open(AUDIT, 'a', encoding='utf-8') as f:
        f.write(json.dumps({'t': now(), 'actor': actor, 'op': op, 'args': args, 'ok': ok, 'err': err[:300]}, ensure_ascii=False) + '\n')


class Closed(Exception):
    pass


class WS:
    def __init__(self, conn):
        self.c = conn
        self.buf = b''
        self.wlock = threading.Lock()

    def _need(self, n):
        while len(self.buf) < n:
            b = self.c.recv(65536)
            if not b:
                raise Closed()
            self.buf += b
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        """Returns (opcode, payload) of one complete message. Client frames must be masked."""
        data = b''
        op0 = None
        while True:
            h = self._need(2)
            fin, op = h[0] & 0x80, h[0] & 0x0f
            masked, ln = h[1] & 0x80, h[1] & 0x7f
            if ln == 126:
                ln = struct.unpack('!H', self._need(2))[0]
            elif ln == 127:
                ln = struct.unpack('!Q', self._need(8))[0]
            if ln > 1024 * 1024 or not masked:
                raise Closed()
            key = self._need(4)
            pl = bytearray(self._need(ln))
            for i in range(ln):
                pl[i] ^= key[i % 4]
            if op >= 8:          # control frame
                if op == 8:
                    raise Closed()
                if op == 9:
                    self.send(bytes(pl), 10)
                continue
            if op != 0:
                op0 = op
            data += bytes(pl)
            if fin:
                return op0, data

    def send(self, data, op=2):
        n = len(data)
        if n < 126:
            h = struct.pack('!BB', 0x80 | op, n)
        elif n < 65536:
            h = struct.pack('!BBH', 0x80 | op, 126, n)
        else:
            h = struct.pack('!BBQ', 0x80 | op, 127, n)
        with self.wlock:
            self.c.sendall(h + data)

    def close(self, code=1000, reason=''):
        try:
            self.send(struct.pack('!H', code) + reason.encode()[:100], 8)
        except OSError:
            pass


RE_HOSTPORT = re.compile(r'^([A-Za-z0-9.-]{1,253})(?::(\d{1,5}))?$')


def check_host(conf, raw, origin):
    """The Host header (with a port when the panel is not on 443) must name the panel on its own port, and the browser's
    Origin must be exactly https://<that Host>. An explicit :443 counts as no port. Returns (host without port, ok)."""
    m = RE_HOSTPORT.match(raw)
    if not m:
        return '', False
    host, port = m.group(1), int(m.group(2) or 443)
    try:
        want = int(conf.get('admin_port') or 443)
    except (TypeError, ValueError):
        return host, False
    hosts = {conf.get('admin_host'), conf.get('client_host')} - {None}
    return host, host in hosts and port == want and origin == 'https://' + host + ('' if port == 443 else ':%d' % port)


def handshake(conn):
    conn.settimeout(10)
    raw = b''
    while b'\r\n\r\n' not in raw:
        b = conn.recv(8192)
        if not b:
            raise Closed()
        raw += b
        if len(raw) > 16384:
            raise Closed()
    head = raw.split(b'\r\n\r\n', 1)[0].decode('latin-1').split('\r\n')
    hdr = {}
    for l in head[1:]:
        if ':' in l:
            k, v = l.split(':', 1)
            hdr[k.strip().lower()] = v.strip()
    conf = json.load(open(CONF))
    host, origin_ok = check_host(conf, hdr.get('host', ''), hdr.get('origin', ''))
    if not origin_ok or conf.get('hosting') is False or hdr.get('upgrade', '').lower() != 'websocket' or 'sec-websocket-key' not in hdr:
        conn.sendall(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        raise Closed()
    acc = base64.b64encode(hashlib.sha1((hdr['sec-websocket-key'] + GUID).encode()).digest()).decode()
    conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n' % acc).encode())
    return hdr.get('x-real-ip', '-'), host


def take_ticket(t, ip):
    if not isinstance(t, str) or not re.match(r'^[A-Za-z0-9_-]{20,80}$', t):
        return None
    p = os.path.join(TICKETS, hashlib.sha256(t.encode()).hexdigest())
    try:
        d = json.load(open(p))
        os.unlink(p)        # one use only
    except (OSError, ValueError):
        return None
    if d.get('exp', 0) < time.time() or d.get('ip') != ip or not RE_USER.match(d.get('user', '')):
        return None
    a = json.load(open(REG))['accounts'].get(d['user'])
    if not a or a.get('suspended'):
        return None
    if d.get('by') != 'owner' and not a.get('terminal'):   # client terminals only where the owner switched them on
        return None
    return d


def spawn(user, sid, cols, rows):
    pw = pwd.getpwnam(user)
    mfd, sfd = os.openpty()
    fcntl.ioctl(sfd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))
    env = ['HOME=' + pw.pw_dir, 'USER=' + user, 'LOGNAME=' + user, 'SHELL=/bin/bash', 'TERM=xterm-256color', 'LANG=C.UTF-8',
           'PATH=/opt/node20/bin:/usr/local/bin:/usr/bin:/bin', 'PS1=\\u@\\h:\\w\\$ ']
    cmd = ['systemd-run', '--scope', '--quiet', '--collect', '--unit=onwebs-term-' + sid, '--slice=onwebs-u-%s.slice' % user,
           '-p', 'TasksMax=200', '-p', 'RuntimeMaxSec=%d' % (MAX_SESSION + 60),
           '-p', 'KillSignal=SIGHUP', '-p', 'TimeoutStopSec=5', '--',   # interactive bash ignores SIGTERM: hang up, then SIGKILL after 5s
           'setpriv', '--reuid', str(pw.pw_uid), '--regid', str(pw.pw_gid), '--init-groups', '--no-new-privs', '--',
           'env', '-i'] + env + ['/bin/bash', '--login']

    def child():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    p = subprocess.Popen(cmd, stdin=sfd, stdout=sfd, stderr=sfd, cwd=pw.pw_dir, preexec_fn=child, close_fds=True)
    os.close(sfd)
    return p, mfd


def session(conn):
    actor = '-'
    user = None
    sid = None
    p = None
    try:
        ip, host = handshake(conn)
        ws = WS(conn)
        conn.settimeout(30)
        op, msg = ws.recv()
        try:
            hello = json.loads(msg)
        except ValueError:
            raise Closed()
        t = take_ticket(hello.get('ticket'), ip)
        if not t:
            ws.send(b'\r\n\x1b[31m[ticket expired - reload the page]\x1b[0m\r\n')
            ws.close(4001, 'bad ticket')
            raise Closed()
        user, actor = t['user'], t.get('actor', '-')
        with ALOCK:
            if ACTIVE.get(user, 0) >= MAX_PER_USER:
                ws.send(b'\r\n\x1b[31m[too many open terminals for this account]\x1b[0m\r\n')
                ws.close(4002, 'too many')
                raise Closed()
            ACTIVE[user] = ACTIVE.get(user, 0) + 1
        sid = '%s-%s%s' % (user, 'o' if t.get('by') == 'owner' else 'c', os.urandom(4).hex())
        cols = max(20, min(400, int(hello.get('cols', 100))))
        rows = max(5, min(200, int(hello.get('rows', 30))))
        os.makedirs(REC, mode=0o700, exist_ok=True)
        recf = open(os.path.join(REC, '%s-%s.log' % (datetime.datetime.now().strftime('%Y%m%d-%H%M%S'), sid)), 'ab')
        os.chmod(recf.name, 0o600)
        recf.write(('# %s terminal for %s by %s from %s\n' % (now(), user, actor, ip)).encode())
        audit(actor, 'term.open', {'user': user, 'sid': sid, 'ip': ip}, True)
        p, mfd = spawn(user, sid, cols, rows)
        conn.settimeout(None)
        state = {'last': time.time(), 'start': time.time(), 'done': False}

        def reader():
            try:
                while not state['done']:
                    r, _, _ = select.select([mfd], [], [], 1.0)
                    if not r:
                        if time.time() - state['last'] > IDLE or time.time() - state['start'] > MAX_SESSION:
                            ws.send(b'\r\n\x1b[33m[session closed: idle/time limit]\x1b[0m\r\n')
                            break
                        continue
                    try:
                        data = os.read(mfd, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    recf.write(data)
                    ws.send(data)
            except Exception:
                pass
            state['done'] = True
            try:
                ws.close(1000, 'bye')
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        th = threading.Thread(target=reader, daemon=True)
        th.start()
        while not state['done']:
            op, msg = ws.recv()
            if op == 1:   # text = control JSON
                try:
                    j = json.loads(msg)
                except ValueError:
                    continue
                if j.get('t') == 'r':
                    c2 = max(20, min(400, int(j.get('c', 80)))); r2 = max(5, min(200, int(j.get('r', 24))))
                    fcntl.ioctl(mfd, termios.TIOCSWINSZ, struct.pack('HHHH', r2, c2, 0, 0))
                continue
            state['last'] = time.time()
            os.write(mfd, msg)
    except (Closed, OSError, ValueError):
        pass
    finally:
        if p is not None:
            subprocess.run(['systemctl', 'kill', '--signal=SIGKILL', 'onwebs-term-%s.scope' % sid], capture_output=True, timeout=20)
            try:
                p.kill()
            except OSError:
                pass
            p.wait()
            audit(actor, 'term.close', {'user': user, 'sid': sid}, True)
        if user and sid:
            with ALOCK:
                ACTIVE[user] = max(0, ACTIVE.get(user, 1) - 1)
        try:
            conn.close()
        except OSError:
            pass


def main():
    os.umask(0o077)
    os.makedirs(os.path.dirname(SOCK), exist_ok=True)
    if os.environ.get('LISTEN_FDS') == '1':
        s = socket.socket(fileno=3)
    else:
        if os.path.exists(SOCK):
            os.unlink(SOCK)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(SOCK)
        os.chown(SOCK, 0, grp.getgrnam('www-data').gr_gid)
        os.chmod(SOCK, 0o660)
        s.listen(16)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    while True:
        c, _ = s.accept()
        threading.Thread(target=session, args=(c,), daemon=True).start()


if __name__ == '__main__':
    main()

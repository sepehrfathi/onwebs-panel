#!/usr/bin/python3 -I
# onwebs-agent — lets another server's OnWebs panel read this server and act on it, through a short allowlist.
# Runs as the unprivileged onwebs-panel user (systemd), HTTPS only, and forwards each signed call to the local root helper
# (/run/onwebs-panel/helper.sock) with the actor "remote:<panel> <user>". Stdlib only.
#
#   POST /v1/call   body {"op": "...", "args": {...}, "from": "<panel name>", "actor": "<who>"}   (at most 64 KB)
#   X-OWP-Ts:    unix time in seconds (±60 s)
#   X-OWP-Nonce: 16-64 characters [A-Za-z0-9_-], never seen before (replays are refused)
#   X-OWP-Sig:   hex HMAC-SHA256(secret, "<ts>|<nonce>|<sha256 hex of the body>")
#
# The TLS certificate, its key and the shared secret come from systemd LoadCredential= (cert, key, secret), so this user
# never needs read access to /etc/letsencrypt or to /etc/onwebs-panel/agent.secret. Every call is logged to the journal
# (no secrets). Which services and containers may be acted on is decided by this server's own /etc/onwebs-panel/server.json.
import hashlib, hmac, io, ipaddress, json, os, re, socket, ssl, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SOCK = '/run/onwebs-panel/helper.sock'
OPS = {'sys.health', 'metrics.sys', 'metrics.net', 'metrics.spark', 'metrics.rows', 'f2b.status',
       'srv.list', 'srv.logs', 'srv.action', 'ct.action',
       'srv.overview', 'site.list', 'site.visits'}   # v1.6 part C, read only (never site.wire/unwire: root shell only)
MAX_BODY = 64 * 1024
MAX_ANSWER = 16 * 1024 * 1024
SKEW = 60                    # seconds a signed request stays valid, both ways
RATE = (240, 60)             # requests per IP per 60 s
FAILS = (20, 600, 600)       # 20 refused requests within 10 min block that IP for 10 min
CONCURRENT = 16
PER_IP = 4                   # connections at the same time from one address
HANDSHAKE_S = 10             # the TLS handshake as a whole
REQUEST_S = 20               # from accepting the connection to the last byte of the request body
RE_NONCE = re.compile(r'^[A-Za-z0-9_-]{16,64}$')
RE_SIG = re.compile(r'^[0-9a-f]{64}$')
RE_TS = re.compile(r'^[0-9]{9,11}$')
RE_FROM = re.compile(r'^[a-z0-9][a-z0-9-]{0,31}$')
RE_OP = re.compile(r'^[a-z0-9]{1,16}\.[a-z_]{1,16}$')   # digits too: f2b.status

LOCK = threading.Lock()
NONCES = {}                  # nonce -> time seen (kept 2 x SKEW)
HITS = {}                    # ip -> [times]
BAD = {}                     # ip -> [times of refused requests]
BLOCKED = {}                 # ip -> until
SLOTS = threading.BoundedSemaphore(CONCURRENT)
ACTIVE = {}                  # ip -> open connections
START = int(time.time())     # requests signed before this agent started are refused: a restart empties NONCES
CONN = threading.local()     # per connection thread: the deadline of the request


def log(**kw):
    kw = {'t': time.strftime('%Y-%m-%d %H:%M:%S'), **kw}
    sys.stderr.write(json.dumps(kw, ensure_ascii=False) + '\n')
    sys.stderr.flush()


def cred(name):
    d = os.environ.get('CREDENTIALS_DIRECTORY')
    if not d:
        sys.exit('onwebs-agent: no systemd credentials (LoadCredential=cert, key, secret)')
    return os.path.join(d, name)


def load_secret():
    v = open(cred('secret'), encoding='ascii').read().strip()
    if not re.fullmatch(r'[A-Za-z0-9+/=_-]{32,512}', v):
        sys.exit('onwebs-agent: the shared secret is empty or invalid')
    return v.encode()


def allow_list():
    """AGENT_ALLOW: the addresses or networks that may connect, comma-separated. Required: 0.0.0.0/0,::/0 opens it to all."""
    nets = []
    for x in filter(None, (y.strip() for y in (os.environ.get('AGENT_ALLOW') or '').split(','))):
        nets.append(ipaddress.ip_network(x, strict=False))
    if not nets:
        raise ValueError('empty: list the panel server address (0.0.0.0/0,::/0 to allow all)')
    return nets


SECRET = None
ALLOW = []


def plain_ip(ip):
    return ip[7:] if ip.startswith('::ffff:') else ip


def ip_allowed(ip):
    if not ALLOW:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in ALLOW)


def rate_ok(ip):
    now = time.time()
    with LOCK:
        if BLOCKED.get(ip, 0) > now:
            return False
        h = [t for t in HITS.get(ip, ()) if t > now - RATE[1]]
        h.append(now)
        HITS[ip] = h
        if len(HITS) > 10000:   # forget idle addresses
            for k in [k for k, v in HITS.items() if not v or v[-1] < now - RATE[1]]:
                HITS.pop(k, None)
        return len(h) <= RATE[0]


def refused(ip):
    now = time.time()
    with LOCK:
        b = [t for t in BAD.get(ip, ()) if t > now - FAILS[1]]
        b.append(now)
        BAD[ip] = b
        if len(b) >= FAILS[0]:
            BLOCKED[ip] = now + FAILS[2]
            log(ip=ip, event='blocked', minutes=FAILS[2] // 60)


def slot_take(ip):
    """A connection slot: at most CONCURRENT in all and PER_IP from one address (one host cannot hold every slot)."""
    with LOCK:
        if ACTIVE.get(ip, 0) >= PER_IP:
            return False
        if not SLOTS.acquire(blocking=False):
            return False
        ACTIVE[ip] = ACTIVE.get(ip, 0) + 1
        return True


def slot_free(ip):
    with LOCK:
        n = ACTIVE.get(ip, 0) - 1
        if n > 0:
            ACTIVE[ip] = n
        else:
            ACTIVE.pop(ip, None)
        SLOTS.release()


class DeadlineReader(io.RawIOBase):
    """Reads the request from the TLS socket, but never past the connection's deadline: a client that drips one byte
    every few seconds is dropped as one that sends nothing."""

    def __init__(self, sock, end):
        self.sock, self.end = sock, end

    def readable(self):
        return True

    def readinto(self, b):
        left = self.end - time.monotonic()
        if left <= 0:
            raise socket.timeout('request deadline')
        self.sock.settimeout(left)
        return self.sock.recv_into(b)


def nonce_fresh(nonce, now):
    with LOCK:
        if len(NONCES) > 5000:
            for k in [k for k, t in NONCES.items() if t < now - 2 * SKEW]:
                del NONCES[k]
        if nonce in NONCES or len(NONCES) > 200000:
            return False
        NONCES[nonce] = now
        return True


def helper_call(op, args, actor):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    try:
        s.connect(SOCK)
        s.sendall(json.dumps({'op': op, 'args': args, 'actor': actor}, ensure_ascii=False).encode() + b'\n')
        buf = b''
        while True:
            b = s.recv(65536)
            if not b:
                break
            buf += b
            if len(buf) > MAX_ANSWER:
                raise OSError('answer too large')
        return buf
    finally:
        s.close()


class Handler(BaseHTTPRequestHandler):
    server_version = 'onwebs-agent'
    sys_version = ''
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *a):   # the default access log goes to stderr unstructured; calls are logged by log()
        pass

    def setup(self):
        super().setup()
        plain, self.rfile = self.rfile, io.BufferedReader(DeadlineReader(self.connection, getattr(CONN, 'end', time.monotonic() + REQUEST_S)))
        plain.close()   # the stock reader (per-read timeout only) is never used

    def answer(self, code, obj):
        body = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def deny(self, code, why, ip, op='', count=True):
        if count:
            refused(ip)
        log(ip=ip, op=op, status=code, error=why)
        self.answer(code, {'ok': False, 'error': why})

    def do_GET(self):
        self.deny(404, 'not found', plain_ip(self.client_address[0]), count=False)

    def do_POST(self):
        ip = plain_ip(self.client_address[0])
        t0 = time.time()
        try:
            n = int(self.headers.get('Content-Length', ''))
        except ValueError:
            return self.deny(411, 'length required', ip)
        if n < 2 or n > MAX_BODY:
            if 0 < n <= 16 * MAX_BODY:   # drain a modest body so the client reads the 413 (larger ones: just close)
                self.rfile.read(n)
            return self.deny(413, 'body too large', ip)
        body = self.rfile.read(n)   # read before any answer, so the client gets the answer and not a reset
        self.connection.settimeout(15)   # the request is in; the answer is written with a normal timeout
        if len(body) != n:
            return self.deny(400, 'short body', ip)
        if self.path != '/v1/call':
            return self.deny(404, 'not found', ip)
        ts, nonce, sig = (self.headers.get(h, '') for h in ('X-OWP-Ts', 'X-OWP-Nonce', 'X-OWP-Sig'))
        if not (RE_TS.match(ts) and RE_NONCE.match(nonce) and RE_SIG.match(sig)):
            return self.deny(401, 'missing or malformed signature headers', ip)
        want = hmac.new(SECRET, ('%s|%s|%s' % (ts, nonce, hashlib.sha256(body).hexdigest())).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, sig):
            return self.deny(401, 'bad signature', ip)
        now = time.time()
        if abs(now - int(ts)) > SKEW:
            return self.deny(401, 'stale or future timestamp', ip)
        if int(ts) < START:   # signed before this agent started: its nonce may have been used before the restart
            return self.deny(401, 'signed before the agent started', ip)
        if not nonce_fresh(nonce, now):
            return self.deny(401, 'replayed nonce', ip)
        try:
            req = json.loads(body)
        except ValueError:
            return self.deny(400, 'body is not JSON', ip)
        if not isinstance(req, dict):
            return self.deny(400, 'body must be an object', ip)
        op, args = req.get('op'), req.get('args') if req.get('args') is not None else {}
        frm = req.get('from') if isinstance(req.get('from'), str) and RE_FROM.match(req.get('from')) else 'panel'
        who = re.sub(r'[^A-Za-z0-9@._:\- ]', '?', str(req.get('actor') or ''))[:60]
        if not isinstance(op, str) or not RE_OP.match(op) or op not in OPS:   # signed by the panel: an op of a newer panel
            return self.deny(403, 'op not allowed', ip, op=str(op)[:40], count=False)   # version, not an attack (never blocks it)
        if not isinstance(args, dict) or 'user' in args:
            return self.deny(400, 'invalid args', ip, op=op)
        actor = ('remote:%s %s' % (frm, who)).strip()[:80]
        try:
            out = helper_call(op, args, actor)
            res = json.loads(out)
        except (OSError, ValueError) as e:
            log(ip=ip, op=op, by=actor, status=502, error=type(e).__name__)
            return self.answer(502, {'ok': False, 'error': 'helper unavailable'})
        ok = isinstance(res, dict) and res.get('ok') is True
        keys = {k: (v if isinstance(v, (int, float, bool)) or (isinstance(v, str) and len(v) <= 80) else '…') for k, v in args.items() if k != 'confirm'}
        log(ip=ip, op=op, by=actor, args=keys, status=200, ok=ok, ms=int((time.time() - t0) * 1000),
            **({} if ok else {'error': str(res.get('error') if isinstance(res, dict) else 'bad answer')[:200]}))
        self.answer(200, out.strip())


class Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    request_queue_size = 64
    allow_reuse_address = True

    def __init__(self, addr, ctx, family):
        self.address_family = family
        self.ctx = ctx
        super().__init__(addr, Handler)

    def server_bind(self):
        if self.address_family == socket.AF_INET6:   # one socket for IPv4 and IPv6
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def process_request(self, request, client_address):
        ip = plain_ip(client_address[0])
        if not ip_allowed(ip) or not rate_ok(ip) or not slot_take(ip):   # before any TLS work
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            slot_free(ip)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            slot_free(plain_ip(client_address[0]))

    def finish_request(self, request, client_address):
        CONN.end = time.monotonic() + REQUEST_S   # handshake + request, as a whole
        request.settimeout(HANDSHAKE_S)           # the TLS handshake runs here in the connection's own thread, bounded as a whole
        try:
            tls = self.ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return
        try:
            Handler(tls, client_address, self)
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                tls.close()
            except OSError:
                pass


def main():
    global SECRET, ALLOW
    port = int(os.environ.get('AGENT_PORT') or 10000)
    if not 1024 <= port <= 65535:
        sys.exit('onwebs-agent: AGENT_PORT must be 1024-65535')
    SECRET = load_secret()
    try:
        ALLOW = allow_list()
    except ValueError as e:   # no list = nobody; the firewall alone is not enough
        sys.exit('onwebs-agent: AGENT_ALLOW: %s' % e)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cred('cert'), cred('key'))
    try:
        srv = Server(('::', port), ctx, socket.AF_INET6)
    except OSError:   # no IPv6 on this host
        srv = Server(('0.0.0.0', port), ctx, socket.AF_INET)
    log(event='listening', port=port, allow=[str(n) for n in ALLOW], ops=sorted(OPS))
    srv.serve_forever()


if __name__ == '__main__':
    main()

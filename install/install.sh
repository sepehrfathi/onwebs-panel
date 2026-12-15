#!/bin/bash
# OnWebs Panel installer (ویرا وب آریا) — idempotent; safe to re-run for upgrades.
# Usage (as root, from the unpacked package):
#   ADMIN_HOST=admin.example.com CLIENT_HOST=panel.example.com ADMIN_EMAIL=you@example.com OWNER_USER=admin ./install/install.sh
# Needs: Ubuntu 24.04, nginx, Apache on 127.0.0.1:8080, php8.3-fpm (+ optional php7.4-fpm), MariaDB, certbot, fail2ban.
# v1.6 options, all opt-in (unset = exactly the behaviour above); see README:
#   PANEL_PORT=10000  PANEL_CERT=… PANEL_KEY=…  PANEL_DEFAULT_SERVER=0  ADMIN_ONLY=1  TRAFFIC_LOG=0  F2B_PORT=…  HOSTING=0  AGENT_ONLY=1
#   TRAFFIC_LOG=noq (v1.6 part C): only installs the query-free log format + snippet (no vhost is edited; wire a site with
#   "onwebs-panelctl site.wire", see README)
#   HOUSEKEEPING=1 (session cleanup + log rotation; on by default only with AGENT_ONLY=1, HOSTING=0 or a PANEL_PORT)
#   with AGENT_ONLY=1 (remote agent):  AGENT_CERT=… AGENT_KEY=…  AGENT_ALLOW=<panel server IP>[,…] (required)  AGENT_PORT=10000
# Options given once are kept in /etc/onwebs-panel/panel.json ("admin_port", "hosting", "install"), so a plain re-run keeps them;
# an option set in the environment always wins.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
SRC=$(cd "$(dirname "$0")/.." && pwd)
PJ=/etc/onwebs-panel/panel.json
OPTS="PANEL_PORT PANEL_CERT PANEL_KEY PANEL_DEFAULT_SERVER ADMIN_ONLY TRAFFIC_LOG F2B_PORT HOSTING AGENT_ONLY AGENT_PORT AGENT_CERT AGENT_KEY AGENT_ALLOW HOUSEKEEPING"
# remembered values (and the hosts of an existing install) fill in only what the environment leaves unset
while IFS='=' read -r k v; do
  case " $OPTS ADMIN_HOST CLIENT_HOST " in *" $k "*) [ -n "${!k:-}" ] || printf -v "$k" '%s' "$v" ;; esac
done < <(python3 -I - "$PJ" "$OPTS" <<'PY'
import json, re, sys
try:
    c = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    c = {}
c = c if isinstance(c, dict) else {}
i = c.get('install') if isinstance(c.get('install'), dict) else {}
out = {k: i.get(k) for k in sys.argv[2].split()}
out.update(ADMIN_HOST=c.get('admin_host'), CLIENT_HOST=c.get('client_host'), PANEL_PORT=c.get('admin_port'),
           HOSTING='0' if c.get('hosting') is False else None)
for k, v in out.items():
    if v not in (None, '') and re.fullmatch(r'[A-Za-z0-9._/@+:,-]{1,255}', str(v)):
        print('%s=%s' % (k, v))
PY
)
SET=""; for k in $OPTS; do [ -z "${!k:-}" ] || SET="$SET $k=${!k}"; done   # options given (now or before): kept in panel.json
: "${AGENT_ONLY:=0}"; : "${ADMIN_ONLY:=0}"; : "${PANEL_PORT:=443}"; : "${PANEL_DEFAULT_SERVER:=1}"; : "${TRAFFIC_LOG:=1}"
if [ "$AGENT_ONLY" = 1 ] && [ -z "${HOSTING:-}" ]; then HOSTING=0; SET="$SET HOSTING=0"; fi   # an agent-only server hosts no sites
: "${HOSTING:=1}"; : "${PANEL_CERT:=/etc/ssl/certs/ssl-cert-snakeoil.pem}"; : "${PANEL_KEY:=/etc/ssl/private/ssl-cert-snakeoil.key}"
if [ -z "${HOUSEKEEPING:-}" ]; then   # v1.6-style servers clean old sessions and rotate the panel logs; a plain install adds no file for it
  if [ "$AGENT_ONLY" = 1 ] || [ "$HOSTING" = 0 ] || [ "$PANEL_PORT" != 443 ]; then HOUSEKEEPING=1; else HOUSEKEEPING=0; fi
fi
if [ -z "${F2B_PORT:-}" ]; then if [ "$PANEL_PORT" = 443 ]; then F2B_PORT=http,https; else F2B_PORT=$PANEL_PORT; fi; fi
if [ "$AGENT_ONLY" = 1 ]; then : "${ADMIN_HOST:=}"; : "${CLIENT_HOST:=$ADMIN_HOST}"
else : "${ADMIN_HOST:?set ADMIN_HOST}"; [ "$ADMIN_ONLY" = 1 ] && : "${CLIENT_HOST:=$ADMIN_HOST}"; : "${CLIENT_HOST:?set CLIENT_HOST}"; fi
: "${ADMIN_EMAIL:=}"; : "${OWNER_USER:=admin}"; : "${WEBMAIL_URL:=}"
# validate before anything changes
die(){ echo "onwebs-panel install: $*" >&2; exit 1; }
for k in AGENT_ONLY ADMIN_ONLY PANEL_DEFAULT_SERVER HOSTING HOUSEKEEPING; do case ${!k} in 0|1) ;; *) die "$k must be 0 or 1";; esac; done
case $TRAFFIC_LOG in 0|1|noq) ;; *) die "TRAFFIC_LOG must be 0, 1 or noq";; esac
[[ $PANEL_PORT =~ ^[1-9][0-9]{0,4}$ ]] && [ "$PANEL_PORT" -le 65535 ] && [ "$PANEL_PORT" != 80 ] || die "PANEL_PORT must be a TCP port (not 80)"
[[ $F2B_PORT =~ ^[a-z0-9,:]{1,60}$ ]] || die "F2B_PORT: ports or service names separated by commas"
for h in "$ADMIN_HOST" "$CLIENT_HOST"; do [[ $h =~ ^[A-Za-z0-9.-]{0,253}$ ]] || die "invalid host name: $h"; done
for f in "$PANEL_CERT" "$PANEL_KEY"; do [[ $f =~ ^/[A-Za-z0-9._/@+-]{1,255}$ ]] || die "invalid certificate path: $f"; done
if [ "$AGENT_ONLY" != 1 ]; then
  for f in "$PANEL_CERT" "$PANEL_KEY"; do case $f in /etc/ssl/*snakeoil*) ;; *) [ -r "$f" ] || die "certificate file not found: $f";; esac; done
  if [ "$PANEL_PORT" != 443 ]; then   # nginx -t does not notice a port held by another program; the reload would then fail silently
    busy=$(ss -Hltnp "sport = :$PANEL_PORT" 2>/dev/null | grep -v '"nginx"' || true)
    [ -z "$busy" ] || die "port $PANEL_PORT is in use by another program (stop it first, e.g. Webmin):
$busy"
    # browsers send a host name's cookies to every port of it: another site on the same name receives the panel's session cookie
    shared=$(grep -lisE "^[[:space:]]*server_name([[:space:]][^;]*)?[[:space:]]${ADMIN_HOST//./\\.}([[:space:];]|\$)" /etc/nginx/sites-enabled/* 2>/dev/null | grep -v '/onwebs-panel$' || true)
    [ -z "$shared" ] || echo "onwebs-panel install: WARNING: $ADMIN_HOST is also a site on this server ($(echo $shared)). Browsers send the panel's session cookie to every port of that name, so that site receives it too. A host name of the panel's own is safer; meanwhile the panel ties its session to the browser's IP address (panel.json \"session_bind_ip\", on by default when the panel has its own port)." >&2
  fi
  # a certbot-managed panel vhost is kept as it is: it must already listen on the panel port, or panel.json and nginx disagree
  N0=/etc/nginx/sites-available/onwebs-panel
  if [ -f "$N0" ] && grep -q "managed by Certbot" "$N0" && ! grep -Eq "^[[:space:]]*listen[[:space:]]+([^[:space:];]*:)?$PANEL_PORT([[:space:];]|\$)" "$N0"; then
    die "$N0 is managed by certbot and does not listen on port $PANEL_PORT, and the installer never rewrites it. Move it away (the installer then writes a new one; run certbot again if needed) or run without PANEL_PORT."
  fi
fi
: "${AGENT_PORT:=10000}"; : "${AGENT_ALLOW:=}"; : "${AGENT_CERT:=}"; : "${AGENT_KEY:=}"   # v1.6 remote agent (AGENT_ONLY=1 only)
[[ $AGENT_PORT =~ ^[1-9][0-9]{3,4}$ ]] && [ "$AGENT_PORT" -ge 1024 ] && [ "$AGENT_PORT" -le 65535 ] || die "AGENT_PORT must be a TCP port 1024-65535"
[[ $AGENT_ALLOW =~ ^[0-9A-Fa-f.:/,]{0,255}$ ]] || die "AGENT_ALLOW: IP addresses or networks separated by commas"
for f in "$AGENT_CERT" "$AGENT_KEY"; do [[ $f =~ ^(/[A-Za-z0-9._/@+-]{1,255})?$ ]] || die "invalid certificate path: $f"; done
if [ "$AGENT_ONLY" = 1 ]; then
  [ -n "$AGENT_CERT" ] && [ -n "$AGENT_KEY" ] || die "AGENT_ONLY=1 needs AGENT_CERT and AGENT_KEY (certificate chain and key for the agent's HTTPS, e.g. /etc/letsencrypt/live/<host>/fullchain.pem and privkey.pem)"
  for f in "$AGENT_CERT" "$AGENT_KEY"; do [ -r "$f" ] || die "agent certificate file not found: $f"; done
  [ -n "$AGENT_ALLOW" ] || die "AGENT_ONLY=1 needs AGENT_ALLOW: the IP address of the panel server that manages this one (a comma-separated list; 0.0.0.0/0,::/0 lets every address try, the firewall alone then decides)"
  python3 -I -c 'import ipaddress, sys; [ipaddress.ip_network(x.strip(), strict=False) for x in sys.argv[1].split(",") if x.strip()]' "$AGENT_ALLOW" 2>/dev/null \
    || die "AGENT_ALLOW: not a list of IP addresses or networks: $AGENT_ALLOW"
  amain=$(systemctl show -p MainPID --value onwebs-agent.service 2>/dev/null || echo 0)
  busy=$(ss -Hltnp "sport = :$AGENT_PORT" 2>/dev/null | grep -v "pid=${amain:-0}," || true)   # our own agent may hold it
  [ -z "$busy" ] || die "port $AGENT_PORT is in use by another program (stop it first, e.g. Webmin):
$busy"
fi
TS=$(date +%F_%H%M%S); RB=/root/rollback/panel/install-$TS; mkdir -p "$RB"; chmod 700 /root/rollback /root/rollback/panel 2>/dev/null || true
bk(){ for f in "$@"; do [ -e "$f" ] && [ ! -e "$RB$f" ] && { mkdir -p "$RB$(dirname "$f")"; cp -a "$f" "$RB$f"; }; done; return 0; }   # first copy of a run wins
log(){ echo "[onwebs-panel] $*"; [ -w /root/setup-log.md ] && echo "- [panel] $(date '+%F %T') $*" >> /root/setup-log.md; return 0; }
apt_install(){   # never let needrestart bounce other services in the middle of an install
  NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" >/dev/null \
  || { NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null \
       && NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" >/dev/null; }
}
PANEL_URL=https://$ADMIN_HOST; [ "$PANEL_PORT" = 443 ] || PANEL_URL=$PANEL_URL:$PANEL_PORT

if [ "$AGENT_ONLY" != 1 ]; then
  MISSING=""; for p in php8.3-fpm php8.3-cli php8.3-mbstring; do dpkg -s "$p" >/dev/null 2>&1 || MISSING="$MISSING $p"; done
  # shellcheck disable=SC2086 # a list of package names
  [ -z "$MISSING" ] || { log "installing$MISSING"; apt_install $MISSING; }   # mbstring: login uses mb_strtolower
  command -v qrencode >/dev/null || apt_install qrencode
  dpkg -s php8.3-sqlite3 >/dev/null 2>&1 || apt_install php8.3-sqlite3
  case $PANEL_CERT in /etc/ssl/*snakeoil*) [ -f /etc/ssl/private/ssl-cert-snakeoil.key ] || apt_install ssl-cert;; esac
fi

# 1. user and directories (the helper's socket group is onwebs-panel, so the user exists on agent-only servers too)
getent group onwebs-panel >/dev/null || groupadd --system onwebs-panel
id onwebs-panel >/dev/null 2>&1 || useradd --system -g onwebs-panel -d /var/lib/onwebs-panel -M -s /usr/sbin/nologin onwebs-panel
install -d -m 750 -o onwebs-panel -g onwebs-panel /var/lib/onwebs-panel
install -d -m 750 -o root -g onwebs-panel /etc/onwebs-panel /var/log/onwebs-panel
[ -f /var/log/onwebs-panel/audit.log ] || install -m 600 -o root -g root /dev/null /var/log/onwebs-panel/audit.log
if [ "$AGENT_ONLY" != 1 ]; then
  install -d -m 700 -o onwebs-panel -g onwebs-panel /var/lib/onwebs-panel/xfer /var/lib/onwebs-panel/tmp /var/lib/onwebs-panel/sessions
  install -d -m 755 -o onwebs-panel -g onwebs-panel /var/lib/onwebs-panel-brand
  install -d -m 700 /etc/onwebs-panel/suspended
  [ -f /var/log/onwebs-panel/auth.log ] || install -m 640 -o onwebs-panel -g onwebs-panel /dev/null /var/log/onwebs-panel/auth.log
  install -d -m 755 /var/www/onwebs-suspended
  install -m 644 "$SRC/install/suspended.html" /var/www/onwebs-suspended/index.html
fi

# 2. code (root-owned, read-only for the panel user)
if [ "$AGENT_ONLY" != 1 ]; then
  [ -d /opt/onwebs-panel ] && cp -a /opt/onwebs-panel "$RB/opt-onwebs-panel"
  rsync -a --delete --chown=root:root --chmod=D755,F644 "$SRC/app/" /opt/onwebs-panel/
fi
install -d -m 755 /usr/local/lib/onwebs-panel
bk /usr/local/lib/onwebs-panel/paneld.py
install -m 700 -o root -g root "$SRC/helper/paneld.py" /usr/local/lib/onwebs-panel/paneld.py
python3 -I -m py_compile /usr/local/lib/onwebs-panel/paneld.py

# 3. config (panel.json: written once; v1.6 options given now or before are merged in)
if [ ! -f "$PJ" ] || [ -n "$SET" ]; then
  bk "$PJ"
  # shellcheck disable=SC2086 # $SET is a list of KEY=value words (values validated above, no spaces)
  python3 -I - "$PJ" "$ADMIN_HOST" "$CLIENT_HOST" "$ADMIN_EMAIL" "$WEBMAIL_URL" $SET <<'PY'
import json, os, sys
p, a, c, e, w = sys.argv[1:6]
opts = dict(x.split('=', 1) for x in sys.argv[6:])
d = json.load(open(p)) if os.path.exists(p) else {'admin_host': a, 'client_host': c, 'admin_email': e, 'webmail_url': w}
if 'PANEL_PORT' in opts:
    d['admin_port'] = int(opts.pop('PANEL_PORT'))
if 'HOSTING' in opts:
    if opts.pop('HOSTING') == '0':
        d['hosting'] = False      # the root helper refuses every hosting op
    else:
        d.pop('hosting', None)
if opts:
    d['install'] = opts           # remembered for the next plain re-run
else:
    d.pop('install', None)
json.dump(d, open(p + '.new', 'w'), indent=1)
os.replace(p + '.new', p)
PY
fi
chown root:onwebs-panel "$PJ"; chmod 640 "$PJ"
if [ ! -f /etc/onwebs-panel/accounts.json ]; then
  if [ -f "$SRC/install/accounts.seed.json" ]; then cp "$SRC/install/accounts.seed.json" /etc/onwebs-panel/accounts.json
  else echo '{"accounts": {}}' > /etc/onwebs-panel/accounts.json; fi
fi
chown root:root /etc/onwebs-panel/accounts.json; chmod 600 /etc/onwebs-panel/accounts.json

if [ "$AGENT_ONLY" != 1 ]; then
# 4a. graceful php-fpm reloads: running requests may finish (up to 30s) instead of being killed on reload
for V in 8.3 7.4; do
  C=/etc/php/$V/fpm/php-fpm.conf
  if [ -f "$C" ] && ! grep -q '^process_control_timeout' "$C"; then bk "$C"; sed -i 's/^;process_control_timeout = .*/process_control_timeout = 30s/' "$C"; php-fpm$V -t 2>/dev/null && systemctl reload php$V-fpm; fi
done
# 4. php-fpm pool for the panel
P=/etc/php/8.3/fpm/pool.d/onwebs-panel.conf; bk "$P"
install -m 644 "$SRC/install/pool.conf" "$P"
php-fpm8.3 -t 2>&1 | tail -1
systemctl reload php8.3-fpm
fi

# 5. root helper (socket-activated)
bk /etc/systemd/system/onwebs-paneld.socket /etc/systemd/system/onwebs-paneld.service
install -m 644 "$SRC/install/onwebs-paneld.socket" "$SRC/install/onwebs-paneld.service" /etc/systemd/system/
install -m 700 -o root -g root "$SRC/install/onwebs-panelctl" /usr/local/sbin/onwebs-panelctl
systemctl daemon-reload
systemctl enable --now onwebs-paneld.socket >/dev/null
systemctl restart onwebs-paneld.service

if [ "$AGENT_ONLY" != 1 ]; then
# 6. database + first owner (password goes to /root/.secrets only)
runuser -u onwebs-panel -- php8.3 /opt/onwebs-panel/bin/cli.php init >/dev/null
SEC=/root/.secrets/onwebs-panel-owner.txt
install -d -m 700 /root/.secrets
if [ ! -f "$SEC" ]; then
  PW=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-18)7
  printf '%s\n' "$PW" | runuser -u onwebs-panel -- php8.3 /opt/onwebs-panel/bin/cli.php create-owner "$OWNER_USER"
  (umask 077; printf 'url: %s\nusername: %s\ntemporary password: %s\n(must be changed at first login; 2FA is then required)\n' "$PANEL_URL" "$OWNER_USER" "$PW" > "$SEC")
  unset PW
  log "owner login $OWNER_USER created; temp password in $SEC"
elif grep -q '^url: ' "$SEC" && ! grep -qxF "url: $PANEL_URL" "$SEC"; then   # the address changed (e.g. PANEL_PORT later)
  sed -i "s|^url: .*|url: $PANEL_URL|" "$SEC"; log "owner credentials file: url is now $PANEL_URL"
fi

# 7. nginx vhosts
N=/etc/nginx/sites-available/onwebs-panel; bk "$N"
# limit zones the vhost uses: OnWebs servers define them in their baseline; elsewhere the panel brings its own file
Z=/etc/nginx/conf.d/onwebs-zones.conf
ZONES=$(python3 -I - "$Z" "$SRC/install/nginx-zones.conf" <<'PY'
import glob, os, re, subprocess, sys
own, tmpl = sys.argv[1:3]
rx = {'onwebs_app': r'^\s*limit_req_zone\s[^;#]*\bzone=onwebs_app:', 'onwebs_conn': r'^\s*limit_conn_zone\s[^;#]*\bzone=onwebs_conn:'}
parts = {}
try:   # every file nginx really loads, by name (any byte in any of them: decoded leniently)
    p = subprocess.run(['nginx', '-T'], capture_output=True, timeout=60)
    if p.returncode == 0:
        for blk in re.split(r'^# configuration file ', p.stdout.decode('utf-8', 'replace'), flags=re.M)[1:]:
            name, _, body = blk.partition('\n')
            parts[name.rstrip(':').strip()] = body
except Exception:
    parts = {}
if not parts:           # config broken right now (or nginx -T unusable): read the usual places
    for f in ['/etc/nginx/nginx.conf'] + glob.glob('/etc/nginx/conf.d/*.conf') + glob.glob('/etc/nginx/sites-enabled/*'):
        try:
            parts[os.path.realpath(f)] = open(f, errors='replace').read()
        except OSError:
            pass
have = {z for z, r in rx.items() for f, body in parts.items() if f != own and re.search(r, body, re.M)}
lines = open(tmpl).read().splitlines()
need = [l for l in lines if any('zone=%s:' % z in l for z in rx if z not in have)]
print('\n'.join([l for l in lines if l.startswith('#')] + need) if need else '')
PY
)
bk "$Z"
if [ -n "$ZONES" ]; then printf '%s\n' "$ZONES" > "$Z.new"; mv "$Z.new" "$Z"; chmod 644 "$Z"; log "nginx: limit zones in $Z"; else rm -f "$Z"; fi
python3 -I "$SRC/install/panel-vhost.py" "$SRC/install/nginx.conf.tmpl" "$ADMIN_HOST" "$CLIENT_HOST" "$PANEL_PORT" "$PANEL_CERT" "$PANEL_KEY" "$PANEL_DEFAULT_SERVER" "$ADMIN_ONLY" > "$N.new"
if [ -f "$N" ] && grep -q "managed by Certbot" "$N"; then rm -f "$N.new"; echo "nginx: keeping certbot-managed $N${SET:+ (v1.6 options are not applied to it)}"; else mv "$N.new" "$N"; fi
ln -sf "$N" /etc/nginx/sites-enabled/onwebs-panel
if ! nginx -t 2>/tmp/onwebs-panel-nginx.err; then
  cat /tmp/onwebs-panel-nginx.err >&2
  if [ -f "$RB$N" ]; then cp -a "$RB$N" "$N"; else rm -f /etc/nginx/sites-enabled/onwebs-panel; fi
  if [ -f "$RB$Z" ]; then cp -a "$RB$Z" "$Z"; else rm -f "$Z"; fi
  echo "nginx config test failed — reverted" >&2; exit 1
fi
systemctl reload nginx

# 8. fail2ban jail for panel logins (on the panel's own port when it is not 443)
bk /etc/fail2ban/filter.d/onwebs-panel.conf /etc/fail2ban/jail.d/onwebs-panel.local
install -m 644 "$SRC/install/f2b-filter.conf" /etc/fail2ban/filter.d/onwebs-panel.conf
install -m 644 "$SRC/install/f2b-jail.local" /etc/fail2ban/jail.d/onwebs-panel.local
[ "$F2B_PORT" = http,https ] || sed -i "s/^port     = http,https\$/port     = $F2B_PORT/" /etc/fail2ban/jail.d/onwebs-panel.local
fail2ban-client -t >/dev/null && systemctl reload fail2ban
fi

# 9. v1.1: usage collector, traffic log, Node app helper, web terminal
install -d -m 700 /var/lib/onwebs-panel-metrics
bk /etc/systemd/system/onwebs-panel-metrics.service /etc/systemd/system/onwebs-panel-metrics.timer
install -m 644 "$SRC/install/onwebs-panel-metrics.service" "$SRC/install/onwebs-panel-metrics.timer" /etc/systemd/system/
if [ "$AGENT_ONLY" != 1 ]; then
  install -m 644 "$SRC/install/listen-port.cjs" /usr/local/lib/onwebs-panel/listen-port.cjs
  install -d -m 700 /etc/onwebs-panel/apps /var/log/onwebs-panel/term
fi
if [ "$AGENT_ONLY" != 1 ] && [ "$HOSTING" = 1 ]; then   # the web terminal opens shells of hosting accounts only
  bk /usr/local/lib/onwebs-panel/onwebs-termd.py
  install -m 700 -o root -g root "$SRC/helper/onwebs-termd.py" /usr/local/lib/onwebs-panel/onwebs-termd.py
  python3 -I -m py_compile /usr/local/lib/onwebs-panel/onwebs-termd.py
  command -v setpriv >/dev/null || { echo "setpriv (util-linux) missing" >&2; exit 1; }
  bk /etc/systemd/system/onwebs-termd.service
  install -m 644 "$SRC/install/onwebs-termd.service" /etc/systemd/system/
fi
systemctl daemon-reload
systemctl enable --now onwebs-panel-metrics.timer >/dev/null
if [ "$AGENT_ONLY" != 1 ] && [ "$HOSTING" = 1 ]; then
  systemctl enable onwebs-termd.service >/dev/null; systemctl restart onwebs-termd.service
elif systemctl cat onwebs-termd.service >/dev/null 2>&1; then
  systemctl disable --now onwebs-termd.service >/dev/null 2>&1 || true; log "web terminal off (no hosting on this server)"
fi
if [ "$AGENT_ONLY" != 1 ]; then
if [ "$TRAFFIC_LOG" = 1 ]; then
# nginx: per-site traffic log (log_format in conf.d, an include in every site vhost that has its own access_log)
bk /etc/nginx/conf.d/onwebs-traffic.conf /etc/nginx/snippets/onwebs-traffic.conf
install -m 644 "$SRC/install/nginx-traffic-format.conf" /etc/nginx/conf.d/onwebs-traffic.conf
install -m 644 "$SRC/install/nginx-traffic-snippet.conf" /etc/nginx/snippets/onwebs-traffic.conf
for f in /etc/nginx/sites-enabled/*; do bk "$(readlink -f "$f")"; done
fi
python3 -I - "$TRAFFIC_LOG" "$PANEL_PORT" <<'PY'
import os, re, sys
traffic, port = sys.argv[1], sys.argv[2]
skip = {'onwebs-panel', 'onwebs-mail-api', '000-catchall', 'onwebs-autoconfig'}
for f in sorted(os.listdir('/etc/nginx/sites-enabled')) if traffic == '1' else []:
    if f in skip:
        continue
    p = os.path.realpath(os.path.join('/etc/nginx/sites-enabled', f))
    t = open(p).read()
    t2 = re.sub(r'^(\s*)(access_log\s+/var/log/nginx/[^;\s]+\.log;)[ \t]*\n(?!\s*include snippets/onwebs-traffic(-noq)?\.conf;)',
                r'\1\2\n\1include snippets/onwebs-traffic.conf;\n', t, flags=re.M)
    if t2 != t:
        open(p, 'w').write(t2)
        print('traffic log: ' + f)
# panel vhost (may be certbot-managed): websocket route for the web terminal (Host with the port when not on 443)
p = '/etc/nginx/sites-available/onwebs-panel'
t = open(p).read()
if '/term/ws' not in t:
    loc = ('    location = /term/ws {\n        proxy_pass http://unix:/run/onwebs-panel/term.sock;\n        proxy_http_version 1.1;\n'
           '        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection "upgrade";\n        proxy_set_header Host %s;\n'
           '        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header Origin $http_origin;\n'
           '        proxy_read_timeout 3600s;\n        proxy_send_timeout 3600s;\n    }\n') % ('$host' if port == '443' else '$http_host')
    t = t.replace('    location ~ ^/login(/2fa)?$ {', loc + '    location ~ ^/login(/2fa)?$ {', 1)
    open(p, 'w').write(t)
    print('panel: /term/ws added')
PY
if ! nginx -t 2>/tmp/onwebs-panel-nginx.err; then
  cat /tmp/onwebs-panel-nginx.err >&2
  for f in /etc/nginx/sites-enabled/*; do r=$(readlink -f "$f"); [ -f "$RB$r" ] && cp -a "$RB$r" "$r"; done
  if [ "$TRAFFIC_LOG" = 1 ]; then
    if [ -f "$RB/etc/nginx/conf.d/onwebs-traffic.conf" ]; then cp -a "$RB/etc/nginx/conf.d/onwebs-traffic.conf" /etc/nginx/conf.d/; else rm -f /etc/nginx/conf.d/onwebs-traffic.conf; fi
  fi
  nginx -t && systemctl reload nginx
  echo "nginx config test failed (v1.1 step) — reverted" >&2; exit 1
fi
systemctl reload nginx
fi

# 9b. v1.6 part C, TRAFFIC_LOG=noq: the query-free traffic log format (conf.d) and the snippet site.wire adds to a site's server
# blocks. No vhost is edited here; on every server type (agent-only too). The files are harmless while no block includes them.
# The format file is named 00-… so nginx reads it before any server block in another conf.d file (nginx needs a log_format
# before an access_log names it); a server block in nginx.conf itself, above the conf.d include, cannot use the snippet.
# This step never stops the install: steps 10 and 11 (the remote agent on agent-only servers) still run, and a failure here is
# reported at the end. An nginx -t that already fails before this step is said to be so (not caused by these files).
NQ_WARN=""
if [ "$TRAFFIC_LOG" = noq ]; then
  NQF=/etc/nginx/conf.d/00-onwebs-traffic-noq.conf; NQS=/etc/nginx/snippets/onwebs-traffic-noq.conf
  NQOLD=/etc/nginx/conf.d/onwebs-traffic-noq.conf   # its first name (part C before the review); two copies = duplicate log_format
  if ! command -v nginx >/dev/null; then
    NQ_WARN="nginx is not installed on this server"
  else
    NQ_PRE=ok; nginx -t >/dev/null 2>&1 || NQ_PRE=fail   # the state before this step
    bk "$NQF" "$NQS" "$NQOLD"; install -d -m 755 /etc/nginx/snippets
    install -m 644 "$SRC/install/nginx-traffic-noq-format.conf" "$NQF"
    install -m 644 "$SRC/install/nginx-traffic-noq-snippet.conf" "$NQS"
    rm -f "$NQOLD"
    if nginx -t 2>/tmp/onwebs-panel-nginx.err; then
      if systemctl is-active --quiet nginx; then systemctl reload nginx; fi
      log "traffic log (no query strings): $NQF + $NQS; wire a site with: onwebs-panelctl site.wire '{\"host\": \"example.com\"}'"
    else
      cat /tmp/onwebs-panel-nginx.err >&2
      for f in "$NQF" "$NQS" "$NQOLD"; do if [ -f "$RB$f" ]; then cp -a "$RB$f" "$f"; else rm -f "$f"; fi; done
      if [ "$NQ_PRE" = fail ]; then NQ_WARN="nginx -t already failed before this step (see the error above; not caused by the panel's files), files put back as they were"
      else NQ_WARN="nginx -t failed with the query-free traffic log format (error above), files put back as they were"; fi
    fi
  fi
  [ -z "$NQ_WARN" ] || log "WARNING: query-free traffic log (TRAFFIC_LOG=noq) not installed: $NQ_WARN; the rest of the install goes on. Fix it and run install.sh again."
fi

# 10. v1.6 session cleanup and log rotation (HOUSEKEEPING=1); a plain install of a hosting server adds no file here, as in v1.5
if [ "$HOUSEKEEPING" = 1 ]; then
  if [ "$AGENT_ONLY" != 1 ]; then
    bk /etc/tmpfiles.d/onwebs-panel.conf
    install -m 644 "$SRC/install/tmpfiles.conf" /etc/tmpfiles.d/onwebs-panel.conf
  fi
  other=$(grep -ls '/var/log/onwebs-panel' /etc/logrotate.d/* 2>/dev/null | grep -v '/onwebs-panel$' || true)
  if [ -n "$other" ]; then log "logrotate: /var/log/onwebs-panel is already rotated by $(echo $other); the panel's own rule is not added"
  else bk /etc/logrotate.d/onwebs-panel; install -m 644 "$SRC/install/logrotate.conf" /etc/logrotate.d/onwebs-panel; fi
fi

# 11. v1.6 remote agent (AGENT_ONLY=1): this server is managed from another server's panel over signed HTTPS calls
install_agent(){
  bk /usr/local/lib/onwebs-panel/onwebs-agent.py /etc/systemd/system/onwebs-agent.service
  install -m 644 -o root -g root "$SRC/helper/onwebs-agent.py" /usr/local/lib/onwebs-panel/onwebs-agent.py
  python3 -I -m py_compile /usr/local/lib/onwebs-panel/onwebs-agent.py
  if [ ! -s /etc/onwebs-panel/agent.secret ]; then   # the shared secret is made here and never printed
    ( umask 077; openssl rand -hex 32 > /etc/onwebs-panel/agent.secret.new ) && mv /etc/onwebs-panel/agent.secret.new /etc/onwebs-panel/agent.secret
    log "remote agent: new shared secret in /etc/onwebs-panel/agent.secret (copy it to the panel server, see README)"
  fi
  chown root:root /etc/onwebs-panel/agent.secret; chmod 600 /etc/onwebs-panel/agent.secret
  sed -e "s|@PORT@|$AGENT_PORT|" -e "s|@ALLOW@|$AGENT_ALLOW|" -e "s|@ALLOW_SP@|${AGENT_ALLOW//,/ }|" -e "s|@CERT@|$AGENT_CERT|" -e "s|@KEY@|$AGENT_KEY|" \
    "$SRC/install/onwebs-agent.service" > /etc/systemd/system/onwebs-agent.service.new
  chmod 644 /etc/systemd/system/onwebs-agent.service.new; mv /etc/systemd/system/onwebs-agent.service.new /etc/systemd/system/onwebs-agent.service
  case $AGENT_CERT in /etc/letsencrypt/*)   # a renewed certificate is only read at start
    H=/etc/letsencrypt/renewal-hooks/deploy/70-onwebs-agent.sh; bk "$H"; install -d -m 755 "$(dirname "$H")"
    printf '#!/bin/sh\n# OnWebs Panel: the remote agent reads its certificate at start\nsystemctl try-restart onwebs-agent.service\n' > "$H"; chmod 755 "$H" ;;
  esac
  systemctl daemon-reload
  systemctl enable onwebs-agent.service >/dev/null
  systemctl restart onwebs-agent.service
  sleep 1; systemctl is-active --quiet onwebs-agent.service || die "onwebs-agent did not start: journalctl -u onwebs-agent -n 30"
  log "remote agent: https://<this host>:$AGENT_PORT/v1/call (only from $AGENT_ALLOW)"
}
[ "$AGENT_ONLY" != 1 ] || install_agent

if [ "$AGENT_ONLY" = 1 ]; then
  log "installed/updated (agent only): helper /usr/local/lib/onwebs-panel/paneld.py (onwebs-paneld.socket), collector timer, onwebs-agent on port $AGENT_PORT; hosting $([ "$HOSTING" = 1 ] && echo on || echo off); backups of replaced files in $RB"
  [ -z "$NQ_WARN" ] || echo "WARNING: query-free traffic log not installed: $NQ_WARN" >&2
  echo "done (agent only)."
else
  [ -z "$NQ_WARN" ] || echo "WARNING: query-free traffic log not installed: $NQ_WARN" >&2
  log "installed/updated: /opt/onwebs-panel, helper /usr/local/lib/onwebs-panel/paneld.py (onwebs-paneld.socket), pool onwebs-panel, nginx $([ "$ADMIN_ONLY" = 1 ] && echo "$PANEL_URL (owner panel only)" || echo "$ADMIN_HOST + $CLIENT_HOST")$([ "$PANEL_PORT" = 443 ] || [ "$ADMIN_ONLY" = 1 ] || echo " on port $PANEL_PORT"), fail2ban jail onwebs-panel$([ "$HOSTING" = 1 ] || echo ", hosting off"); backups of replaced files in $RB"
  echo "done. owner credentials: $SEC"
fi

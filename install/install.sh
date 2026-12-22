#!/bin/bash
# OnWebs Panel installer (ویرا وب آریا) — idempotent; safe to re-run for upgrades.
# Usage (as root, from the unpacked package):
#   ADMIN_HOST=admin.example.com CLIENT_HOST=panel.example.com ADMIN_EMAIL=you@example.com OWNER_USER=admin ./install/install.sh
# Needs: Ubuntu 24.04, nginx, Apache on 127.0.0.1:8080, php8.3-fpm (+ optional php7.4-fpm), MariaDB, certbot, fail2ban.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
SRC=$(cd "$(dirname "$0")/.." && pwd)
: "${ADMIN_HOST:?set ADMIN_HOST}"; : "${CLIENT_HOST:?set CLIENT_HOST}"; : "${ADMIN_EMAIL:=}"; : "${OWNER_USER:=admin}"; : "${WEBMAIL_URL:=}"
TS=$(date +%F_%H%M%S); RB=/root/rollback/panel/install-$TS; mkdir -p "$RB"; chmod 700 /root/rollback /root/rollback/panel 2>/dev/null || true
bk(){ for f in "$@"; do [ -e "$f" ] && { mkdir -p "$RB$(dirname "$f")"; cp -a "$f" "$RB$f"; }; done; return 0; }
log(){ echo "[onwebs-panel] $*"; [ -w /root/setup-log.md ] && echo "- [panel] $(date '+%F %T') $*" >> /root/setup-log.md; return 0; }

command -v qrencode >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -q qrencode >/dev/null
dpkg -s php8.3-sqlite3 >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -q php8.3-sqlite3 >/dev/null
[ -f /etc/ssl/private/ssl-cert-snakeoil.key ] || DEBIAN_FRONTEND=noninteractive apt-get install -y -q ssl-cert >/dev/null

# 1. user and directories
getent group onwebs-panel >/dev/null || groupadd --system onwebs-panel
id onwebs-panel >/dev/null 2>&1 || useradd --system -g onwebs-panel -d /var/lib/onwebs-panel -M -s /usr/sbin/nologin onwebs-panel
install -d -m 750 -o onwebs-panel -g onwebs-panel /var/lib/onwebs-panel
install -d -m 700 -o onwebs-panel -g onwebs-panel /var/lib/onwebs-panel/xfer /var/lib/onwebs-panel/tmp /var/lib/onwebs-panel/sessions
install -d -m 755 -o onwebs-panel -g onwebs-panel /var/lib/onwebs-panel-brand
install -d -m 750 -o root -g onwebs-panel /etc/onwebs-panel /var/log/onwebs-panel
install -d -m 700 /etc/onwebs-panel/suspended
[ -f /var/log/onwebs-panel/auth.log ] || install -m 640 -o onwebs-panel -g onwebs-panel /dev/null /var/log/onwebs-panel/auth.log
[ -f /var/log/onwebs-panel/audit.log ] || install -m 600 -o root -g root /dev/null /var/log/onwebs-panel/audit.log
install -d -m 755 /var/www/onwebs-suspended
install -m 644 "$SRC/install/suspended.html" /var/www/onwebs-suspended/index.html

# 2. code (root-owned, read-only for the panel user)
[ -d /opt/onwebs-panel ] && cp -a /opt/onwebs-panel "$RB/opt-onwebs-panel"
rsync -a --delete --chown=root:root --chmod=D755,F644 "$SRC/app/" /opt/onwebs-panel/
install -d -m 755 /usr/local/lib/onwebs-panel
bk /usr/local/lib/onwebs-panel/paneld.py
install -m 700 -o root -g root "$SRC/helper/paneld.py" /usr/local/lib/onwebs-panel/paneld.py
python3 -I -m py_compile /usr/local/lib/onwebs-panel/paneld.py
# v1.7: isolated containers (boxes): sandbox profile, ow-box command, firewall unit
bk /usr/local/lib/onwebs-panel/box-sandbox.conf /usr/local/sbin/ow-box /etc/systemd/system/onwebs-box-fw.service
install -m 644 -o root -g root "$SRC/helper/box-sandbox.conf" /usr/local/lib/onwebs-panel/box-sandbox.conf
install -m 755 -o root -g root "$SRC/helper/ow-box" /usr/local/sbin/ow-box
install -m 644 "$SRC/install/onwebs-box-fw.service" /etc/systemd/system/
install -d -m 755 /etc/onwebs-box

# 3. config
if [ ! -f /etc/onwebs-panel/panel.json ]; then
  python3 -I - "$ADMIN_HOST" "$CLIENT_HOST" "$ADMIN_EMAIL" "$WEBMAIL_URL" <<'PY'
import json, sys
a, c, e, w = sys.argv[1:5]
json.dump({'admin_host': a, 'client_host': c, 'admin_email': e, 'webmail_url': w}, open('/etc/onwebs-panel/panel.json', 'w'), indent=1)
PY
fi
chown root:onwebs-panel /etc/onwebs-panel/panel.json; chmod 640 /etc/onwebs-panel/panel.json
if [ ! -f /etc/onwebs-panel/accounts.json ]; then
  if [ -f "$SRC/install/accounts.seed.json" ]; then cp "$SRC/install/accounts.seed.json" /etc/onwebs-panel/accounts.json
  else echo '{"accounts": {}}' > /etc/onwebs-panel/accounts.json; fi
fi
chown root:root /etc/onwebs-panel/accounts.json; chmod 600 /etc/onwebs-panel/accounts.json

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

# 5. root helper (socket-activated)
bk /etc/systemd/system/onwebs-paneld.socket /etc/systemd/system/onwebs-paneld.service
install -m 644 "$SRC/install/onwebs-paneld.socket" "$SRC/install/onwebs-paneld.service" /etc/systemd/system/
install -m 700 -o root -g root "$SRC/install/onwebs-panelctl" /usr/local/sbin/onwebs-panelctl
systemctl daemon-reload
systemctl enable --now onwebs-paneld.socket >/dev/null
systemctl restart onwebs-paneld.service

# 6. database + first owner (password goes to /root/.secrets only)
runuser -u onwebs-panel -- php8.3 /opt/onwebs-panel/bin/cli.php init >/dev/null
SEC=/root/.secrets/onwebs-panel-owner.txt
install -d -m 700 /root/.secrets
if [ ! -f "$SEC" ]; then
  PW=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-18)7
  printf '%s\n' "$PW" | runuser -u onwebs-panel -- php8.3 /opt/onwebs-panel/bin/cli.php create-owner "$OWNER_USER"
  umask 077; printf 'url: https://%s\nusername: %s\ntemporary password: %s\n(must be changed at first login; 2FA is then required)\n' "$ADMIN_HOST" "$OWNER_USER" "$PW" > "$SEC"
  unset PW
  log "owner login $OWNER_USER created; temp password in $SEC"
fi

# 7. nginx vhosts
N=/etc/nginx/sites-available/onwebs-panel; bk "$N"
sed -e "s/@ADMIN@/$ADMIN_HOST/g" -e "s/@CLIENT@/$CLIENT_HOST/g" "$SRC/install/nginx.conf.tmpl" > "$N.new"
if [ -f "$N" ] && grep -q "managed by Certbot" "$N"; then rm -f "$N.new"; echo "nginx: keeping certbot-managed $N"; else mv "$N.new" "$N"; fi
ln -sf "$N" /etc/nginx/sites-enabled/onwebs-panel
if ! nginx -t 2>/tmp/onwebs-panel-nginx.err; then
  cat /tmp/onwebs-panel-nginx.err >&2
  if [ -f "$RB$N" ]; then cp -a "$RB$N" "$N"; else rm -f /etc/nginx/sites-enabled/onwebs-panel; fi
  echo "nginx config test failed — reverted" >&2; exit 1
fi
systemctl reload nginx

# 8. fail2ban jail for panel logins
bk /etc/fail2ban/filter.d/onwebs-panel.conf /etc/fail2ban/jail.d/onwebs-panel.local
install -m 644 "$SRC/install/f2b-filter.conf" /etc/fail2ban/filter.d/onwebs-panel.conf
install -m 644 "$SRC/install/f2b-jail.local" /etc/fail2ban/jail.d/onwebs-panel.local
fail2ban-client -t >/dev/null && systemctl reload fail2ban

# 9. v1.1: usage collector, traffic log, Node app helper, web terminal
install -m 644 "$SRC/install/listen-port.cjs" /usr/local/lib/onwebs-panel/listen-port.cjs
bk /usr/local/lib/onwebs-panel/onwebs-termd.py
install -m 700 -o root -g root "$SRC/helper/onwebs-termd.py" /usr/local/lib/onwebs-panel/onwebs-termd.py
python3 -I -m py_compile /usr/local/lib/onwebs-panel/onwebs-termd.py
install -d -m 700 /var/lib/onwebs-panel-metrics /etc/onwebs-panel/apps /var/log/onwebs-panel/term
command -v setpriv >/dev/null || { echo "setpriv (util-linux) missing" >&2; exit 1; }
bk /etc/systemd/system/onwebs-termd.service /etc/systemd/system/onwebs-panel-metrics.service /etc/systemd/system/onwebs-panel-metrics.timer
install -m 644 "$SRC/install/onwebs-termd.service" "$SRC/install/onwebs-panel-metrics.service" "$SRC/install/onwebs-panel-metrics.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now onwebs-panel-metrics.timer >/dev/null
systemctl enable onwebs-termd.service >/dev/null; systemctl restart onwebs-termd.service
# v1.6: Node apps restart when <app dir>/tmp/restart.txt is touched (Passenger-style self-updaters)
bk /usr/local/lib/onwebs-panel/node-restart /etc/systemd/system/onwebs-node-restart@.path /etc/systemd/system/onwebs-node-restart@.service
install -m 755 -o root -g root "$SRC/helper/node-restart" /usr/local/lib/onwebs-panel/node-restart
install -m 644 "$SRC/install/onwebs-node-restart@.path" "$SRC/install/onwebs-node-restart@.service" /etc/systemd/system/
systemctl daemon-reload
/usr/local/lib/onwebs-panel/node-restart sync || log "node-restart sync: some apps skipped (see above)"
# nginx: per-site traffic log (log_format in conf.d, an include in every site vhost that has its own access_log)
bk /etc/nginx/conf.d/onwebs-traffic.conf /etc/nginx/snippets/onwebs-traffic.conf
install -m 644 "$SRC/install/nginx-traffic-format.conf" /etc/nginx/conf.d/onwebs-traffic.conf
install -m 644 "$SRC/install/nginx-traffic-snippet.conf" /etc/nginx/snippets/onwebs-traffic.conf
for f in /etc/nginx/sites-enabled/*; do bk "$(readlink -f "$f")"; done
python3 -I - "$ADMIN_HOST" <<'PY'
import os, re, sys
skip = {'onwebs-panel', 'onwebs-mail-api', '000-catchall', 'onwebs-autoconfig'}
for f in sorted(os.listdir('/etc/nginx/sites-enabled')):
    if f in skip:
        continue
    p = os.path.realpath(os.path.join('/etc/nginx/sites-enabled', f))
    t = open(p).read()
    t2 = re.sub(r'^(\s*)(access_log\s+/var/log/nginx/[^;\s]+\.log;)[ \t]*\n(?!\s*include snippets/onwebs-traffic\.conf;)',
                r'\1\2\n\1include snippets/onwebs-traffic.conf;\n', t, flags=re.M)
    if t2 != t:
        open(p, 'w').write(t2)
        print('traffic log: ' + f)
# panel vhost (may be certbot-managed): websocket route for the web terminal
p = '/etc/nginx/sites-available/onwebs-panel'
t = open(p).read()
if '/term/ws' not in t:
    loc = ('    location = /term/ws {\n        proxy_pass http://unix:/run/onwebs-panel/term.sock;\n        proxy_http_version 1.1;\n'
           '        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection "upgrade";\n        proxy_set_header Host $host;\n'
           '        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header Origin $http_origin;\n'
           '        proxy_read_timeout 3600s;\n        proxy_send_timeout 3600s;\n    }\n')
    t = t.replace('    location ~ ^/login(/2fa)?$ {', loc + '    location ~ ^/login(/2fa)?$ {', 1)
    open(p, 'w').write(t)
    print('panel: /term/ws added')
PY
if ! nginx -t 2>/tmp/onwebs-panel-nginx.err; then
  cat /tmp/onwebs-panel-nginx.err >&2
  for f in /etc/nginx/sites-enabled/*; do r=$(readlink -f "$f"); [ -f "$RB$r" ] && cp -a "$RB$r" "$r"; done
  rm -f /etc/nginx/conf.d/onwebs-traffic.conf; nginx -t && systemctl reload nginx
  echo "nginx config test failed (v1.1 step) — reverted" >&2; exit 1
fi
systemctl reload nginx

log "installed/updated: /opt/onwebs-panel, helper /usr/local/lib/onwebs-panel/paneld.py (onwebs-paneld.socket), pool onwebs-panel, nginx $ADMIN_HOST + $CLIENT_HOST, fail2ban jail onwebs-panel; backups of replaced files in $RB"
echo "done. owner credentials: $SEC"

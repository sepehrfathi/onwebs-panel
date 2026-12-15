#!/usr/bin/python3 -I
# OnWebs Panel (ویرا وب آریا) — writes the panel's nginx vhost from nginx.conf.tmpl to stdout. Called by install.sh.
# With the defaults (port 443, snakeoil certificate, a 443 default_server, owner + client panels) the output is exactly the
# template with @ADMIN@/@CLIENT@ filled in, as in v1.5. The v1.6 options change only the pieces named below.
#   panel-vhost.py TEMPLATE ADMIN_HOST CLIENT_HOST PORT CERT KEY DEFAULT_SERVER(0|1) ADMIN_ONLY(0|1)
import re
import sys

SNAKE_CERT = '/etc/ssl/certs/ssl-cert-snakeoil.pem'
SNAKE_KEY = '/etc/ssl/private/ssl-cert-snakeoil.key'
RE_HOST = re.compile(r'^[A-Za-z0-9.-]{1,253}$')
RE_PATH = re.compile(r'^/[A-Za-z0-9._/@+-]{1,255}$')

DEFAULT_443 = '''server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    ssl_reject_handshake on;   # unknown names / bare IP on 443: refuse
}
'''
DEFAULT_PORT = '''server {
    listen {p} ssl default_server;
    listen [::]:{p} ssl default_server;
    ssl_reject_handshake on;   # unknown names / bare IP on port {p}: refuse
}
'''
HTTP_80 = '''server {
    listen 80;
    listen [::]:80;
    server_name @ADMIN@ @CLIENT@;
    location ^~ /.well-known/acme-challenge/ { root /var/www/letsencrypt; default_type text/plain; }
    location / { return 301 https://$host$request_uri; }
}
'''
LISTEN_443 = '''    listen 443 ssl http2;
    listen [::]:443 ssl http2;
'''
ROLE_MAP = 'map $host $onwebs_panel_role { @ADMIN@ admin; default client; }\n'
ROLE_PARAM = 'fastcgi_param PANEL_ROLE $onwebs_panel_role;'
WS_HOST = 'proxy_set_header Host $host;'


def main(tmpl, admin, client, port, cert, key, default_server, admin_only):
    if not RE_HOST.match(admin) or not RE_HOST.match(client):
        sys.exit('panel-vhost: invalid host name')
    if not port.isdigit() or not 1 <= int(port) <= 65535 or int(port) == 80:
        sys.exit('panel-vhost: invalid port')
    if not RE_PATH.match(cert) or not RE_PATH.match(key):
        sys.exit('panel-vhost: invalid certificate path')
    port = int(port)
    t = open(tmpl, encoding='utf-8').read()

    def swap(old, new, count=1):
        nonlocal t
        if t.count(old) != count:   # the template changed: fail loudly instead of writing a half-edited vhost
            sys.exit('panel-vhost: template piece not found: ' + old.strip().splitlines()[0])
        t = t.replace(old, new)

    if admin_only == '1':
        swap(' and client panel @CLIENT@.', ' (owner panel only).')
    if cert != SNAKE_CERT or key != SNAKE_KEY:
        swap(' Self-signed cert until certbot replaces it.', '')
    if port != 443:   # beside other sites: only the panel port, no port 80, no claim on 443
        swap(DEFAULT_443, DEFAULT_PORT.replace('{p}', str(port)) if default_server == '1' else '')
        swap(HTTP_80, '')
        swap(LISTEN_443, LISTEN_443.replace('443', str(port)))
        swap(WS_HOST, 'proxy_set_header Host $http_host;')   # the terminal daemon checks the port too
    elif default_server != '1':
        swap(DEFAULT_443, '')
    if cert != SNAKE_CERT or key != SNAKE_KEY:
        swap('ssl_certificate     %s;' % SNAKE_CERT, 'ssl_certificate     %s;' % cert)
        swap('ssl_certificate_key %s;' % SNAKE_KEY, 'ssl_certificate_key %s;' % key)
    if admin_only == '1':   # owner panel only: every name of this vhost is the admin panel
        swap(ROLE_MAP, '')
        swap(ROLE_PARAM, 'fastcgi_param PANEL_ROLE admin;', 2)
    names = admin if client == admin else admin + ' ' + client
    t = t.replace('@ADMIN@ @CLIENT@', names).replace('@ADMIN@', admin).replace('@CLIENT@', client)
    sys.stdout.write(t)


if __name__ == '__main__':
    if len(sys.argv) != 9:
        sys.exit('usage: panel-vhost.py TEMPLATE ADMIN_HOST CLIENT_HOST PORT CERT KEY DEFAULT_SERVER ADMIN_ONLY')
    main(*sys.argv[1:])

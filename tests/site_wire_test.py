#!/usr/bin/env python3
"""v1.6 part C unit tests that need no root and no server (run anywhere, e.g. on a Mac):

    python3 tests/site_wire_test.py

- site.wire / site.unwire text changes on sample nginx configs (several server blocks per file, comments, quotes, upstreams,
  single-line blocks, "access_log off", inherited http-level logs): exact insertions, idempotent, unwire restores byte for byte
- the http-level access_log lines a block inherits, read from a fake `nginx -T` dump
- the traffic parser on a query-free (ow_traffic_noq) line and a classic (ow_traffic) line
- "sites" in server.json: strict validation
- the op lists: site.wire/unwire are root-only and never reachable from PHP's remote ops or the agent
- with nginx installed (e.g. Homebrew): the wired sample configs pass `nginx -t` with the real format and snippet files, and
  a real nginx with the query-free format never writes a query string or a referer query into the log (nor a %3F one)
- review fixes C: an access_log that comes from an included file, a site wired with its aliases, lines that must not be
  split, stream/mail servers, nginx's glob, the v1.1 include swapped and put back, site.wire on files with a stubbed
  `nginx -T`/`nginx -t`/reload (restore, rollback copies, reload failure), srv.overall's cache and pause, traffic_err
- merge review: answers of another server (srv.overview, site.list, site.visits) rebuilt with the types the pages read
"""
import ast, importlib.util, json, os, shutil, socket, sqlite3, subprocess, sys, tempfile, time, unittest, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location('paneld', os.path.join(ROOT, 'helper', 'paneld.py'))
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)

INC = 'include snippets/onwebs-traffic-noq.conf;  # onwebs-panel site.wire'


def rd(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


def wr(path, text):
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)

KEPT = '  # onwebs-panel site.wire: inherited log kept'

SAMPLE = """# managed by hand; server_name example.com in a comment must not count
upstream app_example {
    server 127.0.0.1:8000;   # an upstream "server" line is not a block
}
server {
    listen 80;
    listen [::]:80;
    server_name example.com www.example.com;
    return 301 https://${host}$request_uri;
}
server {
\tlisten 443 ssl http2;
\tserver_name  example.com
\t             www.example.com;   # two lines
\taccess_log /var/log/nginx/example.access.log;
\tssl_certificate "/etc/ssl/a b.pem";
\tadd_header X-Note "a } brace and a { in quotes; and a # hash";
\tlocation / {
\t\tproxy_pass http://app_example;
\t\taccess_log /var/log/nginx/example.app.log;
\t}
\tlocation = /health { access_log off; return 200; }
\tif ($http_x = "y") { return 403; }
}
server {
    listen 443 ssl;
    server_name sub.example.com;   # a different site: never touched for example.com
    location / { root /srv/sub; }
}
"""

NO_OWN_LOG = """server {
    listen 443 ssl;
    server_name hub.example.net;
    location / { proxy_pass http://127.0.0.1:9000; }
}
"""

ONE_LINE = "server { listen 80; server_name tiny.example.org; return 204; }\n"
SAME_LINE = "server {\n    server_name same.example.org; listen 80;\n    return 204;\n}\n"
OFF = "server {\n    listen 80;\n    server_name quiet.example.org;\n    access_log off;\n    return 204;\n}\n"
OLD = "server {\n    listen 80;\n    server_name old.example.org;\n    access_log /var/log/nginx/old.log;\n    include snippets/onwebs-traffic.conf;\n}\n"
BROKEN = "server {\n    listen 80;\n    server_name broken.example.org;\n"


class Wire(unittest.TestCase):
    def wire(self, text, host, inherited=None):
        return P.wire_text(text, host, inherited if inherited is not None else ['access_log /var/log/nginx/access.log'])

    def test_sample_exact(self):
        new, rep = self.wire(SAMPLE, 'example.com')
        self.assertEqual([r['result'] for r in rep], ['added', 'added'])
        self.assertEqual([r['line'] for r in rep], [5, 11])
        # the port-80 block has no access_log of its own: it gets the include and the inherited log, marked
        self.assertIn('    server_name example.com www.example.com;\n    ' + INC + '\n    access_log /var/log/nginx/access.log;' + KEPT + '\n    return 301', new)
        # the 443 block keeps its own log; the include goes after the line that ends server_name, with the block's tab indent
        self.assertIn('\t             www.example.com;   # two lines\n\t' + INC + '\n\taccess_log /var/log/nginx/example.access.log;', new)
        self.assertEqual(rep[1]['kept_logs'], [])
        self.assertEqual(rep[1]['nested_logs'], 2)   # location-level access_log lines (they override the include there)
        # only insertions: removing the added lines gives the original back
        self.assertEqual('\n'.join(l for l in new.split('\n') if 'onwebs-panel site.wire' not in l), SAMPLE)
        self.assertEqual(new.count('onwebs-panel site.wire'), 3)
        self.assertNotIn('sub.example.com;   # a different site: never touched for example.com\n    include', new)

    def test_idempotent_and_exact_restore(self):
        for text, host in ((SAMPLE, 'example.com'), (SAMPLE, 'www.example.com'), (SAMPLE, 'sub.example.com'), (NO_OWN_LOG, 'hub.example.net')):
            new, _ = self.wire(text, host)
            again, rep2 = self.wire(new, host)
            self.assertEqual(again, new, host)
            self.assertTrue(rep2 and all(r['result'] == 'already' for r in rep2), host)
            back, rep3 = P.unwire_text(new, host)
            self.assertEqual(back, text, host)
            self.assertTrue(all(r['result'] == 'removed' for r in rep3), host)
            self.assertEqual(P.unwire_text(back, host)[0], text)   # nothing left to remove

    def test_alias_and_partial_names(self):
        new, rep = self.wire(SAMPLE, 'www.example.com')
        self.assertEqual(len(rep), 2)                         # both blocks list www.example.com
        _, rep = self.wire(SAMPLE, 'ample.com')
        self.assertEqual(rep, [])                              # names are compared whole, not as substrings
        _, rep = self.wire(SAMPLE, 'app_example')
        self.assertEqual(rep, [])

    def test_inherited_logs(self):
        new, rep = self.wire(NO_OWN_LOG, 'hub.example.net', ['access_log /var/log/nginx/access.log', 'access_log /var/log/nginx/all.log main'])
        self.assertEqual(rep[0]['kept_logs'], ['access_log /var/log/nginx/access.log', 'access_log /var/log/nginx/all.log main'])
        self.assertIn('server_name hub.example.net;\n    ' + INC + '\n    access_log /var/log/nginx/access.log;' + KEPT
                      + '\n    access_log /var/log/nginx/all.log main;' + KEPT + '\n', new)
        new2, _ = self.wire(NO_OWN_LOG, 'hub.example.net', [])   # the http level says "access_log off": nothing to keep
        self.assertEqual(new2.count('\n'), NO_OWN_LOG.count('\n') + 1)

    def test_refusals(self):
        for text, host, why in ((ONE_LINE, 'tiny.example.org', 'by hand'),
                                (OFF, 'quiet.example.org', 'access_log off'), (BROKEN, 'broken.example.org', 'braces')):
            new, rep = self.wire(text, host)
            self.assertEqual(new, text, host)
            self.assertEqual(rep[0]['result'], 'skipped', host)
            self.assertIn(why, rep[0]['why'], host)
        new, rep = self.wire(SAME_LINE, 'same.example.org')   # more directives on the line: the include goes after the whole line
        self.assertEqual(rep[0]['result'], 'added')
        self.assertIn('server_name same.example.org; listen 80;\n    ' + INC + '\n', new)
        self.assertEqual(P.unwire_text(new, 'same.example.org')[0], SAME_LINE)
        new, rep = self.wire(OLD, 'old.example.org')   # the v1.1 include (with query strings) is swapped, never doubled
        self.assertEqual(rep[0]['result'], 'swapped')
        self.assertEqual(new, OLD.replace('include snippets/onwebs-traffic.conf;',
                                          'include snippets/onwebs-traffic-noq.conf;  # onwebs-panel site.wire: was snippets/onwebs-traffic.conf'))
        self.assertEqual(self.wire(new, 'old.example.org')[1][0]['result'], 'already')
        back, rep = P.unwire_text(new, 'old.example.org')   # unwire puts the v1.1 line back, byte for byte
        self.assertEqual((back, rep[0]['result']), (OLD, 'removed'))

    def test_unwire_leaves_own_lines(self):
        text = NO_OWN_LOG.replace('server_name hub.example.net;', 'server_name hub.example.net;\n    access_log /var/log/nginx/hub.log;')
        self.assertEqual(P.unwire_text(text, 'hub.example.net')[0], text)
        mixed = text.replace('access_log /var/log/nginx/hub.log;', 'include snippets/onwebs-traffic-noq.conf; return 204;')
        new, rep = P.unwire_text(mixed, 'hub.example.net')
        self.assertEqual(new, mixed)                           # a line with other config on it is never cut
        self.assertIn('by hand', rep[0]['why'])

    def test_tokens(self):
        toks = [v for k, v, a, b in P.ngx_tokens('a "b c" \'d;e\' f#g\n# x { y\nh ${i}j {k} "q\\"r";')]
        self.assertEqual(toks, ['a', 'b c', 'd;e', 'f#g', 'h', '${i}j', '{', 'k}', 'q"r', ';'])


DUMP = """nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful
# configuration file /etc/nginx/nginx.conf:
user www-data;
events { worker_connections 768; }
http {
    log_format main '$remote_addr "$request"';
    access_log /var/log/nginx/access.log;   # the default
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}

# configuration file /etc/nginx/conf.d/logs.conf:
access_log /var/log/nginx/all.log main buffer=16k;
map $x $y { default 1; }

# configuration file /etc/nginx/sites-enabled/hub:
server {
    server_name hub.example.net;
    access_log /var/log/nginx/hub.log;
}
"""


class HttpLogs(unittest.TestCase):
    def test_dump(self):
        files, order = P.ngx_dump(DUMP)
        self.assertEqual(order, ['/etc/nginx/nginx.conf', '/etc/nginx/conf.d/logs.conf', '/etc/nginx/sites-enabled/hub'])
        self.assertEqual(P.ngx_http_logs(files, order), ['access_log /var/log/nginx/access.log', 'access_log /var/log/nginx/all.log main buffer=16k'])

    def test_off_and_default(self):
        files, order = P.ngx_dump(DUMP.replace('access_log /var/log/nginx/access.log;', 'access_log off;'))
        self.assertEqual(P.ngx_http_logs(files, order), [])
        files, order = P.ngx_dump(DUMP.replace('access_log /var/log/nginx/access.log;', '').replace('access_log /var/log/nginx/all.log main buffer=16k;', ''))
        self.assertEqual(P.ngx_http_logs(files, order, '/usr/local/nginx/logs/access.log'), ['access_log /usr/local/nginx/logs/access.log'])


class Traffic(unittest.TestCase):
    def test_both_formats(self):
        hm = {'example.com': ('', 'example.com'), 'www.example.com': ('', 'example.com'), 'shop.test': ('acme', 'shop.test')}
        t = time.time()
        lines = [
            '%.3f\twww.example.com\t200\t1500\tGET\t/products/7\t10.0.0.1\tMozilla/5.0 (iPhone) Safari\thttps://www.google.com/' % t,           # noq
            '%.3f\texample.com\t200\t900\tGET\t/products/7?k=SECRET&x=1\t10.0.0.2\tMozilla/5.0 Chrome/120\thttps://bing.com/s?q=1' % t,  # classic
            '%.3f\texample.com\t301\t0\tGET\t/old\t10.0.0.3\tMozilla/5.0 Chrome/120\t-' % t,                       # redirect: not a page view (site)
            '%.3f\tshop.test\t301\t0\tGET\t/old\t10.0.0.3\tMozilla/5.0 Chrome/120\t-' % t,                         # registry: unchanged rules
            '%.3f\tother.org\t200\t10\tGET\t/\t10.0.0.4\tMozilla/5.0\t-' % t,                                         # not listed: ignored
            'garbage line',
        ]
        acc = P.traffic_acc()
        P.traffic_ingest('\n'.join(lines), hm, {}, acc)
        day = time.strftime('%Y-%m-%d', time.localtime(t))
        self.assertEqual(acc['days'][(day, 'example.com')][:3], [3, 2400, 2])   # requests, bytes, page views
        self.assertEqual(acc['days'][(day, 'shop.test')][2], 1)
        self.assertNotIn((day, 'other.org'), acc['days'])
        self.assertEqual(acc['tops'][(day, 'example.com', 'p', '/products/7')], 2)   # the query never reaches the top list
        self.assertEqual({k[3] for k in acc['tops'] if k[2] == 'r'}, {'google.com', 'bing.com'})
        self.assertFalse(any('SECRET' in str(k) for k in acc['tops']))


class SitesConfig(unittest.TestCase):
    def test_valid(self):
        s = P._cfg_sites([{'host': 'data.example.org', 'label': 'Data site'}, {'host': 'shop.example.ir', 'aliases': ['www.shop.example.ir'], 'url': 'https://shop.example.ir/fa'},
                          {'host': 'xn--mgbh0fb.xn--kgbechtv'}])
        self.assertEqual(s[0], {'host': 'data.example.org', 'label': 'Data site', 'aliases': [], 'url': 'https://data.example.org/'})
        self.assertEqual(s[1]['aliases'], ['www.shop.example.ir'])
        self.assertEqual(P.site_map({'sites': s})['www.shop.example.ir'], 'shop.example.ir')

    def test_invalid(self):
        bad = [{'host': 'Example.com'}, {'host': 'example'}, {'host': 'a..b.com'}, {'host': 'ex ample.com'}, {'host': 'e.com', 'port': 1},
               {'host': 'e.com', 'aliases': 'www.e.com'}, {'host': 'e.com', 'aliases': ['E.com']}, {'host': 'e.com', 'url': 'javascript:alert(1)'},
               {'host': 'e.com', 'url': 'https://e.com/?k=1'}, {'host': 'e.com', 'label': '<b>'}, 'e.com']
        for x in bad:
            with self.assertRaises(P.Bad, msg=repr(x)):
                P._cfg_sites([x])
        for x in ([{'host': 'e.com'}, {'host': 'e.com'}], [{'host': 'e.com'}, {'host': 'f.com', 'aliases': ['e.com']}],
                  [{'host': 'h%d.com' % n} for n in range(65)], {'host': 'e.com'}):
            with self.assertRaises(P.Bad):
                P._cfg_sites(x)


class OpLists(unittest.TestCase):
    def test_root_only(self):
        for op in ('site.wire', 'site.unwire'):
            self.assertIn(op, P.ROOT_ONLY)
            self.assertIn(op, P.OPS)
            self.assertNotIn(op, P.REMOTE_OPS)
            self.assertNotIn(op, P.READONLY)
        src = rd(os.path.join(ROOT, 'helper', 'onwebs-agent.py'))
        agent_ops = next(ast.literal_eval(n.value) for n in ast.walk(ast.parse(src))
                         if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'OPS' for t in n.targets))
        self.assertTrue({'srv.overview', 'site.list', 'site.visits'} <= agent_ops)
        self.assertFalse({'site.wire', 'site.unwire', 'srv.overall', 'remote'} & agent_ops)

    def test_read_ops(self):
        for op in ('site.list', 'site.visits', 'srv.overview', 'srv.overall'):
            self.assertIn(op, P.READONLY)
            self.assertIn(op, P.HOSTING_FREE)
            self.assertRegex(op, P.RE_OPNAME.pattern if hasattr(P, 'RE_OPNAME') else r'^[a-z]{1,16}\.[a-z_]{1,16}$')
        self.assertTrue({'srv.overview', 'site.list', 'site.visits'} <= P.REMOTE_OPS)
        self.assertNotIn('srv.overall', P.REMOTE_OPS)   # no fan-out from a remote


class SiteList(unittest.TestCase):
    """site.list / site.visits on a temporary metrics database filled by the real parser."""
    def test_list_and_visits(self):
        d = tempfile.mkdtemp()
        old = (P.MDIR, P.MDB, P.TRAFFIC_LOG, P.NGX_DIR, P.load_server_conf, P.reg, P.sub_hosts)
        try:
            P.MDIR, P.MDB, P.TRAFFIC_LOG, P.NGX_DIR = d, d + '/m.db', d + '/ow-traffic.log', d + '/nginx/'
            os.makedirs(d + '/nginx/sites-enabled')
            with open(d + '/nginx/sites-enabled/ex', 'w') as f:
                f.write(P.wire_text(SAMPLE, 'example.com', [])[0])
            sc = {'name': 't', 'label': 't', 'services': [], 'containers': None, 'disks': [], 'remotes': [], 'has_sites': True,
                  'sites': P._cfg_sites([{'host': 'example.com', 'aliases': ['www.example.com']}, {'host': 'idle.example.net'}])}
            P.load_server_conf = lambda: sc
            P.reg = lambda: {'accounts': {}}
            P.sub_hosts = lambda accts=None: {}
            t = time.time()
            with open(P.TRAFFIC_LOG, 'w') as f:
                for n in range(5):
                    f.write('%.3f\twww.example.com\t200\t100\tGET\t/p%d\t10.0.0.%d\tMozilla/5.0 Chrome/120\t-\n' % (t - n, n, n % 2))
            c = P.mdb()
            P.parse_traffic(c)
            c.commit()
            c.close()
            r = P.op_site_list({'range': '24h'}, 't')
            ex = r['sites'][0]
            self.assertEqual((ex['host'], ex['today']['pv'], ex['today']['uv'], ex['d7']['req']), ('example.com', 5, 2, 5))
            self.assertEqual(sum(ex['spark']), 5)
            self.assertEqual(ex['wired'], {'blocks': 2, 'noq': 2, 'old': 0, 'missing': []})
            self.assertEqual(r['sites'][1]['wired']['blocks'], 0)
            v = P.op_site_visits({'host': 'example.com', 'range': '24h'}, 't')
            self.assertEqual(sum(v['hours']), 5)
            self.assertEqual(len(v['tops']['p']), 5)
            with self.assertRaises(P.Bad):
                P.op_site_visits({'host': 'other.example.com'}, 't')
        finally:
            P.MDIR, P.MDB, P.TRAFFIC_LOG, P.NGX_DIR, P.load_server_conf, P.reg, P.sub_hosts = old
            shutil.rmtree(d)


@unittest.skipUnless(shutil.which('nginx'), 'nginx not installed')
class NginxSyntax(unittest.TestCase):
    """The wired configs and the shipped format/snippet files pass `nginx -t` (no server is started)."""
    def test_nginx_t(self):
        d = tempfile.mkdtemp()
        try:
            os.makedirs(d + '/snippets')
            os.makedirs(d + '/conf.d')
            os.makedirs(d + '/sites')
            shutil.copy(os.path.join(ROOT, 'install', 'nginx-traffic-noq-format.conf'), d + '/conf.d/00-onwebs-traffic-noq.conf')
            snip = rd(os.path.join(ROOT, 'install', 'nginx-traffic-noq-snippet.conf')).replace('/var/log/nginx/', d + '/')
            wr(d + '/snippets/onwebs-traffic-noq.conf', snip)
            wr(d + '/snippets/onwebs-traffic.conf', '')
            inh = ['access_log %s/access.log' % d]
            for n, (text, host) in enumerate(((SAMPLE, 'example.com'), (NO_OWN_LOG, 'hub.example.net'), (OLD, 'old.example.org'))):
                new = P.wire_text(text.replace('/var/log/nginx/', d + '/').replace('ssl_certificate "/etc/ssl/a b.pem";', '')
                                  .replace(' ssl http2;', ';').replace(' ssl;', ';'), host, inh)[0]
                wr('%s/sites/%d.conf' % (d, n), new)
            wr(d + '/nginx.conf', 
                'pid %s/nginx.pid;\nerror_log %s/error.log;\nevents { worker_connections 16; }\n'
                'http {\n    access_log %s/access.log;\n    include %s/conf.d/*.conf;\n    include %s/sites/*.conf;\n}\n' % (d, d, d, d, d))
            p = subprocess.run(['nginx', '-t', '-p', d, '-c', d + '/nginx.conf'], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
        finally:
            shutil.rmtree(d)



# ----- review fixes C -----
SHOP = """server {
    listen 80;
    server_name shop.example.ir www.shop.example.ir;
    return 301 https://shop.example.ir$request_uri;
}
server {
    listen 443 ssl;
    server_name www.shop.example.ir;
    return 301 https://shop.example.ir$request_uri;
}
server {
    listen 443 ssl;
    server_name shop.example.ir;
    location / { proxy_pass http://127.0.0.1:3000; }
}
"""
INCLUDED = """server {
    listen 443 ssl;
    server_name inc.example.org;
    include snippets/inc-log.conf;
    location / { return 204; }
}
"""


class ReviewC(unittest.TestCase):
    INH = ['access_log /var/log/nginx/access.log']

    def test_log_from_an_included_file_is_the_blocks_own(self):
        res = lambda logs: (lambda arg: logs if arg == 'snippets/inc-log.conf' else [])
        new, rep = P.wire_text(INCLUDED, 'inc.example.org', self.INH, res([['/var/log/nginx/inc.log', 'main_noq']]))
        self.assertEqual((rep[0]['result'], rep[0]['kept_logs'], rep[0]['logs_from']), ('added', [], ['snippets/inc-log.conf']))
        self.assertNotIn('access.log', new)                      # the http-level log (with queries) is never copied in
        new, rep = P.wire_text(INCLUDED, 'inc.example.org', self.INH, res([['off']]))
        self.assertEqual((new, rep[0]['result']), (INCLUDED, 'skipped'))   # "access_log off" from the include
        new, rep = P.wire_text(INCLUDED, 'inc.example.org', self.INH, lambda arg: None)
        self.assertEqual((new, rep[0]['result']), (INCLUDED, 'skipped'))   # an include nobody can read: left alone
        self.assertIn('by hand', rep[0]['why'])
        new, rep = P.wire_text(INCLUDED, 'inc.example.org', self.INH, res([['@snippet', P.NGX_SNIPPET]]))
        self.assertEqual((new, rep[0]['result']), (INCLUDED, 'already'))   # the traffic log comes in through the include

    def test_include_logs_from_a_dump(self):
        dump = ('# configuration file /etc/nginx/nginx.conf:\nhttp { include /etc/nginx/sites-enabled/*; }\n'
                '# configuration file /etc/nginx/sites-enabled/inc:\n' + INCLUDED +
                '# configuration file /etc/nginx/snippets/inc-log.conf:\naccess_log /var/log/nginx/inc.log main_noq;\n'
                'location = /health { access_log off; }\ninclude snippets/more.conf;\n'
                '# configuration file /etc/nginx/snippets/more.conf:\naccess_log /var/log/nginx/more.log;\n')
        files, order = P.ngx_dump(dump)
        self.assertEqual(P.ngx_include_logs(files, order, 'snippets/inc-log.conf'),
                         [['/var/log/nginx/inc.log', 'main_noq'], ['/var/log/nginx/more.log']])   # nested location: not the block's
        self.assertEqual(P.ngx_include_logs(files, order, '/etc/nginx/snippets/inc-log.conf')[0], ['/var/log/nginx/inc.log', 'main_noq'])
        self.assertIsNone(P.ngx_include_logs(files, order, 'snippets/missing.conf'))
        self.assertEqual(P.ngx_include_logs(files, order, 'snippets/none-*.conf'), [])   # a glob may match nothing
        new, rep = P.wire_text(INCLUDED, 'inc.example.org', self.INH, lambda a: P.ngx_include_logs(files, order, a))
        self.assertEqual(rep[0]['kept_logs'], [])

    def test_site_with_aliases(self):
        new, rep = P.wire_text(SHOP, 'shop.example.ir', self.INH)   # one name: the www-only 443 block is not touched
        self.assertEqual(len(rep), 2)
        new, rep = P.wire_text(SHOP, ['shop.example.ir', 'www.shop.example.ir'], self.INH)
        self.assertEqual([r['result'] for r in rep], ['added'] * 3)
        self.assertEqual(rep[1]['names'], ['www.shop.example.ir'])
        self.assertEqual(P.unwire_text(new, ['shop.example.ir', 'www.shop.example.ir'])[0], SHOP)
        d = tempfile.mkdtemp()
        old = P.NGX_DIR
        try:
            P.NGX_DIR = d + '/'
            os.makedirs(d + '/sites-enabled')
            wr(d + '/sites-enabled/shop', P.wire_text(SHOP, 'shop.example.ir', self.INH)[0])
            w = P.site_wiring(P._cfg_sites([{'host': 'shop.example.ir', 'aliases': ['www.shop.example.ir']}]))['shop.example.ir']
            self.assertEqual(w, {'blocks': 3, 'noq': 2, 'old': 0, 'missing': ['www.shop.example.ir']})
        finally:
            P.NGX_DIR = old
            shutil.rmtree(d)

    def test_line_is_never_split(self):
        text = 'server {\n    server_name a.example; add_header X-A\n        "v";\n    return 204;\n}\n'
        new, rep = P.wire_text(text, 'a.example', [])
        self.assertEqual((new, rep[0]['result']), (text, 'skipped'))
        text = 'server {\n    server_name a.example; index a.html\n        b.html;\n}\n'
        self.assertEqual(P.wire_text(text, 'a.example', [])[0], text)

    def test_stream_and_mail_servers_are_not_http_blocks(self):
        text = 'stream {\n    server {\n        listen 9000;\n        server_name a.example;\n    }\n}\nmail {\n    server {\n        server_name a.example;\n    }\n}\n'
        self.assertEqual(P.ngx_server_blocks(text), [])
        self.assertEqual(P.wire_text(text, 'a.example', [])[1], [])
        files, order = P.ngx_dump('# configuration file /etc/nginx/nginx.conf:\nstream { include /etc/nginx/streams/*.conf; }\n'
                                  'http { include /etc/nginx/sites-enabled/*; }\n# configuration file /etc/nginx/streams/s.conf:\n'
                                  'server { server_name a.example; }\n# configuration file /etc/nginx/sites-enabled/a:\nserver { server_name a.example; }\n')
        ctx = P.ngx_file_ctx(files, order)
        self.assertEqual((ctx['/etc/nginx/streams/s.conf'], ctx['/etc/nginx/sites-enabled/a']), ({('stream',)}, {('http',)}))

    def test_glob_like_nginx(self):
        self.assertTrue(P.ngx_glob_match('/etc/nginx/conf.d/a.conf', '/etc/nginx/conf.d/*.conf'))
        self.assertFalse(P.ngx_glob_match('/etc/nginx/conf.d/snip/log.conf', '/etc/nginx/conf.d/*.conf'))   # '*' never crosses '/'
        self.assertFalse(P.ngx_glob_match('/etc/nginx/sites-enabled/.hidden', '/etc/nginx/sites-enabled/*'))
        files, order = P.ngx_dump('# configuration file /etc/nginx/nginx.conf:\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n}\n'
                                  '# configuration file /etc/nginx/conf.d/a.conf:\nmap $a $b { default 1; }\n'
                                  '# configuration file /etc/nginx/conf.d/snip/log.conf:\naccess_log /var/log/nginx/other-site.log;\n')
        self.assertEqual(P.ngx_http_logs(files, order), ['access_log /var/log/nginx/access.log'])   # snip/log.conf is not http-level

    def test_absolute_include_counts(self):
        text = 'server {\n    server_name abs.example;\n    include /etc/nginx/snippets/onwebs-traffic-noq.conf;\n}\n'
        self.assertEqual(P.wire_text(text, 'abs.example', [])[1][0]['result'], 'already')
        self.assertEqual(P.unwire_text(text, 'abs.example')[0], 'server {\n    server_name abs.example;\n}\n')

    def test_site_host_has_no_trailing_newline(self):
        self.assertIsNotNone(P.RE_SITE_HOST.match('a.example.com'))
        self.assertIsNone(P.RE_SITE_HOST.match('a.example.com\n'))
        self.assertIsNone(P.RE_SITE_URL.match('https://a.example.com/\n'))

    def test_new_vhosts_include_only_an_installed_snippet(self):
        v = P.NGINX_TMPL.format(slug='u1', user='u1', names='a.example', traffic=P.traffic_include())
        a = P.APP_NGINX.format(slug='u1-app', domain='a.example', user='u1', port=3001, names='a.example', traffic=P.traffic_include())
        for text in (v, a):
            m = [l.strip() for l in text.splitlines() if 'onwebs-traffic' in l or 'traffic log' in l]
            self.assertEqual(len(m), 1, m)
            if not os.path.isfile('/etc/nginx/snippets/onwebs-traffic.conf') and not os.path.isfile('/etc/nginx/snippets/onwebs-traffic-noq.conf'):
                self.assertTrue(m[0].startswith('#'), m)   # TRAFFIC_LOG=0: no include of a missing file


class SiteEdit(unittest.TestCase):
    """site.wire / site.unwire on real files in a temporary /etc/nginx, with nginx and systemctl stubbed."""
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.old = (P.NGX_DIR, P.ROLLBACK, P.run, P.server_conf_safe, P.ngx_default_log)
        P.NGX_DIR, P.ROLLBACK = self.d + '/nginx/', self.d + '/rollback'
        os.makedirs(self.d + '/nginx/sites-available')
        os.makedirs(self.d + '/nginx/sites-enabled')
        os.makedirs(self.d + '/nginx/snippets')
        wr(self.d + '/nginx/snippets/onwebs-traffic-noq.conf', 'access_log /var/log/nginx/ow-traffic.log ow_traffic_noq;\n')
        wr(self.d + '/nginx/nginx.conf', 'http {\n    access_log /var/log/nginx/access.log;\n    include %s/nginx/sites-enabled/*;\n}\n' % self.d)
        wr(self.d + '/nginx/sites-available/shop', SHOP)
        os.symlink(self.d + '/nginx/sites-available/shop', self.d + '/nginx/sites-enabled/shop')
        self.t_rc, self.reload_rc, self.calls = 0, 0, []
        P.run = self.fake_run
        P.server_conf_safe = lambda: ({'sites': P._cfg_sites([{'host': 'shop.example.ir', 'aliases': ['www.shop.example.ir']}])}, None)
        P.ngx_default_log = lambda: '/var/log/nginx/access.log'

    def tearDown(self):
        P.NGX_DIR, P.ROLLBACK, P.run, P.server_conf_safe, P.ngx_default_log = self.old
        shutil.rmtree(self.d)

    def fake_run(self, cmd, input=None, check=True, timeout=600, env=None):
        self.calls.append(' '.join(cmd))
        out, rc = b'', 0
        if cmd[:2] == ['nginx', '-T']:
            parts = []
            for f in [self.d + '/nginx/nginx.conf'] + sorted(self.d + '/nginx/sites-enabled/' + x for x in os.listdir(self.d + '/nginx/sites-enabled')):
                parts.append('# configuration file %s:\n%s\n' % (f, rd(f)))
            out = ''.join(parts).encode()
        elif cmd[:2] == ['nginx', '-t']:
            rc = self.t_rc
        elif cmd[:2] == ['systemctl', 'reload']:
            rc = self.reload_rc
        return subprocess.CompletedProcess(cmd, rc, out, b'nginx: [emerg] stub failure' if rc else b'')

    def test_wire_writes_through_the_symlink_and_unwire_restores(self):
        r = P.op_site_wire({'host': 'www.shop.example.ir'}, 't')   # an alias: the whole site is wired
        self.assertTrue(r['changed'])
        self.assertEqual(r['names'], ['shop.example.ir', 'www.shop.example.ir'])
        self.assertEqual(sum(b['result'] == 'added' for b in r['blocks']), 3)
        self.assertTrue(os.path.islink(self.d + '/nginx/sites-enabled/shop'))
        self.assertEqual(rd(self.d + '/nginx/sites-available/shop').count('onwebs-traffic-noq'), 3)
        self.assertEqual(rd(r['rollback'] + self.d + '/nginx/sites-available/shop'), SHOP)   # copy made before the change
        self.assertIn('systemctl reload nginx', self.calls)
        r2 = P.op_site_wire({'host': 'shop.example.ir'}, 't')
        self.assertFalse(r2['changed'])
        self.assertNotEqual(r2.get('rollback'), r['rollback'])
        r3 = P.op_site_unwire({'host': 'shop.example.ir'}, 't')
        self.assertTrue(r3['changed'])
        self.assertNotEqual(r3['rollback'], r['rollback'])                 # every run has its own copy folder
        self.assertEqual(rd(self.d + '/nginx/sites-available/shop'), SHOP)

    def test_failed_test_restores_every_file(self):
        self.t_rc = 1
        with self.assertRaises(P.Bad) as e:
            P.op_site_wire({'host': 'shop.example.ir'}, 't')
        self.assertIn('every file restored', str(e.exception))
        self.assertIn(P.ROLLBACK, str(e.exception))
        self.assertEqual(rd(self.d + '/nginx/sites-available/shop'), SHOP)
        self.assertNotIn('systemctl reload nginx', self.calls)

    def test_reload_failure_is_reported(self):
        self.reload_rc = 1
        r = P.op_site_wire({'host': 'shop.example.ir'}, 't')
        self.assertTrue(r['changed'])
        self.assertIn('reload_error', r)
        self.assertIn(r['rollback'], r['reload_error'])

    def test_dry_run_and_refusals(self):
        r = P.op_site_wire({'host': 'shop.example.ir', 'dry': True}, 't')
        self.assertFalse(r['changed'])
        self.assertEqual(rd(self.d + '/nginx/sites-available/shop'), SHOP)
        self.assertFalse(os.path.exists(P.ROLLBACK))
        with self.assertRaises(P.Bad):
            P.op_site_wire({'host': 'not-served.example.org'}, 't')
        with self.assertRaises(P.Bad):
            P.op_site_wire({'host': 'shop.example.ir\n'}, 't')


class Overall(unittest.TestCase):
    """srv.overall: one answer for OVERALL_TTL seconds, and a remote with an older agent is not asked again for a while."""
    def test_cache_and_pause(self):
        old = (P.need_conf, P.op_srv_overview, P.op_remote, P._OV['val'], P._OV['at'], dict(P._OV['skip']))
        asked = []

        def remote(args, actor):
            asked.append(args['server'])
            raise P.Bad('remote: op not allowed there' if args['server'] == 'old' else 'remote: unreachable')
        try:
            P.need_conf = lambda: {'name': 'here', 'label': 'Here', 'remotes': [{'name': 'old', 'label': 'Old'}, {'name': 'down', 'label': 'Down'}]}
            P.op_srv_overview = lambda args, actor: {'hostname': 'here'}
            P.op_remote = remote
            P._OV['val'], P._OV['skip'] = None, {}
            r = P.op_srv_overall({}, 't')
            self.assertEqual([x['ok'] for x in r['servers']], [True, False, False])
            self.assertIs(P.op_srv_overall({}, 't'), r)          # from memory
            self.assertEqual(sorted(asked), ['down', 'old'])
            P._OV['at'] = 0                                      # the memory is old: ask again, but not the paused ones
            r = P.op_srv_overall({}, 't')
            self.assertEqual(sorted(asked), ['down', 'old'])
            self.assertTrue(r['servers'][1]['retry_in'] > 200 and r['servers'][1]['error'] == 'remote: op not allowed there')
        finally:
            P.need_conf, P.op_srv_overview, P.op_remote, P._OV['val'], P._OV['at'], P._OV['skip'] = old


class TrafficErr(unittest.TestCase):
    def test_cleared_after_a_good_read(self):
        d = tempfile.mkdtemp()
        old = (P.MDIR, P.MDB, P.TRAFFIC_LOG)
        try:
            P.MDIR, P.MDB, P.TRAFFIC_LOG = d, d + '/m.db', d + '/none.log'
            c = P.mdb()
            P.st_set(c, 'traffic_err', 'OSError: once, months ago')
            P.parse_traffic(c)
            self.assertIsNone(P.st_get(c, 'traffic_err'))
            c.close()
        finally:
            P.MDIR, P.MDB, P.TRAFFIC_LOG = old
            shutil.rmtree(d)


class RemoteClean(unittest.TestCase):
    """Merge review: srv.overview / site.list / site.visits answers of another server are rebuilt with the types the pages
    read, so one malformed answer cannot break the «همه» pages of every server."""
    def test_overview(self):
        bad = {'cpus': 'abc', 'load': 'x', 'mem_total': 2e300, 'hosting': 'yes',
               'units': [{'unit': 'a.service', 'state': ['x'], 'cpu': '7<i>', 'mem': -5, 'srv': {'key': '*'}}, 'junk', {'label': 'no unit'}],
               'disks': [{'path': '/', 'mounted': True, 'used': '9', 'total': 1.5, 'files': 'abc'}, {'path': ['x'], 'mounted': 1}],
               'containers': 'abc', 'f2b': [], 'today': '2026-13-45',
               'series': [[1, 'abc', None, 3, 4, 5], ['x', 1, 2, 3, 4, 5], [2, 1]], 'net_days': [['2026-12-01', 'a', 2e300], ['bad', 1, 1]],
               'sites': [{'host': 'a.example.org', 'd7': {'req': 'x'}, 'wired': {'old': 'abc', 'missing': ['<b>', 'b.example.org']}, 'srv': 1},
                         {'host': '<i>x</i>'}]}
        o = P.remote_clean('srv.overview', bad)
        self.assertEqual((o['cpus'], o['load'], o['mem_total'], o['hosting']), (0, [0.0, 0.0, 0.0], 2 ** 50, False))
        self.assertEqual(o['units'], [{'unit': 'a.service', 'label': 'a.service', 'group': '', 'type': 'service', 'state': 'unknown',
                                       'active': '', 'sub': '', 'cpu': None, 'mem': 0}])
        self.assertEqual(o['disks'], [{'path': '/', 'mounted': True, 'total': 1, 'used': 0, 'avail': 0, 'files': 0, 'fused': 0, 'favail': 0},
                                      {'path': '?', 'mounted': False}])
        self.assertEqual((o['containers'], o['f2b'], o['today']), (None, None, None))
        self.assertEqual(o['series'], [[1, None, None, 3.0, 4.0, 5.0]])
        self.assertEqual(o['net_days'], [['2026-12-01', 0, 2 ** 50]])
        self.assertEqual([x['host'] for x in o['sites']], ['a.example.org'])
        x = o['sites'][0]
        self.assertNotIn('srv', x)
        self.assertEqual((x['label'], x['url'], x['d7']['req'], x['last']), ('a.example.org', 'https://a.example.org/', 0, None))
        self.assertEqual(x['wired'], {'blocks': 0, 'noq': 0, 'old': 0, 'missing': ['b.example.org']})
        self.assertIsNone(P.remote_clean('srv.overview', {'sites': 'abc'})['sites'])
        for op in ('srv.overview', 'site.list', 'site.visits'):
            with self.assertRaises(P.Bad):
                P.remote_clean(op, ['not', 'a', 'dict'])

    def test_real_shape_kept(self):
        site = {'host': 'a.example.org', 'label': 'A', 'aliases': ['www.a.example.org'], 'url': 'https://a.example.org/x',
                'today': dict.fromkeys(('pv', 'uv', 'req', 'bytes', 's4', 's5'), 1), 'd7': dict.fromkeys(('pv', 'uv', 'req', 'bytes', 's4', 's5'), 2),
                'd30': dict.fromkeys(('pv', 'uv', 'req', 'bytes', 's4', 's5'), 3), 'spark': [0, 4], 'last': 1765000000,
                'wired': {'blocks': 2, 'noq': 2, 'old': 0, 'missing': []}, 'registry': False}
        sl = {'range': '7d', 'bucket': 14400, 'n': 42, 'sites': [site], 'log': {'exists': True, 'size': 5, 'mtime': 1765000000, 'noq': True, 'v11': False},
              'traffic_err': None, 'configured': True, 'error': None, 'has_sites': True, 'name': 'db1', 'label': 'DB1'}
        self.assertEqual(P.remote_clean('site.list', json.loads(json.dumps(sl))), sl)

    def test_visits(self):
        with self.assertRaises(P.Bad):
            P.remote_clean('site.visits', {'site': {'host': 'not a host'}})
        o = P.remote_clean('site.visits', {'site': {'host': 'a.example.org'}, 'bucket': 0, 'range': ['x'], 'hours': 'x',
                                           'tops': {'p': [['/', 'x'], [1, 2], 'z'], 'r': 'abc'}, 'days': [['2026-12-01', '5']], 'web': 'x'})
        self.assertEqual((o['bucket'], o['range'], o['hours'], o['web'], o['days']), (3600, '24h', [0] * 24, [], []))
        self.assertEqual(o['tops'], {'p': [['/', 0]], 'r': [], 'b': [], 'e': []})
        self.assertEqual(o['site'], {'host': 'a.example.org', 'label': 'a.example.org', 'aliases': [], 'url': 'https://a.example.org/'})


@unittest.skipUnless(shutil.which('nginx'), 'nginx not installed')
class NoqFormatLive(unittest.TestCase):
    """A real nginx (temporary prefix, 127.0.0.1 only) with the shipped format and snippet: no query string, fragment or
    referer query ever reaches the log, also for an absolute-form request line and after a rewrite."""
    def test_no_query_in_the_log(self):
        d = os.path.realpath(tempfile.mkdtemp())
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        conf = d + '/nginx.conf'
        try:
            for sub in ('conf.d', 'snippets', 'tmp'):
                os.makedirs(d + '/' + sub)
            shutil.copy(os.path.join(ROOT, 'install', 'nginx-traffic-noq-format.conf'), d + '/conf.d/00-onwebs-traffic-noq.conf')
            wr(d + '/snippets/onwebs-traffic-noq.conf', rd(os.path.join(ROOT, 'install', 'nginx-traffic-noq-snippet.conf'))
               .replace('/var/log/nginx/', d + '/').replace(' buffer=32k flush=10s', ''))
            tmp = ' '.join('%s_temp_path %s/tmp;' % (k, d) for k in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'))
            wr(conf, 'pid %s/nginx.pid;\nerror_log %s/error.log;\nevents { worker_connections 16; }\nhttp {\n    access_log off;\n    %s\n'
                     '    include %s/conf.d/*.conf;\n    server {\n        listen 127.0.0.1:%d;\n        server_name t.example;\n'
                     '        include %s/snippets/onwebs-traffic-noq.conf;\n        location / { return 200 "ok"; }\n'
                     '        location /r { rewrite ^ /x?y=SECRET3 last; }\n        location /x { return 204; }\n    }\n}\n'
                     % (d, d, tmp, d, port, d))
            p = subprocess.run(['nginx', '-p', d, '-c', conf, '-e', d + '/error.log'], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            base = 'http://127.0.0.1:%d' % port
            for path, ref in (('/a/b?k=SECRET1&z=1', 'https://ref.example/p?q=SECRET2#frag'), ('/r?k=SECRET4', ''), ('/c#SECRET5', ''),
                              ('/enc%3Fk=SECRET7', 'https://ref.example/e%3fq=SECRET8'), ('/p%20c%41', '')):
                req = urllib.request.Request(base + path, headers={'Host': 't.example', **({'Referer': ref} if ref else {})})
                urllib.request.urlopen(req, timeout=5).read()
            with socket.create_connection(('127.0.0.1', port), timeout=5) as c:   # absolute-form request line
                c.sendall(b'GET http://t.example?k=SECRET6 HTTP/1.1\r\nHost: t.example\r\nConnection: close\r\n\r\n')
                while c.recv(4096):
                    pass
            subprocess.run(['nginx', '-p', d, '-c', conf, '-e', d + '/error.log', '-s', 'stop'], capture_output=True)
            for _ in range(50):
                if not os.path.exists(d + '/nginx.pid'):
                    break
                time.sleep(0.1)
            log = rd(d + '/ow-traffic.log')
            self.assertNotIn('SECRET', log)
            rows = [l.split('\t') for l in log.splitlines()]
            self.assertEqual(len(rows), 6, log)
            self.assertTrue(all(len(r) == 9 for r in rows), log)
            self.assertEqual([r[5] for r in rows[:5]], ['/a/b', '/r', '/c', '/enc', '/p%20c%41'])   # other %xx stay
            self.assertEqual(rows[0][8], 'https://ref.example/p')
            self.assertEqual(rows[3][8], 'https://ref.example/e')
        finally:
            if os.path.exists(d + '/nginx.pid'):
                subprocess.run(['nginx', '-p', d, '-c', conf, '-e', d + '/error.log', '-s', 'stop'], capture_output=True)
                time.sleep(0.5)
            shutil.rmtree(d, ignore_errors=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)

<?php
// OnWebs Panel v1.6 part C — visit statistics of existing sites ("sites" in /etc/onwebs-panel/server.json; they are not
// hosting accounts) and the all-servers overview ("همه" in the server switch: dashboard, reports, server and sites pages).
// Every number comes from the root helper: site.list / site.visits for one server, srv.overall for all of them in one call.
declare(strict_types=1);

const SITE_HOST_RE = '/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}|xn--[a-z0-9-]{1,59})$/D';   // D: no trailing newline

/** A small POST form that switches the server (''= this one, a remote's name, '*' = all) and opens $back (#$at). */
function srv_go(string $server, string $back, string $label, string $at = '', string $cls = 'btn small'): string {
    return '<form method="post" action="/server/switch" class="inline-form">' . csrf_field()
        . '<input type="hidden" name="server" value="' . h($server) . '"><input type="hidden" name="back" value="' . h($back) . '">'
        . ($at !== '' ? '<input type="hidden" name="at" value="' . h($at) . '">' : '')
        . '<button class="' . h($cls) . '">' . h($label) . '</button></form>';
}

/** Error text of one server in the overview; an agent or helper that does not know the new ops yet gets a clear hint. */
function ov_error(string $e): string {
    if (in_array($e, ['remote: op not allowed there', 'unknown op'], true)) {
        return 'پنل روی آن سرور هنوز نسخه‌ی قدیمی است و نمای همه‌ی سرورها را نمی‌شناسد؛ همین نسخه را آنجا هم نصب کنید (install.sh).';
    }
    if (in_array($e, ['remote: timeout', 'overall: timeout'], true)) return 'سرور دیگر به‌موقع پاسخ نداد.';
    return tr_error($e);
}

/** v1.6 part C: a call of the sites pages to another server. An agent of an older version refuses the new ops (403), and
 *  each refusal there may count toward blocking this server's address; after one such answer this session does not ask that
 *  server again for 10 minutes (srv.overall keeps its own pause in the helper). */
function site_remote(string $srv, string $op, array $args): mixed {
    $old = ov_error('remote: op not allowed there');
    if ((int)($_SESSION['srv_old'][$srv] ?? 0) > time() - 600) throw new HelperError($old);
    try { return helper('remote', ['server' => $srv, 'op' => $op, 'args' => (object)$args]); }
    catch (HelperError $e) {
        if ($e->getMessage() !== tr_error('remote: op not allowed there')) throw $e;
        $_SESSION['srv_old'][$srv] = time();
        throw new HelperError($old);
    }
}

/** srv.overall: this server and every remote of server.json, each with 'key' (the switcher value) and derived numbers. */
function overall(): array {
    $o = helper('srv.overall');
    $out = [];
    foreach (array_values($o['servers'] ?? []) as $i => $s) $out[] = ov_server($s + ['idx' => $i]);   // idx: chart color k1…k9
    return $out;
}

/** [rx, tx] of the Jalali month of $today (Y-m-d, the server's own date) from per-day rows [[Y-m-d, rx, tx], ...]. */
function net_month_now(array $days, string $today): array {
    $t = array_map('intval', explode('-', $today));
    [$cy, $cm] = count($t) === 3 ? g2j($t[0], $t[1], $t[2]) : g2j((int)date('Y'), (int)date('n'), (int)date('j'));
    $rx = 0; $tx = 0;
    foreach ($days as $d) {
        $p = array_map('intval', explode('-', (string)$d[0]));
        if (count($p) !== 3) continue;
        [$jy, $jm] = g2j($p[0], $p[1], $p[2]);
        if ($jy === $cy && $jm === $cm) { $rx += (int)$d[1]; $tx += (int)$d[2]; }
    }
    return [$rx, $tx];
}

/** One server of srv.overall with the numbers its card, the totals and the alerts need. */
function ov_server(array $s): array {
    $s['key'] = !empty($s['local']) ? '' : (string)($s['name'] ?? '');
    $s['ok'] = !empty($s['ok']);
    if (!$s['ok']) {
        $s['error_fa'] = ov_error((string)($s['error'] ?? 'error'));
        if (!empty($s['retry_in'])) $s['error_fa'] .= ' (دوباره پرسیده می‌شود: حدود ' . fa(max(1, (int)ceil((int)$s['retry_in'] / 60))) . ' دقیقه‌ی دیگر)';
        return $s;
    }
    $d = $s['data'];
    $units = $d['units'] ?? [];
    $s['bad'] = array_values(array_filter($units, fn($u) => ($u['state'] ?? '') !== 'active'));
    $s['svc_ok'] = count($units) - count($s['bad']);
    $s['svc_n'] = count($units);
    $s['mem_used'] = (int)$d['mem_total'] - (int)$d['mem_avail'];
    $today = (string)($d['today'] ?? date('Y-m-d'));
    $nt = [0, 0];
    foreach ($d['net_days'] ?? [] as $r) if ($r[0] === $today) $nt = [(int)$r[1], (int)$r[2]];
    $s['net_today'] = $nt;
    $s['net_month'] = net_month_now($d['net_days'] ?? [], $today);
    $s['net_month_from'] = null;   // the collection started this month after day 1: the month total starts then
    $since = (int)($d['net_since'] ?? 0);
    if ($since > 0) {
        [$sy, $sm, $sd] = g2j((int)date('Y', $since), (int)date('n', $since), (int)date('j', $since));
        $t = array_map('intval', explode('-', $today));
        if (count($t) === 3 && $sd > 1 && array_slice(g2j($t[0], $t[1], $t[2]), 0, 2) === [$sy, $sm]) $s['net_month_from'] = $since;
    }
    $v = ['pv' => 0, 'uv' => 0, 'pv7' => 0, 'bytes7' => 0];
    $d7 = date('Y-m-d', strtotime($today . ' 12:00') - 6 * 86400);
    foreach ($d['vdays'] ?? [] as $r) {
        if ($r[0] === $today) { $v['pv'] = (int)$r[1]; $v['uv'] = (int)$r[2]; }
        if ($r[0] >= $d7) { $v['pv7'] += (int)$r[1]; $v['bytes7'] += (int)$r[4]; }
    }
    $s['visits'] = $v;
    $s['disk_max'] = 0;
    foreach ($d['disks'] ?? [] as $k) if (!empty($k['mounted'])) $s['disk_max'] = max($s['disk_max'], pct($k['used'], $k['total']));
    return $s;
}

/** Inode share still free (%), or null when the file system reports none. */
function inode_free_pct(array $k): ?float {
    return !empty($k['files']) ? (float)$k['favail'] * 100 / (float)$k['files'] : null;
}

function ov_totals(array $servers): array {
    $t = ['n' => count($servers), 'up' => 0, 'bad' => 0, 'net_today' => 0, 'net_month' => 0, 'pv' => 0, 'pv7' => 0];
    foreach ($servers as $s) {
        if (!$s['ok']) continue;
        $t['up']++;
        $t['bad'] += count($s['bad']);
        $t['net_today'] += array_sum($s['net_today']);
        $t['net_month'] += array_sum($s['net_month']);
        $t['pv'] += $s['visits']['pv'];
        $t['pv7'] += $s['visits']['pv7'];
    }
    return $t;
}

/** Problems on every server, worst first: [level, server key, server label, text, page, anchor]. */
function ov_alerts(array $servers): array {
    $out = [];
    foreach ($servers as $s) {
        $k = $s['key']; $l = (string)$s['label'];
        if (!$s['ok']) { $out[] = ['bad', $k, $l, 'پاسخ نداد: ' . $s['error_fa'], '/server', '']; continue; }
        $d = $s['data'];
        if (!empty($d['error'])) $out[] = ['bad', $k, $l, tr_error((string)$d['error']), '/server', ''];
        foreach ($s['bad'] as $u) {
            [$txt, $cls] = unit_state_info($u + ['active' => $u['active'] ?? '']);
            $out[] = [$cls === 'bad' ? 'bad' : 'warn', $k, $l, 'سرویس «' . $u['label'] . '»: ' . $txt, '/server', 'u-' . $u['unit']];
        }
        foreach ($d['disks'] ?? [] as $x) {
            if (empty($x['mounted'])) { $out[] = ['bad', $k, $l, 'دیسک ' . $x['path'] . ' وصل نیست.', '/server', 'disks']; continue; }
            $bp = pct($x['used'], $x['total']);
            if ($bp >= 85) $out[] = [$bp >= 90 ? 'bad' : 'warn', $k, $l, 'دیسک ' . $x['path'] . ' ' . fa($bp) . '٪ پر است (' . size_fa((int)$x['avail']) . ' آزاد).', '/server', 'disks'];
            $fi = inode_free_pct($x);
            if ($fi !== null && $fi < 20) $out[] = [$fi < 10 ? 'bad' : 'warn', $k, $l, 'inode دیسک ' . $x['path'] . ': فقط ' . fa(number_format($fi, 1)) . '٪ آزاد مانده (تعداد فایل‌ها).', '/server', 'disks'];
        }
        if (!empty($d['containers']['error'])) $out[] = ['warn', $k, $l, 'کانتینرها: ' . $d['containers']['error'], '/server', 'containers'];
        if (!empty($d['f2b']['banned'])) $out[] = ['info', $k, $l, 'fail2ban: ' . fa((int)$d['f2b']['banned']) . ' IP مسدود است.', '/server', 'f2b'];
    }
    $rank = ['bad' => 0, 'warn' => 1, 'info' => 2];
    usort($out, fn($a, $b) => $rank[$a[0]] <=> $rank[$b[0]]);
    return $out;
}

/** Rows for a chart with one series per server: [[ts, value of server 1, value of server 2, ...], ...]. */
function ov_rows(array $servers, callable $pick): array {
    $by = []; $n = count($servers);
    foreach (array_values($servers) as $i => $s) {
        foreach ($pick($s) as [$t, $v]) { $by[$t] ??= array_fill(0, $n, null); $by[$t][$i] = $v; }
    }
    ksort($by);
    $rows = [];
    foreach ($by as $t => $vals) $rows[] = array_merge([(int)$t], $vals);
    return $rows;
}

/** The dashboard with "همه" chosen: one card per server, totals, alerts and combined charts. */
function owner_overview(): never {
    render('owner_overview', ['title' => 'همه‌ی سرورها', 'nav' => 'home', 'servers' => overall()]);
}

/** The reports page with "همه" chosen: services and sites of every server with a server column, totals per server. */
function owner_reports_all(): never {
    render('owner_reports_all', ['title' => 'گزارش همه‌ی سرورها', 'nav' => 'reports', 'servers' => overall()]);
}

/** The server page with "همه" chosen: the state of every service of every server; actions stay on each server's own page. */
function owner_server_all(): never {
    render('owner_server_all', ['title' => 'سرویس‌های همه‌ی سرورها', 'nav' => 'server', 'servers' => overall()]);
}

/** Sites page needs a "sites" key in this server's server.json (even an empty list, to see the remote servers' sites). */
function sites_enabled(): bool {
    $sv = servers();
    return !empty($sv['configured']) && array_key_exists('sites', $sv) && $sv['sites'] !== null;
}

function sites_off(): never {
    http_response_code(404);
    render('error', ['title' => 'صفحه‌ی سایت‌ها تعریف نشده', 'msg' => 'برای این صفحه، بخش "sites" در ‎/etc/onwebs-panel/server.json‎ لازم است (راهنما در README).']);
}

function owner_sites(): never {
    if (!sites_enabled()) sites_off();
    $rng = q('range') === '7d' ? '7d' : '24h';
    if (srv_all()) {
        render('owner_sites', ['title' => 'سایت‌های همه‌ی سرورها', 'nav' => 'sites', 'all' => overall(), 'd' => null, 'rng' => $rng]);
    }
    $rs = cur_server();
    try { $d = $rs === '' ? helper('site.list', ['range' => $rng]) : site_remote($rs, 'site.list', ['range' => $rng]); }
    catch (HelperError $e) { if ($rs !== '') remote_down($e, '/sites'); throw $e; }
    render('owner_sites', ['title' => 'سایت‌ها', 'nav' => 'sites', 'all' => null, 'd' => $d, 'rng' => $rng]);
}

/** [server value, label] of the ?srv= of a site link ('' = this server), else the server chosen in the switch. */
function site_target(): array {
    $sv = servers();
    $t = isset($_GET['srv']) ? q('srv') : cur_server();
    if ($t === '') return ['', (string)($sv['local']['label'] ?? 'این سرور')];
    foreach ($sv['remotes'] ?? [] as $r) if ($r['name'] === $t) return [$t, (string)$r['label']];
    throw new HelperError('این سرور در پیکربندی (server.json) نیست.');
}

/** site.visits for the site page and its CSV: a site not in that server's list is a 404; another server that does not
 *  answer is a 502 naming that server (the server of a site link can differ from the one chosen in the switch). */
function site_visits_of(string $srv, string $srvLabel, string $host, string $range): array {
    $args = ['host' => $host, 'range' => $range];
    try { return $srv === '' ? helper('site.visits', $args) : site_remote($srv, 'site.visits', $args); }
    catch (HelperError $e) {
        if ($e->getMessage() === tr_error('site not configured')) { http_response_code(404); render('error', ['title' => 'پیدا نشد', 'msg' => $e->getMessage(), 'nav' => 'sites']); }
        if ($srv === '') throw $e;
        http_response_code(502);
        render('error', ['title' => 'سرور «' . $srvLabel . '» پاسخ نداد', 'msg' => $e->getMessage(), 'nav' => 'sites']);
    }
}

function owner_site_view(): never {
    if (!sites_enabled()) sites_off();
    $host = q('host');
    if (!preg_match(SITE_HOST_RE, $host)) { http_response_code(404); render('error', ['title' => 'پیدا نشد', 'msg' => 'نام سایت نامعتبر است.']); }
    [$srv, $srvLabel] = site_target();
    $r = cur_range();
    $m = site_visits_of($srv, $srvLabel, $host, $r);
    render('owner_site', ['title' => (string)($m['site']['label'] ?? $host), 'nav' => 'sites', 'm' => $m, 'range' => $r, 'host' => $host,
        'srv' => $srv, 'srvLabel' => $srvLabel]);
}

function owner_site_export(): never {
    if (!sites_enabled()) sites_off();
    $host = q('host');
    if (!preg_match(SITE_HOST_RE, $host)) throw new HelperError('نام سایت نامعتبر است.');
    [$srv, $srvLabel] = site_target();
    $r = cur_range();
    $m = site_visits_of($srv, $srvLabel, $host, $r);
    $rows = array_map(fn($d) => [$d[0], $host, (int)$d[1], (int)$d[2], (int)$d[3], (int)$d[4], mb_((float)$d[4]), (int)$d[5], (int)$d[6], (int)$d[7], (int)$d[8]], $m['days']);
    foreach (['p' => 'صفحه', 'r' => 'ارجاع‌دهنده', 'b' => 'مرورگر', 'e' => '404'] as $k => $l)
        foreach ($m['tops'][$k] ?? [] as $x) $rows[] = ['پربازدیدترین ' . $l, $x[0], (int)$x[1], '', '', '', '', '', '', '', ''];
    // text cells (page paths, referer hosts, browsers: chosen by visitors) never start a spreadsheet formula: csv_cell() in csv_send
    csv_send(($srv !== '' ? $srv . '-' : '') . $host . '-' . $r . '-' . date('Ymd-Hi'),
        ['روز', 'سایت', 'بازدید صفحه', 'بازدیدکننده', 'درخواست', 'ترافیک (بایت)', 'ترافیک (مگابایت)', 'ربات', 'خطای 4xx', 'خطای 5xx', 'موبایل'], $rows);
}

/** A site link: http(s) only (server.json is checked by the helper; this is a second guard before it becomes an href). */
function site_href(array $x): string {
    $u = (string)($x['url'] ?? '');
    return preg_match('#^https?://[a-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~%/+-]*)?$#', $u) ? $u : 'https://' . $x['host'] . '/';
}

/** Wiring state of a site in nginx: [pill text, pill class, tooltip]. */
function site_wired_info(?array $w, array $log, string $host = ''): array {
    if ($w === null) return ['nginx خوانده نشد', 'warn', ''];
    $cmd = 'sudo onwebs-panelctl site.wire \'{"host": "' . ($host !== '' ? $host : '…') . '"}\'';
    $miss = array_values(array_filter((array)($w['missing'] ?? []), 'is_string'));
    $missTxt = $miss ? 'نام‌های وصل‌نشده: ' . implode('، ', $miss) . '؛ ' : '';
    if ($w['blocks'] === 0) return ['در nginx پیدا نشد', 'bad', 'هیچ server block فعالی این نام را در server_name ندارد.'];
    if ($w['noq'] >= $w['blocks']) return ['آمار وصل است', 'good', 'لاگ بدون query در همه‌ی ' . fa($w['blocks']) . ' بلاک.'];
    if ($w['noq'] + $w['old'] >= $w['blocks']) {   // v1.1 include: the query string goes into the log; site.wire swaps it
        return !empty($log['noq']) ? ['آمار وصل است (لاگ قدیمی با query)', 'warn', 'لاگ نسخه‌ی ۱.۱ query string را هم می‌نویسد؛ برای عوض کردن با لاگ بدون query: ' . $cmd]
                                   : ['آمار وصل است (لاگ قدیمی)', 'good', 'لاگ نسخه‌ی ۱.۱ (با query string).'];
    }
    if ($w['noq'] + $w['old'] > 0) return ['آمار نیمه‌وصل', 'warn', fa($w['noq'] + $w['old']) . ' از ' . fa($w['blocks']) . ' بلاک وصل است؛ ' . $missTxt . $cmd];
    return ['آمار وصل نیست', 'warn', empty($log['noq']) ? 'اول install.sh با TRAFFIC_LOG=noq، بعد ' . $cmd : $cmd];
}

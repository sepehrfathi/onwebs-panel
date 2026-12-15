<?php
// OnWebs Panel — front controller. Owner panel on the "admin" vhost, client panel on the "client" vhost (nginx sets PANEL_ROLE).
declare(strict_types=1);
require __DIR__ . '/../src/core.php';
require __DIR__ . '/../src/webauthn.php';
require __DIR__ . '/../src/auth.php';
require __DIR__ . '/../src/owner.php';
require __DIR__ . '/../src/site.php';
require __DIR__ . '/../src/mail.php';
require __DIR__ . '/../src/charts.php';
require __DIR__ . '/../src/ext.php';
require __DIR__ . '/../src/server.php';
require __DIR__ . '/../src/sites.php';

security_headers();
start_session();
check_csrf();

$path = route_path();
$m = $_SERVER['REQUEST_METHOD'];
// v1.6: on a server without hosting ("hosting": false) the client panel and the account pages do not exist
$hostingPages = ['/accounts/new', '/plans', '/urls', '/terminal', '/backups'];
$noHosting = !hosting_on() && !in_array($path, ['/healthz', '/brand.css'], true)
    && (role() !== 'admin' || in_array($path, $hostingPages, true) || str_starts_with($path, '/account/'));

try {
    if ($noHosting && role() !== 'admin') {   // no client panel at all, not even its login page
        http_response_code(404);
        render('error', ['title' => 'پنل میزبانی خاموش است', 'msg' => 'روی این سرور میزبانی سایت فعال نیست؛ پنل مشتری وجود ندارد.', 'bare' => true]);
    }
    // ----- public -----
    if ($path === '/login') { $m === 'POST' ? do_login() : show_login(); }
    if ($path === '/login/2fa') { $m === 'POST' ? do_login_2fa() : show_login_2fa(); }
    if ($path === '/login/passkey' && $m === 'POST') passkey_login();
    if ($path === '/login/2fa/passkey' && $m === 'POST') passkey_2fa();
    if ($path === '/logout' && $m === 'POST') do_logout();
    if ($path === '/healthz') { header('Content-Type: text/plain'); exit('ok'); }
    if ($path === '/brand.css') {
        $c = brand()['color'];
        [$r, $g, $b] = sscanf($c, '#%02x%02x%02x');
        $mix = fn(float $f, int $to) => sprintf('#%02x%02x%02x', (int)($r + ($to - $r) * $f), (int)($g + ($to - $g) * $f), (int)($b + ($to - $b) * $f));
        header('Content-Type: text/css; charset=utf-8');
        header('Cache-Control: public, max-age=86400');
        exit(':root{--brand:' . $c . ';--brand-d:' . $mix(.3, 0) . ';--brand-l:' . $mix(.9, 255) . '}');
    }

    $me = require_login();

    // ----- shared: own security -----
    if ($path === '/security') show_security();
    if ($path === '/security/password' && $m === 'POST') do_change_password();
    if ($path === '/security/2fa' && $m === 'POST') do_2fa();
    if ($path === '/security/passkey' && $m === 'POST') do_passkey();

    if ($noHosting) {
        http_response_code(404);
        render('error', ['title' => 'این بخش خاموش است', 'msg' => 'امکانات میزبانی (اکانت‌ها، پکیج‌ها، URL Manager، ترمینال و بکاپ اکانت‌ها) روی این سرور خاموش است.']);
    }
    if (role() === 'admin') {
        if ($path === '/') owner_dashboard();
        if ($path === '/accounts/new') { $m === 'POST' ? owner_create_account() : owner_new_account(); }
        if ($path === '/users') { $m === 'POST' ? owner_users_post() : owner_users(); }
        if ($path === '/backups') owner_backups();
        if ($path === '/security-center') { $m === 'POST' ? owner_security_post() : owner_security(); }
        if ($path === '/settings') { $m === 'POST' ? owner_settings_post() : owner_settings(); }
        if ($path === '/svc' && $m === 'POST') owner_svc_post();
        if ($path === '/reports') owner_reports();
        if ($path === '/server') { $m === 'POST' ? owner_server_post() : owner_server(); }   // v1.6: server.json
        if ($path === '/server/switch' && $m === 'POST') owner_server_switch();
        if ($path === '/sites') owner_sites();               // v1.6 part C: visits of existing sites ("sites" in server.json)
        if ($path === '/sites/view') owner_site_view();
        if ($path === '/sites/export') owner_site_export();
        if ($path === '/export') export_csv_page(['acct' => '*', 'base' => '', 'isOwner' => true]);
        if ($path === '/terminal') { $m === 'POST' ? owner_terminal_post() : owner_terminal(); }
        if ($path === '/plans') { $m === 'POST' ? owner_plans_post() : owner_plans(); }
        if ($path === '/urls') { $ctx = ['acct' => '*', 'base' => '', 'isOwner' => true]; $m === 'POST' ? urls_post($ctx) : urls_page($ctx); }
        if (preg_match('#^/account/([a-z][a-z0-9]{2,15})(/.*)?$#', $path, $mm)) {
            $acct = $mm[1];
            $sub = $mm[2] ?? '/';
            account_info($acct); // 404s via HelperError if unknown
            if ($sub === '/' && $m === 'GET') owner_account($acct);
            if ($sub === '/manage' && $m === 'POST') owner_account_post($acct);
            site_route($acct, '/account/' . $acct, $sub, true);
        }
    } else {
        $acct = (string)$me['account'];
        site_route($acct, '', $path, false);
    }
    http_response_code(404);
    render('error', ['title' => 'پیدا نشد', 'msg' => 'این صفحه وجود ندارد.']);
} catch (HelperError $e) {
    if ($m === 'POST') {
        flash('error', $e->getMessage());
        $back = (string)($_SERVER['HTTP_REFERER'] ?? '/');
        redirect(same_origin($back) ? (string)parse_url($back, PHP_URL_PATH) . (($qq = parse_url($back, PHP_URL_QUERY)) ? '?' . $qq : '') : '/');
    }
    http_response_code(500);
    render('error', ['title' => 'خطا', 'msg' => $e->getMessage()]);
}

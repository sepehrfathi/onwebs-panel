<?php
// OnWebs Panel v1.6 — the owner's server page (services, timers, containers and disks listed in /etc/onwebs-panel/server.json)
// and the switch between this server and the remote servers of that file. Only the root helper reads server.json.
declare(strict_types=1);

const SRV_UNIT_RE = '/^[A-Za-z0-9][A-Za-z0-9@._-]{0,99}\.(service|timer)$/';
const SRV_CT_RE = '/^[A-Za-z][A-Za-z0-9-]{0,62}$/';
const SRV_BACK = ['/', '/reports', '/server', '/sites'];

/** The page shown instead of the dashboard, reports or server page when the chosen remote server does not answer. */
function remote_down(HelperError $e, string $back): never {
    http_response_code(502);
    render('owner_remote_down', ['title' => 'سرور در دسترس نیست', 'nav' => ['/' => 'home', '/reports' => 'reports', '/server' => 'server', '/sites' => 'sites'][$back] ?? 'home',
        'err' => $e->getMessage(), 'back' => $back]);
}

function owner_server_switch(): never {
    $s = post('server');
    $remotes = array_column(servers()['remotes'] ?? [], 'name');
    if ($s !== '' && !($s === '*' && $remotes) && !in_array($s, $remotes, true)) throw new HelperError('این سرور در پیکربندی (server.json) نیست.');
    $_SESSION['srv'] = $s;   // v1.6 part C: '*' = all servers
    $back = post('back');
    $at = post('at');        // v1.6 part C: jump to a row of the page (e.g. a service of the alerts list)
    redirect((in_array($back, SRV_BACK, true) ? $back : '/') . (preg_match('/^[A-Za-z0-9@._:-]{1,120}$/', $at) ? '#' . $at : ''));
}

function owner_server(): never {
    $sv = servers();
    if ($sv['configured'] && srv_all()) owner_server_all();   // v1.6 part C: every server's services in one list
    $rs = cur_server();
    if (!$sv['configured']) {
        http_response_code(404);
        render('error', ['title' => 'صفحه‌ی سرور تعریف نشده', 'msg' => 'برای این صفحه، فایل ‎/etc/onwebs-panel/server.json‎ لازم است (راهنما در README).']);
    }
    $err = null; $d = null;
    if ($rs === '' && !empty($sv['error'])) $err = tr_error((string)$sv['error']);
    else {
        try { $d = srv_helper('srv.list'); } catch (HelperError $e) { if ($rs !== '') remote_down($e, '/server'); $err = $e->getMessage(); }
    }
    $logs = null; $logsErr = null; $lu = q('logs'); $n = (int)fa_to_en(q('n', '100'));
    $n = in_array($n, [50, 100, 200, 500], true) ? $n : 100;
    if ($d && $lu !== '') {
        if (!preg_match(SRV_UNIT_RE, $lu)) $logsErr = 'نام سرویس نامعتبر است.';
        else try { $logs = srv_helper('srv.logs', ['unit' => $lu, 'lines' => $n]); } catch (HelperError $e) { $logsErr = $e->getMessage(); }
    }
    $f2b = null;
    if ($d) { try { $f2b = srv_helper('f2b.status'); } catch (HelperError) { $f2b = null; } }
    render('owner_server', ['title' => 'سرور', 'nav' => 'server', 'd' => $d, 'err' => $err, 'logs' => $logs, 'logsErr' => $logsErr,
        'logUnit' => $lu, 'n' => $n, 'f2b' => $f2b, 'sv' => $sv, 'rs' => $rs]);
}

function owner_server_post(): never {
    $do = post('do');
    $confirm = post('confirm');
    // the form names the server it was shown for; the session may have switched since (another tab): never act elsewhere
    if (!isset($_POST['server']) || post('server') !== cur_server()) {
        flash('error', 'سرور انتخاب‌شده بعد از باز شدن این صفحه عوض شده است (مثلاً در زبانه‌ی دیگر)؛ کاری انجام نشد. صفحه را ببینید و دوباره امتحان کنید.');
        redirect('/server');
    }
    $where = cur_server() === '' && empty(servers()['remotes']) ? '' : ' روی سرور ' . cur_server_label();
    $verb = ['restart' => 'راه‌اندازی دوباره', 'start' => 'روشن کردن', 'stop' => 'خاموش کردن'][$do] ?? null;
    if ($verb === null) throw new HelperError('کار نامعتبر است.');
    if (post('kind') === 'ct') {
        $name = post('name');
        if (!preg_match(SRV_CT_RE, $name)) throw new HelperError('نام کانتینر نامعتبر است.');
        if ($confirm !== $name) { flash('error', 'برای تأیید، نام کانتینر را دقیقاً تایپ کنید: ' . $name); redirect('/server#containers'); }
        $r = srv_helper('ct.action', ['name' => $name, 'do' => $do, 'confirm' => $confirm]);
        activity($verb . ' کانتینر ' . $name . $where);
        flash('ok', !empty($r['pending']) ? $verb . ' کانتینر ' . $name . ' شروع شد و هنوز ادامه دارد؛ چند ثانیه‌ی دیگر صفحه را تازه کنید.' : $verb . ' کانتینر ' . $name . ' انجام شد.');
        redirect('/server#containers');
    }
    $unit = post('unit');
    if (!preg_match(SRV_UNIT_RE, $unit)) throw new HelperError('نام سرویس نامعتبر است.');
    if ($confirm !== $unit) { flash('error', 'برای تأیید، نام سرویس را دقیقاً تایپ کنید: ' . $unit); redirect('/server'); }
    $r = srv_helper('srv.action', ['unit' => $unit, 'do' => $do, 'confirm' => $confirm]);
    activity($verb . ' سرویس ' . $unit . $where);
    $st = (string)($r['state'] ?? '');
    flash(!empty($r['pending']) || in_array($st, ['active', 'activating', 'reloading'], true) || $do === 'stop' ? 'ok' : 'warn',
        !empty($r['pending']) ? $verb . ' ' . $unit . ' شروع شد و هنوز ادامه دارد؛ چند ثانیه‌ی دیگر صفحه را تازه کنید.'
        : $verb . ' ' . $unit . ' انجام شد؛ وضعیت الان: ' . unit_state_fa($st, (string)($r['sub'] ?? '')));
    redirect('/server');
}

/** systemd state in words: [text, badge class] */
function unit_state_info(array $u): array {
    $timer = ($u['type'] ?? '') === 'timer';
    return match ($u['state'] ?? '') {
        'active' => [$timer ? 'زمان‌بندی‌شده' : 'فعال', 'good'],
        'activating', 'reloading' => ['در حال شروع', 'warn'],
        'deactivating' => ['در حال توقف', 'warn'],
        'inactive' => ['متوقف', $timer ? 'bad' : 'warn'],
        'failed' => [$timer && ($u['active'] ?? '') === 'active' ? 'اجرای آخر ناموفق' : 'خطا', 'bad'],
        'not-found' => ['نصب نیست', 'bad'],
        default => [(string)($u['state'] ?? '—'), 'warn'],
    };
}

function unit_state_fa(string $st, string $sub = ''): string {
    $t = ['active' => 'فعال', 'activating' => 'در حال شروع', 'reloading' => 'در حال بارگذاری', 'deactivating' => 'در حال توقف', 'inactive' => 'متوقف', 'failed' => 'خطا'][$st] ?? $st;
    return $t . ($sub !== '' && $sub !== $st ? ' (' . $sub . ')' : '');
}

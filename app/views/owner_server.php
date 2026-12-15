<?php
// v1.6 server page: services and timers by group, logs, containers, disks (bytes + inodes + forecast), fail2ban (read only)
$srvBack = '/server';
$svcs = $d['services'] ?? [];
$groups = []; foreach ($svcs as $u_) $groups[$u_['group']][] = $u_;
$bad = array_values(array_filter($svcs, fn($u) => unit_state_info($u)[1] === 'bad'));
$cts = $d['containers'] ?? null;
$disks = $d['disks'] ?? [];
$timersN = count(array_filter($svcs, fn($u) => $u['type'] === 'timer'));
$upN = count(array_filter($svcs, fn($u) => unit_state_info($u)[1] === 'good'));
$ctRun = $cts ? count(array_filter($cts['items'], fn($c) => $c['status'] === 'Running')) : 0;
$diskMax = 0; foreach ($disks as $k_) if (!empty($k_['mounted'])) $diskMax = max($diskMax, pct($k_['used'], $k_['total']), pct($k_['fused'], $k_['files']));
$lnk = fn(array $q) => '/server?' . http_build_query($q);
$ctLabel = ['Running' => ['روشن', 'good'], 'Stopped' => ['خاموش', 'warn'], 'Frozen' => ['منجمد', 'warn'], 'Error' => ['خطا', 'bad']];
// every action form names the server it was shown for: a switch in another tab must not send it to another server
$onSrv = !empty($sv['remotes']) ? ' (روی سرور «' . cur_server_label() . '»)' : '';
$srvField = '<input type="hidden" name="server" value="' . h($rs) . '">';
// numbers from another server are printed only as numbers
$int = fn($v) => is_int($v) || is_float($v) || (is_string($v) && is_numeric($v)) ? (int)$v : null;
?>
<?php require __DIR__ . '/_srv_switch.php'; ?>
<?php if ($err): ?><div class="alert error"><?= h($err) ?></div><?php endif; ?>
<?php if ($d): ?>
<section class="hero">
  <div class="hero-top"><div><div class="hero-kicker">سرور · <span class="ltr"><?= h($d['hostname']) ?></span> · <?= fa((int)$d['cores']) ?> هسته</div><h2><?= h($d['label']) ?></h2>
    <p><?= fa(count($svcs)) ?> سرویس و تایمر<?= $cts && $cts['enabled'] ? '، ' . fa(count($cts['items'])) . ' کانتینر' : '' ?><?= $disks ? '، ' . fa(count($disks)) . ' دیسک' : '' ?> ·
      <?= $bad ? '<strong>' . fa(count($bad)) . ' مورد نیاز به بررسی دارد</strong>' : 'همه‌ی سرویس‌ها سالم‌اند' ?></p></div>
    <div class="row inline"><a class="btn small light" href="/reports">گزارش مصرف و پیش‌بینی</a></div></div>
  <div class="hero-kpis">
    <div class="kpi"><span>سرویس‌های سالم</span><b><?= fa($upN) ?> / <?= fa(count($svcs)) ?></b><small><?= fa($timersN) ?> تایمر</small></div>
    <div class="kpi"><span>نیاز به بررسی</span><b><?= fa(count($bad)) ?></b><small><?= $bad ? h(implode('، ', array_slice(array_column($bad, 'label'), 0, 3))) : 'هیچ' ?></small></div>
    <?php if ($cts && $cts['enabled']): ?><div class="kpi"><span>کانتینرهای روشن</span><b><?= fa($ctRun) ?> / <?= fa(count($cts['items'])) ?></b><small>Incus</small></div><?php endif; ?>
    <?php if ($disks): ?><div class="kpi"><span>پرترین دیسک</span><b><?= fa($diskMax) ?>٪</b><small>فضا یا inode</small></div><?php endif; ?>
  </div>
</section>
<?php if ($bad): ?><div class="alert error">نیاز به بررسی: <?= h(implode('، ', array_map(fn($u) => $u['label'] . ' (' . unit_state_info($u)[0] . ')', $bad))) ?></div><?php endif; ?>

<?php if ($logUnit !== ''): ?>
<div class="card" id="logs">
  <div class="row between"><h2>لاگ <span class="ltr"><?= h($logUnit) ?></span></h2>
    <div class="tabs"><?php foreach ([50, 100, 200, 500] as $k_): ?><a class="<?= $n === $k_ ? 'on' : '' ?>" href="<?= h($lnk(['logs' => $logUnit, 'n' => $k_])) ?>#logs"><?= fa($k_) ?> خط</a><?php endforeach; ?><a href="/server">بستن</a></div></div>
  <?php if ($logsErr): ?><div class="alert error"><?= h($logsErr) ?></div>
  <?php else: ?>
    <?php if ($logs['source'] !== $logs['unit']): ?><p class="muted small">لاگ سرویسی که این تایمر اجرا می‌کند: <span class="ltr"><?= h($logs['source']) ?></span></p><?php endif; ?>
    <?php if ($logs['lines']): ?><pre class="log ltr"><?= h(implode("\n", $logs['lines'])) ?></pre><?php else: ?><p class="muted">لاگی ثبت نشده.</p><?php endif; ?>
  <?php endif; ?>
</div>
<?php endif; ?>

<?php foreach ($groups as $g => $list): ?>
<div class="card">
  <h2><?= h($g) ?> <span class="muted small"><?= fa(count($list)) ?></span></h2>
  <div class="table-wrap"><table class="srv-table">
    <thead><tr><th>سرویس</th><th>وضعیت</th><th>از</th><th>رم</th><th>CPU</th><th>ری‌استارت خودکار</th><th>اجرای تایمر</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($list as $u): [$st, $cls] = unit_state_info($u); $timer = $u['type'] === 'timer'; $j = $u['job'] ?? null;
      $running = $j && in_array($j['active'], ['active', 'activating', 'reloading'], true);
      $on = in_array($u['active'], ['active', 'activating', 'reloading'], true);
      $acts = $on ? array_filter(['restart' => $u['restart'], 'stop' => $u['stop']]) : array_filter(['start' => $u['restart']]);
      $mem = $timer ? ($running ? ($j['mem'] ?? null) : null) : ($u['mem'] ?? null); ?>
      <tr id="u-<?= h($u['unit']) ?>">
        <td><span class="sdot <?= $cls ?>"></span><strong><?= h($u['label']) ?></strong><div class="muted small ltr"><?= h($u['unit']) ?></div>
          <?php if ($u['desc'] !== '' && $u['desc'] !== $u['label']): ?><div class="muted small"><?= h($u['desc']) ?></div><?php endif; ?></td>
        <td><span class="badge <?= $cls ?>"><?= h($st) ?></span><?php if ($running): ?> <span class="badge warn">در حال اجرا</span><?php endif; ?>
          <?php if (!$timer && $u['sub'] !== '' && !in_array($u['sub'], ['running', 'dead', $u['active']], true)): ?><div class="muted small ltr"><?= h($u['sub']) ?></div><?php endif; ?>
          <?php if ($u['file'] !== '' && $u['file'] !== 'enabled' && $u['file'] !== 'static'): ?><div class="muted small"><?= $u['file'] === 'disabled' ? 'در بوت روشن نمی‌شود' : '<span class="ltr">' . h($u['file']) . '</span>' ?></div><?php endif; ?></td>
        <td class="small"><?php if (!empty($u['since'])): ?><?= h(ago_fa($u['since'])) ?><div class="muted small"><?= h(jdate($u['since'])) ?></div><?php else: ?>—<?php endif; ?></td>
        <td><?= fmt_val($mem !== null ? (float)$mem : null, 'bytes') ?></td>
        <td><?= fmt_val(isset($u['cpu_pct']) ? (float)$u['cpu_pct'] : null, 'pct') ?></td>
        <td><?php $nr = $int($timer ? ($j['restarts'] ?? null) : ($u['restarts'] ?? null)); ?><?= $nr ? '<span class="badge warn">' . fa($nr) . '</span>' : ($nr === 0 ? fa(0) : '—') ?></td>
        <td class="small"><?php if ($timer): ?>
            بعدی: <?= !empty($u['next']) ? h(ago_fa($u['next'])) : '—' ?><br>
            آخری: <?= !empty($u['last']) ? h(ago_fa($u['last'])) : '—' ?><?php if ($j && $j['result'] !== '' && $j['result'] !== 'success'): ?> <span class="badge bad ltr"><?= h($j['result']) ?></span><?php endif; ?>
          <?php else: ?>—<?php endif; ?></td>
        <td><div class="acts">
          <?php if ($u['logs']): ?><a class="btn small" href="<?= h($lnk(['logs' => $u['unit'], 'n' => $n])) ?>#logs">لاگ</a><?php endif; ?>
          <?php if ($acts): ?>
          <details><summary class="btn small">کارها…</summary><div class="stack">
            <form method="post" action="/server"><?= csrf_field() ?><?= $srvField ?><input type="hidden" name="unit" value="<?= h($u['unit']) ?>">
              <label>برای تأیید، نام سرویس را تایپ کنید<?= h($onSrv) ?><input name="confirm" class="ltr" required autocomplete="off" placeholder="<?= h($u['unit']) ?>"></label>
              <div class="acts">
                <?php if (isset($acts['restart'])): ?><button class="btn small primary" name="do" value="restart" data-busy="در حال انجام…">راه‌اندازی دوباره</button><?php endif; ?>
                <?php if (isset($acts['start'])): ?><button class="btn small primary" name="do" value="start" data-busy="در حال انجام…">روشن کردن</button><?php endif; ?>
                <?php if (isset($acts['stop'])): ?><button class="btn small danger" name="do" value="stop" data-busy="در حال انجام…">خاموش کردن</button><?php endif; ?>
              </div>
              <?php if ($u['unit'] === 'nginx.service'): ?><p class="muted small">برای nginx اول تنظیمات آزمایش می‌شود و بعد بدون قطع سایت‌ها دوباره بارگذاری می‌شود.</p><?php endif; ?>
            </form></div></details>
          <?php endif; ?>
        </div></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</div>
<?php endforeach; ?>
<?php if (!$svcs): ?><div class="card"><p class="muted">در پیکربندی این سرور سرویسی فهرست نشده است.</p></div><?php endif; ?>

<?php if ($cts && $cts['enabled']): ?>
<div class="card" id="containers">
  <h2>کانتینرها <span class="muted small">Incus</span></h2>
  <?php if ($cts['error']): ?><div class="alert error ltr"><?= h($cts['error']) ?></div><?php endif; ?>
  <?php if ($cts['items']): ?>
  <div class="table-wrap"><table>
    <thead><tr><th>نام</th><th>وضعیت</th><th>CPU</th><th>رم</th><th>IPv4</th><th></th></tr></thead>
    <tbody><?php foreach ($cts['items'] as $c): [$cl, $cc] = $ctLabel[$c['status']] ?? [$c['status'], 'warn'];
      $on = $c['status'] === 'Running';
      $acts = $c['allowed'] ? array_values(array_intersect($cts['actions'], $on ? ['restart', 'stop'] : ['start'])) : []; ?>
      <tr><td><span class="sdot <?= $cc ?>"></span><strong class="ltr"><?= h($c['name']) ?></strong><?php if ($c['type'] !== '' && $c['type'] !== 'container'): ?> <span class="badge ltr"><?= h($c['type']) ?></span><?php endif; ?></td>
        <td><span class="badge <?= $cc ?>"><?= h($cl) ?></span></td>
        <td><?= fmt_val(isset($c['cpu_pct']) ? (float)$c['cpu_pct'] : null, 'pct') ?></td>
        <td><?= fmt_val($c['mem'] !== null ? (float)$c['mem'] : null, 'bytes') ?></td>
        <td class="ltr small"><?= h(implode(', ', $c['ipv4'])) ?: '—' ?></td>
        <td><?php if ($acts): ?>
          <details><summary class="btn small">کارها…</summary><div class="stack">
            <form method="post" action="/server"><?= csrf_field() ?><?= $srvField ?><input type="hidden" name="kind" value="ct"><input type="hidden" name="name" value="<?= h($c['name']) ?>">
              <label>برای تأیید، نام کانتینر را تایپ کنید<?= h($onSrv) ?><input name="confirm" class="ltr" required autocomplete="off" placeholder="<?= h($c['name']) ?>"></label>
              <div class="acts">
                <?php if (in_array('restart', $acts, true)): ?><button class="btn small primary" name="do" value="restart" data-busy="در حال انجام…">راه‌اندازی دوباره</button><?php endif; ?>
                <?php if (in_array('start', $acts, true)): ?><button class="btn small primary" name="do" value="start" data-busy="در حال انجام…">روشن کردن</button><?php endif; ?>
                <?php if (in_array('stop', $acts, true)): ?><button class="btn small danger" name="do" value="stop" data-busy="در حال انجام…">خاموش کردن</button><?php endif; ?>
              </div></form></div></details>
          <?php endif; ?></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <p class="muted small">CPU به درصد یک هسته است؛ عددها از اندازه‌گیری هر دقیقه می‌آیند (کانتینرهای ماشین مجازی CPU و رم جدا ندارند).</p>
  <?php elseif (!$cts['error']): ?><p class="muted">کانتینری نیست.</p><?php endif; ?>
</div>
<?php endif; ?>

<?php if ($disks): ?>
<div class="card" id="disks">
  <h2>دیسک‌ها</h2>
  <div class="stats">
  <?php foreach ($disks as $k): ?>
    <div class="stat">
      <div class="stat-label ltr"><?= h($k['path']) ?></div>
      <?php if (empty($k['mounted'])): ?><div class="stat-value"><span class="badge bad">وصل نیست</span></div>
      <?php else: $bp = pct($k['used'], $k['total']); $ip = pct($k['fused'], $k['files']); $bf = $k['bytes_fc'] ?? null; $if = $k['inodes_fc'] ?? null; ?>
        <div class="stat-value"><?= size_fa($k['used']) ?> <span class="muted">از <?= size_fa($k['total']) ?> · <?= fa($bp) ?>٪</span></div>
        <meter min="0" max="100" low="70" high="85" optimum="10" value="<?= $bp ?>"></meter>
        <div class="muted small"><?= size_fa($k['avail']) ?> آزاد<?= isset($bf['days_left']) ? ' · با رشد روزانه ' . size_fa((int)$bf['per_day']) . ' حدود ' . days_fa((int)$bf['days_left']) . ' دیگر پر می‌شود' : ($bf ? ' · رشد محسوسی ندارد' : '') ?></div>
        <div class="stat-label disk-inodes">inode (تعداد فایل): <?= fa(number_format((int)$k['fused'])) ?> از <?= fa(number_format((int)$k['files'])) ?> · <?= fa($ip) ?>٪</div>
        <?php if ($k['files']): ?><meter min="0" max="100" low="70" high="85" optimum="10" value="<?= $ip ?>"></meter><?php endif; ?>
        <?php if (isset($if['days_left'])): ?><div class="muted small">inodeها با این روند حدود <?= days_fa((int)$if['days_left']) ?> دیگر تمام می‌شوند.</div><?php endif; ?>
      <?php endif; ?>
    </div>
  <?php endforeach; ?>
  </div>
  <p class="muted small">فقط اندازه‌ی کل پارتیشن خوانده می‌شود (statvfs)؛ پوشه‌ها هرگز پیمایش نمی‌شوند. پیش‌بینی بعد از چند ساعت داده ظاهر می‌شود.</p>
</div>
<?php endif; ?>

<?php if ($f2b): ?>
<div class="card" id="f2b">
  <div class="row between"><h2>fail2ban <span class="muted small">فقط خواندنی</span></h2><?php if ($rs === ''): ?><a class="btn small" href="/security-center">مرکز امنیت</a><?php endif; ?></div>
  <div class="svc-grid"><?php foreach ($f2b as $jail => $ips): ?>
    <div class="svc"><span class="ltr"><?= h($jail) ?></span><span class="muted small"><?= fa(count($ips)) ?> IP مسدود</span></div>
  <?php endforeach; ?></div>
</div>
<?php endif; ?>
<?php endif; ?>

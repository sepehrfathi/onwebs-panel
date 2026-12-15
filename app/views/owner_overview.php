<?php
// v1.6 part C: dashboard with "همه" chosen in the server switch. $servers: overall() (app/src/sites.php), one entry per server.
$srvBack = '/'; require __DIR__ . '/_srv_switch.php';
$T = ov_totals($servers);
$alerts = ov_alerts($servers);
$nBad = count(array_filter($alerts, fn($a) => $a[0] === 'bad'));
?>
<section class="hero">
  <div class="hero-top"><div><div class="hero-kicker">همه‌ی سرورها · <?= h(jdate(time(), false)) ?></div><h2>همه‌ی سرورها در یک نگاه</h2>
    <p><?= fa($T['up']) ?> از <?= fa($T['n']) ?> سرور پاسخ دادند · <?= $T['bad'] ? '<strong>' . fa($T['bad']) . ' سرویس از کار افتاده</strong>' : 'همه‌ی سرویس‌ها فعال‌اند' ?><?= $nBad ? ' · ' . fa($nBad) . ' هشدار جدی' : '' ?></p></div>
    <div class="row inline"><a class="btn small light" href="/reports">گزارش همه‌ی سرورها</a><?php if (sites_enabled()): ?><a class="btn small light" href="/sites">سایت‌ها</a><?php endif; ?></div></div>
  <div class="hero-kpis">
    <div class="kpi"><span>سرورهای در دسترس</span><b><?= fa($T['up']) ?> / <?= fa($T['n']) ?></b><small><?= $T['up'] < $T['n'] ? fa($T['n'] - $T['up']) . ' سرور پاسخ نداد' : 'همه پاسخ دادند' ?></small></div>
    <div class="kpi"><span>سرویس‌های از کار افتاده</span><b><?= fa($T['bad']) ?></b><small>روی همه‌ی سرورها</small></div>
    <div class="kpi"><span>شبکه‌ی امروز</span><b><?= size_fa($T['net_today']) ?></b><small>این ماه <?= size_fa($T['net_month']) ?></small></div>
    <div class="kpi"><span>بازدید امروز</span><b><?= fa(number_format($T['pv'])) ?></b><small>۷ روز: <?= fa(number_format($T['pv7'])) ?></small></div>
  </div>
</section>

<?php if ($alerts): ?>
<div class="card" id="alerts"><h2>هشدارها <span class="muted small">(<?= fa(count($alerts)) ?>)</span></h2>
  <ul class="ov-alerts">
  <?php foreach ($alerts as [$lvl, $key, $lab, $txt, $page, $at]): ?>
    <li><span class="sdot <?= $lvl === 'info' ? '' : h($lvl) ?>"></span><span class="pill"><?= h($lab) ?></span><span class="txt"><?= h($txt) ?></span><?= srv_go($key, $page, 'باز کردن', $at) ?></li>
  <?php endforeach; ?>
  </ul>
</div>
<?php else: ?>
<div class="alert ok">روی هیچ سروری هشداری نیست.</div>
<?php endif; ?>

<div class="ucards ov-cards">
<?php foreach ($servers as $s): $cls = $s['idx'] % 9 + 1; ?>
  <?php if (!$s['ok']): ?>
  <article class="ucard t-red">
    <header><span class="avatar t-red"><?= h(mb_strtoupper(mb_substr((string)$s['label'], 0, 1))) ?></span>
      <div class="uname"><strong><?= h($s['label']) ?></strong><div class="muted small ltr"><?= h((string)$s['name']) ?></div></div><span class="pill bad">در دسترس نیست</span></header>
    <p class="small ov-bad"><?= h($s['error_fa']) ?></p>
    <footer class="uchips"><span class="pill">زمان: <?= fa(number_format((int)($s['ms'] ?? 0) / 1000, 1)) ?> ثانیه</span><?= srv_go($s['key'], '/server', 'صفحه‌ی سرور') ?></footer>
  </article>
  <?php continue; endif; $d = $s['data']; $tone = $s['bad'] || $s['disk_max'] >= 90 ? 'red' : ($s['disk_max'] >= 85 || !empty($d['error']) ? 'orange' : 'green'); ?>
  <article class="ucard t-<?= $tone ?>">
    <header><span class="avatar t-<?= $tone ?>"><?= h(mb_strtoupper(mb_substr((string)$s['label'], 0, 1))) ?></span>
      <div class="uname"><strong><i class="legend-dot k<?= $cls ?>"></i><?= h($s['label']) ?></strong><div class="muted small ltr"><?= h((string)$d['hostname']) ?></div></div>
      <span class="pill <?= $s['bad'] ? 'bad' : 'good' ?>"><?= $s['bad'] ? fa(count($s['bad'])) . ' سرویس خراب' : 'سالم' ?></span></header>
    <div class="ustats">
      <div><span>CPU</span><b><?= $d['cpu'] !== null ? fmt_val((float)$d['cpu'], 'pct') : '—' ?></b><small>بار <?= fa(number_format((float)$d['load'][0], 2)) ?> / <?= fa((int)$d['cpus']) ?> هسته</small></div>
      <div><span>رم</span><b><?= fa(pct($s['mem_used'], (int)$d['mem_total'])) ?>٪</b><small><?= size_fa($s['mem_used']) ?> از <?= size_fa((int)$d['mem_total']) ?></small></div>
      <div><span>بازدید امروز</span><b><?= fa(number_format($s['visits']['pv'])) ?></b><small><?= fa(number_format($s['visits']['uv'])) ?> نفر</small></div>
    </div>
    <div class="ov-disks">
    <?php foreach ($d['disks'] as $k): ?>
      <?php if (empty($k['mounted'])): ?><div class="ov-disk"><span class="ltr"><?= h((string)$k['path']) ?></span><b class="ov-bad">وصل نیست</b></div><?php continue; endif;
        $bp = pct((int)$k['used'], (int)$k['total']); $fi = inode_free_pct($k); ?>
      <div class="ov-disk"><span class="ltr"><?= h((string)$k['path']) ?></span>
        <meter min="0" max="100" low="70" high="85" optimum="10" value="<?= $bp ?>"></meter>
        <b class="<?= $bp >= 90 ? 'ov-bad' : '' ?>"><?= fa($bp) ?>٪</b>
        <small class="<?= $fi !== null && $fi < 10 ? 'ov-bad' : 'muted' ?>">inode <?= $fi !== null ? fa(number_format(100 - $fi, 0)) . '٪' : '—' ?></small></div>
    <?php endforeach; ?>
    </div>
    <div class="ov-meta">
      <div><span>سرویس‌ها</span><b><?= fa($s['svc_ok']) ?> / <?= fa($s['svc_n']) ?> فعال</b>
        <?php if ($s['bad']): ?><small class="ov-bad"><?= h(implode('، ', array_map(fn($u) => (string)$u['label'], array_slice($s['bad'], 0, 6)))) ?><?= count($s['bad']) > 6 ? '…' : '' ?></small><?php endif; ?></div>
      <div><span>کانتینرها</span><b><?= $d['containers'] !== null ? fa((int)$d['containers']['running']) . ' / ' . fa((int)$d['containers']['total']) . ' روشن' : '—' ?></b>
        <?php if (!empty($d['containers']['stopped'])): ?><small class="muted ltr"><?= h(implode(', ', array_slice($d['containers']['stopped'], 0, 4))) ?></small><?php endif; ?></div>
      <div><span>شبکه‌ی امروز</span><b><?= size_fa(array_sum($s['net_today'])) ?></b><small>ورودی <?= size_fa($s['net_today'][0]) ?> · خروجی <?= size_fa($s['net_today'][1]) ?></small></div>
      <div><span>شبکه‌ی این ماه</span><b><?= size_fa(array_sum($s['net_month'])) ?></b><small>ماه شمسی، <?= $s['net_month_from'] ? 'از ' . h(jdate((int)$s['net_month_from'], false)) . ' (شروع جمع‌آوری)' : 'از روز ۱' ?></small></div>
      <?php if ($d['f2b'] !== null): ?><div><span>fail2ban</span><b><?= fa((int)$d['f2b']['banned']) ?> IP مسدود</b></div><?php endif; ?>
      <div><span>روشن از</span><b><?= fa(intdiv((int)$d['uptime'], 86400)) ?> روز</b><small>پاسخ در <?= fa(number_format((int)($s['ms'] ?? 0) / 1000, 1)) ?> ثانیه</small></div>
    </div>
    <footer class="uchips"><?= srv_go($s['key'], '/', 'داشبورد این سرور') ?><?= srv_go($s['key'], '/server', 'سرویس‌ها') ?><?= srv_go($s['key'], '/reports', 'گزارش') ?>
      <?php if (!empty($d['error'])): ?><span class="pill warn">server.json: <?= h(tr_error((string)$d['error'])) ?></span><?php endif; ?></footer>
  </article>
<?php endforeach; ?>
</div>

<?php require __DIR__ . '/_ov_charts.php'; ?>

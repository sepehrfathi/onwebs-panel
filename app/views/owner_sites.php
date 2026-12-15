<?php
// v1.6 part C: visits of existing sites ("sites" in server.json; not hosting accounts). $d: site.list of the chosen server,
// or $all: overall() when "همه" is chosen (then one list across servers with a server column, sorted by visits).
$srvBack = '/sites'; require __DIR__ . '/_srv_switch.php';
$howto = 'sudo onwebs-panelctl site.wire \'{"host": "example.com"}\'';
?>
<?php if ($all !== null):
  $sites = []; $down = []; $none = [];
  foreach ($all as $s) {
      if (!$s['ok']) { $down[] = $s; continue; }
      if ($s['data']['sites'] === null) { $none[] = $s; continue; }
      foreach ($s['data']['sites'] as $x) $sites[] = ['srv' => $s] + $x;   // srv first: a row's own 'srv' never wins
  }
  usort($sites, fn($a, $b) => [(int)$b['d7']['pv'], (int)$b['today']['pv'], (string)$a['host']] <=> [(int)$a['d7']['pv'], (int)$a['today']['pv'], (string)$b['host']]);
  $tp = array_sum(array_map(fn($x) => (int)$x['today']['pv'], $sites)); $t7 = array_sum(array_map(fn($x) => (int)$x['d7']['pv'], $sites));
  $tb = array_sum(array_map(fn($x) => (int)$x['d7']['bytes'], $sites)); ?>
<div class="stats">
  <div class="stat"><div class="stat-label">سایت‌ها</div><div class="stat-value"><?= fa(count($sites)) ?></div><div class="muted small">روی <?= fa(count($all) - count($down) - count($none)) ?> سرور</div></div>
  <div class="stat"><div class="stat-label">بازدید امروز</div><div class="stat-value"><?= fa(number_format($tp)) ?></div><div class="muted small">همه‌ی سایت‌ها</div></div>
  <div class="stat"><div class="stat-label">بازدید ۷ روز</div><div class="stat-value"><?= fa(number_format($t7)) ?></div><div class="muted small">ترافیک <?= size_fa($tb) ?></div></div>
</div>
<?php foreach ($down as $s): ?><div class="alert error">«<?= h($s['label']) ?>» در دسترس نیست: <?= h($s['error_fa']) ?></div><?php endforeach; ?>
<?php if ($none): ?><p class="muted small">بدون بخش sites در server.json: <?= h(implode('، ', array_map(fn($s) => (string)$s['label'], $none))) ?></p><?php endif; ?>
<div class="card"><h2>سایت‌های همه‌ی سرورها <span class="muted small">(مرتب بر اساس بازدید ۷ روز)</span></h2>
  <?php if (!$sites): ?><p class="muted">هنوز سایتی تعریف نشده است.</p><?php else: require __DIR__ . '/_sites_table.php'; endif; ?>
</div>

<?php else:
  $rsk = cur_server(); $q_ = fn(string $host) => '/sites/view?host=' . rawurlencode($host) . '&srv=' . rawurlencode($rsk);
  $log = $d['log'] ?? []; $rngFa = $rng === '7d' ? '۷ روز' : '۲۴ ساعت'; ?>
<div class="row between">
  <span class="seg"><a href="/sites?range=24h" class="<?= $rng === '24h' ? 'on' : '' ?>">۲۴ ساعت</a><a href="/sites?range=7d" class="<?= $rng === '7d' ? 'on' : '' ?>">۷ روز</a></span>
  <span class="muted small">آمار از لاگ ترافیک nginx همین سرور (<?= !empty($log['exists']) ? 'آخرین نوشتن ' . h(jdate((int)$log['mtime'])) : 'هنوز لاگی نوشته نشده' ?>)</span>
</div>
<?php if (!empty($d['traffic_err'])): ?><div class="alert warn">آخرین خواندن لاگ ترافیک خطا داد: <span class="ltr"><?= h((string)$d['traffic_err']) ?></span></div><?php endif; ?>
<?php if (!empty($d['error'])): ?><div class="alert error"><?= h(tr_error((string)$d['error'])) ?></div><?php endif; ?>
<?php if (empty($d['has_sites'])): ?>
<div class="card empty"><h2>سایتی تعریف نشده</h2><p class="muted">این سرور در ‎/etc/onwebs-panel/server.json‎ بخش <span class="ltr">"sites"</span> ندارد. نمونه و راهنما در README، بخش «سایت‌ها».</p></div>
<?php elseif (!$d['sites']): ?>
<div class="card empty"><h2>فهرست سایت‌ها خالی است</h2><p class="muted">بخش <span class="ltr">"sites"</span> در server.json این سرور خالی است.</p></div>
<?php else: ?>
<?php if (empty($log['noq']) && empty($log['v11'])): ?><div class="alert warn">لاگ ترافیک روی این سرور نصب نیست: یک بار <span class="ltr">TRAFFIC_LOG=noq ./install/install.sh</span> و بعد برای هر سایت <span class="ltr"><?= h($howto) ?></span> (فقط root).</div><?php endif; ?>
<div class="ucards">
<?php foreach ($d['sites'] as $x): [$wt, $wc, $wtip] = site_wired_info($x['wired'] ?? null, $log, (string)$x['host']); $w = $x['d7'];
  $tone = $wc === 'good' ? ($w['req'] && $w['s5'] * 100 / $w['req'] >= 1 ? 'orange' : 'blue') : ($wc === 'bad' ? 'red' : 'gray'); ?>
  <article class="ucard t-<?= $tone ?>">
    <header>
      <span class="avatar t-<?= $tone ?>"><?= h(mb_strtoupper(mb_substr((string)$x['label'], 0, 1))) ?></span>
      <div class="uname"><a href="<?= h($q_((string)$x['host'])) ?>"><strong><?= h((string)$x['label']) ?></strong></a>
        <div class="muted small"><span class="ltr"><?= h((string)$x['host']) ?></span> · <a class="muted" href="<?= h(site_href($x)) ?>" target="_blank" rel="noopener noreferrer">باز کردن سایت ↗</a></div></div>
    </header>
    <?= row_spark($x['spark'] ?? [], $tone === 'orange' ? 2 : 1, null, '', 'بازدید صفحه در ' . $rngFa) ?>
    <div class="ustats">
      <div><span>امروز</span><b><?= fa(number_format((int)$x['today']['pv'])) ?></b><?= trend($x['spark'] ?? []) ?><small><?= fa(number_format((int)$x['today']['uv'])) ?> بازدیدکننده</small></div>
      <div><span>۷ روز</span><b><?= fa(number_format((int)$w['pv'])) ?></b><small>۳۰ روز: <?= fa(number_format((int)$x['d30']['pv'])) ?></small></div>
      <div><span>ترافیک ۷ روز</span><b><?= size_fa((int)$w['bytes']) ?></b><small class="<?= $w['req'] && $w['s5'] * 100 / $w['req'] >= 1 ? 'ov-bad' : '' ?>">خطای ۵xx <?= $w['req'] ? fa(number_format($w['s5'] * 100 / $w['req'], 1)) . '٪' : '—' ?></small></div>
    </div>
    <footer class="uchips">
      <span class="pill <?= h($wc) ?>" title="<?= h($wtip) ?>"><?= h($wt) ?></span>
      <?php if (!empty($x['aliases'])): ?><span class="pill ltr" title="<?= h(implode(', ', $x['aliases'])) ?>">+<?= fa(count($x['aliases'])) ?> نام دیگر</span><?php endif; ?>
      <?php if (!empty($x['registry'])): ?><span class="pill warn" title="این نام در اکانت‌های میزبانی هم هست؛ همین آمار در صفحه‌ی آن اکانت هم دیده می‌شود">در اکانت‌ها</span><?php endif; ?>
      <span class="pill">آخرین درخواست: <?= !empty($x['last']) ? h(jdate((int)$x['last'])) : '—' ?></span>
      <a class="pill link" href="<?= h($q_((string)$x['host'])) ?>">جزئیات ←</a>
    </footer>
  </article>
<?php endforeach; ?>
</div>
<p class="muted small">بازدید صفحه = درخواست موفق صفحه (بدون فایل‌های css/js/تصویر و بدون ربات‌ها). در این لاگ هیچ query string ای (مثل کلیدها) نوشته نمی‌شود. اتصال یک سایت به لاگ فقط از خط فرمان root: <span class="ltr"><?= h($howto) ?></span></p>
<?php endif; ?>
<?php endif; ?>

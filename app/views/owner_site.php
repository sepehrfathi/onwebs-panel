<?php
// v1.6 part C: visit analytics of one site of server.json (the same views as the per-domain usage page of an account).
// $m: site.visits, $range, $host, $srv ('' = this server), $srvLabel.
$b = (int)$m['bucket']; $span = ['24h' => 86400, '7d' => 604800, '30d' => 2592000, '365d' => 31536000][$range];
$x = $m['site'];
$extra = '&host=' . rawurlencode($host) . '&srv=' . rawurlencode($srv);
$days = array_map(fn($r) => [strtotime($r[0] . ' 12:00'), $r[1], $r[2], $r[3], $r[4], $r[5], $r[6], $r[7], $r[8]], $m['days']);
$tot = ['pv' => 0, 'uv' => 0, 'req' => 0, 'bytes' => 0, 'bots' => 0, 's4' => 0, 's5' => 0, 'mob' => 0];
foreach ($m['days'] as $r) { $tot['pv'] += $r[1]; $tot['uv'] += $r[2]; $tot['req'] += $r[3]; $tot['bytes'] += $r[4]; $tot['bots'] += $r[5]; $tot['s4'] += $r[6]; $tot['s5'] += $r[7]; $tot['mob'] += $r[8]; }
$mid = strtotime('today');
$hours = array_map(fn($h_, $v_) => [$mid + $h_ * 3600, $v_], array_keys($m['hours'] ?? []), $m['hours'] ?? []);
[$wt, $wc, $wtip] = site_wired_info($m['wired'] ?? null, $m['log'] ?? [], (string)$x['host']);
?>
<div class="row between">
  <div><a class="btn small" href="/sites">← همه‌ی سایت‌ها</a>
    <span class="pill"><?= h($srvLabel) ?></span> <span class="pill <?= h($wc) ?>" title="<?= h($wtip) ?>"><?= h($wt) ?></span>
    <a class="muted small" href="<?= h(site_href($x)) ?>" target="_blank" rel="noopener noreferrer"><bdi dir="ltr"><?= h((string)$x['host']) ?></bdi> ↗</a>
    <?php if (!empty($x['aliases'])): ?><span class="muted small">(همچنین <bdi dir="ltr"><?= h(implode('، ', $x['aliases'])) ?></bdi>)</span><?php endif; ?></div>
  <a class="btn small" href="<?= h('/sites/export?range=' . $range . $extra) ?>">⬇ خروجی CSV</a>
</div>
<?= range_tabs('/sites/view', $range, $extra) ?>
<?php if (!empty($m['traffic_err'])): ?><div class="alert warn">آخرین خواندن لاگ ترافیک خطا داد: <span class="ltr"><?= h((string)$m['traffic_err']) ?></span></div><?php endif; ?>

<div class="stats">
  <div class="stat"><div class="stat-label">بازدید صفحه</div><div class="stat-value"><?= fa(number_format($tot['pv'])) ?></div><div class="muted small">بازدیدکننده‌ی یکتا (جمع روزانه): <?= fa(number_format($tot['uv'])) ?></div></div>
  <div class="stat"><div class="stat-label">ترافیک این بازه</div><div class="stat-value"><?= size_fa($tot['bytes']) ?></div><div class="muted small"><?= fa(number_format($tot['req'])) ?> درخواست</div></div>
  <div class="stat"><div class="stat-label">خطاها</div><div class="stat-value <?= $tot['req'] && $tot['s5'] * 100 / $tot['req'] >= 1 ? 'ov-bad' : '' ?>"><?= $tot['req'] ? fa(number_format($tot['s5'] * 100 / $tot['req'], 2)) . '٪' : '—' ?></div><div class="muted small">۵xx: <?= fa(number_format($tot['s5'])) ?> · ۴xx: <?= fa(number_format($tot['s4'])) ?></div></div>
  <div class="stat"><div class="stat-label">موبایل / ربات‌ها</div><div class="stat-value"><?= $tot['pv'] ? fa(round($tot['mob'] * 100 / $tot['pv'])) . '٪' : '—' ?></div><div class="muted small">درخواست ربات‌ها: <?= fa(number_format($tot['bots'])) ?> · آخرین درخواست: <?= !empty($m['last']) ? h(jdate((int)$m['last'])) : '—' ?></div></div>
</div>

<div class="grid2 charts">
  <div class="card"><h2>بازدید روزانه</h2><?= chart_svg($days, [['col' => 1, 'label' => 'بازدید صفحه', 'cls' => 1], ['col' => 2, 'label' => 'بازدیدکننده‌ی یکتا', 'cls' => 3]], ['kind' => 'count', 'bucket' => 86400, 'type' => 'bar', 'span' => max(7 * 86400, $span)]) ?></div>
  <div class="card"><h2>درخواست‌ها و خطاها</h2><?= chart_svg($m['web'], [['col' => 1, 'label' => 'درخواست', 'cls' => 1, 'area' => true], ['col' => 4, 'label' => '۴xx', 'cls' => 2], ['col' => 5, 'label' => '۵xx', 'cls' => 4]], ['kind' => 'count', 'bucket' => $b, 'span' => $span]) ?></div>
  <div class="card"><h2>پهنای باند</h2><?= chart_svg($m['web'], [['col' => 2, 'label' => 'ترافیک خروجی', 'cls' => 1, 'area' => true]], ['kind' => 'bytes', 'bucket' => $b, 'span' => $span]) ?></div>
  <div class="card"><h2>ساعت‌های شلوغ <span class="muted small">(بازدید صفحه بر اساس ساعت روز، در این بازه)</span></h2><?= chart_svg(array_sum($m['hours'] ?? []) ? $hours : [], [['col' => 1, 'label' => 'بازدید صفحه', 'cls' => 3]], ['kind' => 'count', 'bucket' => 3600, 'type' => 'bar', 'span' => 86400]) ?></div>
</div>

<?php $tops = $m['tops']; require __DIR__ . '/_visit_tops.php'; ?>
<p class="muted small">بازدید صفحه = درخواست موفق صفحه (بدون فایل‌های css/js/تصویر و بدون ربات‌ها). بازدیدکننده‌ی یکتا با ترکیب IP و مرورگر شمرده می‌شود و چیزی از آن ذخیره‌ی دائمی نمی‌شود. در لاگ این سایت‌ها هیچ query string ای نوشته نمی‌شود.</p>

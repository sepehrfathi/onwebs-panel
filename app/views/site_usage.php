<?php require __DIR__ . '/_acct_tabs.php';
$b = (int)$m['bucket']; $span = ['24h' => 86400, '7d' => 604800, '30d' => 2592000, '365d' => 31536000][$range];
$u = $base . '/usage';
$p = $m['plan'];
$days = array_map(fn($r) => [strtotime($r[0] . ' 12:00'), $r[1], $r[2], $r[3], $r[4], $r[5], $r[6], $r[7], $r[8]], $m['days']);
$tot = ['pv' => 0, 'uv' => 0, 'req' => 0, 'bytes' => 0, 'bots' => 0, 's4' => 0, 's5' => 0, 'mob' => 0];
foreach ($m['days'] as $r) { $tot['pv'] += $r[1]; $tot['uv'] += $r[2]; $tot['req'] += $r[3]; $tot['bytes'] += $r[4]; $tot['bots'] += $r[5]; $tot['s4'] += $r[6]; $tot['s5'] += $r[7]; $tot['mob'] += $r[8]; }
$fc = $m['forecast'];
$hostQ = $host !== '' ? '&host=' . rawurlencode($host) : '';
?>
<div class="row between"><?= range_tabs($u, $range, $hostQ) ?>
  <form method="get" action="<?= h($u) ?>" class="row inline"><input type="hidden" name="range" value="<?= h($range) ?>">
    <select name="host" class="short ltr" data-autosubmit><option value="">همه‌ی دامنه‌ها</option><?php if ($host !== '' && !in_array($host, $m['hosts'], true)): ?><option value="<?= h($host) ?>" selected><?= h($host) ?></option><?php endif; ?>
      <?php foreach ($m['hosts'] as $hh): ?><option value="<?= h($hh) ?>" <?= $hh === $host ? 'selected' : '' ?>><?= h($hh) ?></option><?php endforeach; ?></select>
    <button class="btn small">نمایش</button>
    <a class="btn small" href="<?= h($base . '/export?what=' . ($host !== '' ? 'host' : 'account') . '&range=' . $range . $hostQ) ?>">⬇ خروجی CSV<?= $host !== '' ? ' این دامنه' : ' اکانت' ?></a></form>
</div>

<div class="stats">
  <div class="stat"><div class="stat-label">بازدید صفحه</div><div class="stat-value"><?= fa(number_format($tot['pv'])) ?></div><div class="muted small">بازدیدکننده‌ی یکتا (جمع روزانه): <?= fa(number_format($tot['uv'])) ?></div></div>
  <div class="stat"><div class="stat-label">ترافیک این بازه</div><div class="stat-value"><?= size_fa($tot['bytes']) ?></div><div class="muted small">این ماه: <?= size_fa((int)$m['month_bytes']) ?><?php if ($p && $p['traffic_gb']): ?> از <?= fa($p['traffic_gb']) ?> گیگ<?php endif; ?></div></div>
  <div class="stat"><div class="stat-label">دیسک</div><div class="stat-value"><?= size_fa($m['disk_used']) ?><?php if ($m['disk_total']): ?> <span class="muted">از <?= size_fa($m['disk_total']) ?></span><?php endif; ?></div>
    <div class="muted small"><?php if ($fc && isset($fc['days_left'])): ?>با روند فعلی حدود <?= days_fa((int)$fc['days_left']) ?> دیگر پر می‌شود<?php elseif ($fc): ?>رشد محسوسی ندارد<?php else: ?>پیش‌بینی بعد از جمع شدن داده<?php endif; ?></div></div>
  <div class="stat"><div class="stat-label">موبایل / ربات‌ها</div><div class="stat-value"><?= $tot['pv'] ? fa(round($tot['mob'] * 100 / $tot['pv'])) . '٪' : '—' ?></div><div class="muted small">درخواست ربات‌ها: <?= fa(number_format($tot['bots'])) ?></div></div>
</div>
<?php if ($p): ?><p class="muted small">پکیج: <strong><?= h($p['name']) ?></strong> — رم <?= fa($p['ram_mb']) ?> مگ، CPU <?= fa($p['cpu_pct']) ?>٪، دیسک <?= fa($p['disk_gb']) ?> گیگ، <?= fa($p['domains']) ?> دامنه، <?= fa($p['dbs']) ?> دیتابیس، <?= fa($p['mailboxes']) ?> ایمیل</p><?php endif; ?>

<div class="grid2 charts">
  <div class="card"><h2>بازدید روزانه</h2><?= chart_svg($days, [['col' => 1, 'label' => 'بازدید صفحه', 'cls' => 1], ['col' => 2, 'label' => 'بازدیدکننده‌ی یکتا', 'cls' => 3]], ['kind' => 'count', 'bucket' => 86400, 'type' => 'bar', 'span' => max(7 * 86400, $span)]) ?></div>
  <div class="card"><h2>درخواست‌ها و خطاها</h2><?= chart_svg($m['web'], [['col' => 1, 'label' => 'درخواست', 'cls' => 1, 'area' => true], ['col' => 4, 'label' => '۴xx', 'cls' => 2], ['col' => 5, 'label' => '۵xx', 'cls' => 4]], ['kind' => 'count', 'bucket' => $b, 'span' => $span]) ?></div>
  <div class="card"><h2>پهنای باند</h2><?= chart_svg($m['web'], [['col' => 2, 'label' => 'ترافیک خروجی', 'cls' => 1, 'area' => true]], ['kind' => 'bytes', 'bucket' => $b, 'span' => $span]) ?></div>
  <div class="card"><h2>مصرف CPU و رم اکانت</h2>
    <?= chart_svg($m['res'], [['col' => 1, 'label' => 'CPU (٪ یک هسته)', 'cls' => 2, 'area' => true]], ['kind' => 'pct', 'bucket' => $b, 'span' => $span, 'h' => 130]) ?>
    <?= chart_svg($m['res'], [['col' => 2, 'label' => 'رم', 'cls' => 1, 'area' => true]], ['kind' => 'bytes', 'bucket' => $b, 'span' => $span, 'h' => 130, 'max' => $p ? $p['ram_mb'] * 1048576 : null]) ?></div>
</div>

<?php if (!$host && count($m['per']) > 1): ?>
<div class="card"><h2>به تفکیک دامنه</h2><div class="table-wrap"><table>
  <thead><tr><th>دامنه</th><th>بازدید صفحه</th><th>بازدیدکننده</th><th>درخواست</th><th>ترافیک</th><th>۵xx</th></tr></thead>
  <tbody><?php foreach ($m['per'] as $r): ?><tr><td><a class="ltr" href="<?= h($u . '?range=' . $range . '&host=' . rawurlencode($r[0])) ?>"><?= h($r[0]) ?></a></td>
    <td><?= fa(number_format((int)$r[1])) ?></td><td><?= fa(number_format((int)$r[2])) ?></td><td><?= fa(number_format((int)$r[3])) ?></td><td><?= size_fa((int)$r[4]) ?></td><td><?= fa((int)$r[5]) ?></td></tr><?php endforeach; ?></tbody>
</table></div></div>
<?php endif; ?>

<div class="grid2">
  <?php foreach (['p' => 'صفحه‌های پربازدید', 'r' => 'از کجا آمده‌اند (ارجاع‌دهنده)', 'b' => 'مرورگرها', 'e' => 'صفحه‌های پیدانشده (۴۰۴)'] as $k => $title): $list = $m['tops'][$k] ?? []; ?>
  <div class="card"><h2><?= $title ?></h2>
    <?php if (!$list): ?><p class="muted">هنوز داده‌ای نیست.</p><?php else: ?><ul class="toplist">
      <?php foreach ($list as [$key, $n]): ?><li><span class="<?= $k === 'b' ? '' : 'ltr' ?>"><?= h($key) ?></span><span><?= fa(number_format((int)$n)) ?></span></li><?php endforeach; ?></ul><?php endif; ?>
  </div>
  <?php endforeach; ?>
</div>
<p class="muted small">بازدید صفحه = درخواست موفق صفحه (بدون فایل‌های css/js/تصویر و بدون ربات‌ها). بازدیدکننده‌ی یکتا با ترکیب IP و مرورگر شمرده می‌شود و چیزی از آن ذخیره‌ی دائمی نمی‌شود.</p>

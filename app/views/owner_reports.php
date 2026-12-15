<?php
$sys = $m['sys']; $b = (int)$m['bucket']; $span = ['24h' => 86400, '7d' => 604800, '30d' => 2592000, '365d' => 31536000][$range];
$memTotal = 0; foreach ($sys as $r) $memTotal = max($memTotal, (int)$r[4]);
$diskTotal = 0; foreach ($sys as $r) $diskTotal = max($diskTotal, (int)$r[7]);
$cpuMax = []; foreach ($m['cpu_max'] as $r) $cpuMax[$r[0]] = $r[1];
$cpuRows = array_map(fn($r) => [$r[0], $r[1], $cpuMax[$r[0]] ?? null], $sys);
?>
<?php $mx = $mx ?? null; $S = ['pv' => 0, 'uv' => 0, 'req' => 0, 'bytes' => 0, 's5' => 0];
foreach ($m['sites'] as $s) foreach ($S as $k => $_) $S[$k] += (int)($s[$k] ?? 0);
$rngFa = ['24h' => '۲۴ ساعت', '7d' => '۷ روز', '30d' => '۳۰ روز', '365d' => 'یک سال'][$range] ?? $range;
$hosting = hosting_on() && cur_server() === '';   // v1.6: a server without hosting (or a remote server) has no accounts or sites here
$fc = $m['forecast'];
$labels = $m['labels'] ?? [];   // v1.6: names from server.json (containers come as ct:<name>)
$srvBack = '/reports';
?>
<?php require __DIR__ . '/_srv_switch.php'; ?>
<?php if ($hosting): ?>
<section class="hero">
  <div class="hero-top"><div><div class="hero-kicker">گزارش کلی سرور · <?= $rngFa ?></div><h2>مصرف و ترافیک همه‌ی سایت‌ها</h2>
    <p>جمع ترافیک، بازدید و خطاهای همه‌ی دامنه‌ها؛ برای هر اکانت و هر دامنه هم جدا خروجی بگیرید.</p></div>
    <div class="row inline"><a class="btn small light" href="/export?what=summary&amp;range=<?= h($range) ?>">⬇ خروجی کل (CSV)</a><a class="btn small light" href="/export?what=sites&amp;range=<?= h($range) ?>">⬇ سایت‌ها</a><a class="btn small light" href="/export?what=services&amp;range=<?= h($range) ?>">⬇ سرویس‌ها</a><a class="btn small light" href="/export?what=sys&amp;range=<?= h($range) ?>">⬇ سری زمانی سرور</a></div></div>
  <div class="hero-kpis">
    <div class="kpi"><span>ترافیک مصرفی</span><b><?= size_fa($S['bytes']) ?></b><small>خروجی همه‌ی سایت‌ها</small></div>
    <div class="kpi"><span>بازدید صفحه</span><b><?= fa(number_format($S['pv'])) ?></b><small><?= fa(number_format($S['uv'])) ?> بازدیدکننده</small></div>
    <div class="kpi"><span>درخواست‌ها</span><b><?= fa(number_format($S['req'])) ?></b><small>با ربات‌ها و فایل‌ها</small></div>
    <div class="kpi"><span>خطای سرور (۵xx)</span><b><?= fa(number_format($S['s5'])) ?></b><small><?= $S['req'] ? fa(number_format($S['s5'] / $S['req'] * 100, 2)) . '٪ درخواست‌ها' : '—' ?></small></div>
  </div>
</section>
<?php else: ?>
<section class="hero">
  <div class="hero-top"><div><div class="hero-kicker">گزارش کلی سرور · <?= $rngFa ?></div><h2>مصرف سرور و سرویس‌ها</h2>
    <p>پردازنده، رم، دیسک، شبکه و مصرف هر سرویس؛ هر دقیقه اندازه‌گیری می‌شود.</p></div>
    <div class="row inline"><a class="btn small light" href="/export?what=services&amp;range=<?= h($range) ?>">⬇ سرویس‌ها (CSV)</a><a class="btn small light" href="/export?what=sys&amp;range=<?= h($range) ?>">⬇ سری زمانی سرور</a></div></div>
  <div class="hero-kpis">
    <div class="kpi"><span>پردازنده (۹۵٪ زمان)</span><b><?= fmt_val($fc['cpu']['p95'] ?? null, 'pct') ?></b><small>میانگین <?= fmt_val($fc['cpu']['avg'] ?? null, 'pct') ?> · <?= fa((int)$m['cpus']) ?> هسته</small></div>
    <div class="kpi"><span>رم (۹۵٪ زمان)</span><b><?= fmt_val($fc['mem']['p95'] ?? null, 'bytes') ?></b><small>از <?= size_fa((int)($fc['mem']['total'] ?? 0)) ?></small></div>
    <div class="kpi"><span>دیسک</span><b><?= !empty($fc['disk']) ? fa(pct((int)$fc['disk']['used'], (int)$fc['disk']['total'])) . '٪' : '—' ?></b><small><?= !empty($fc['disk']) ? size_fa((int)$fc['disk']['used']) . ' از ' . size_fa((int)$fc['disk']['total']) : '' ?></small></div>
    <div class="kpi"><span>سرویس‌ها</span><b><?= fa(count($m['units'])) ?></b><small>با مصرف CPU و رم جدا</small></div>
  </div>
</section>
<?php endif; ?>
<div class="row between"><?= range_tabs('/reports', $range) ?><span class="muted small">هر دقیقه اندازه‌گیری می‌شود · نشانگر را روی نمودار نگه دارید تا عدد دقیق را ببینید</span></div>

<div class="card">
  <h2>آیا سرور کافی است؟ — پیش‌بینی و ظرفیت</h2>
  <ul class="verdict"><?php foreach ($verdict as [$lvl, $txt]): ?><li class="<?= h($lvl) ?>"><?= h($txt) ?></li><?php endforeach; ?>
  <?php if (!$verdict): ?><li class="warn">هنوز داده‌ای برای ارزیابی نیست.</li><?php endif; ?></ul>
</div>

<div class="grid2 charts">
  <div class="card"><h2>پردازنده</h2><?= chart_svg($cpuRows, [['col' => 1, 'label' => 'میانگین', 'cls' => 1, 'area' => true], ['col' => 2, 'label' => 'بیشینه', 'cls' => 2]], ['kind' => 'pct', 'max' => 100, 'bucket' => $b, 'span' => $span]) ?></div>
  <div class="card"><h2>حافظه (رم)</h2><?= chart_svg($sys, [['col' => 3, 'label' => 'مصرف رم', 'cls' => 1, 'area' => true], ['col' => 5, 'label' => 'سواپ', 'cls' => 4]], ['kind' => 'bytes', 'max' => $memTotal ?: null, 'bucket' => $b, 'span' => $span]) ?></div>
  <div class="card"><h2>شبکه</h2><?= chart_svg($sys, [['col' => 9, 'label' => 'ارسال', 'cls' => 1, 'area' => true], ['col' => 8, 'label' => 'دریافت', 'cls' => 3]], ['kind' => 'rate', 'bucket' => $b, 'span' => $span]) ?></div>
  <?php if ($hosting): ?><div class="card"><h2>بازدید همه‌ی سایت‌ها</h2><?= chart_svg($m['web'], [['col' => 3, 'label' => 'بازدید صفحه', 'cls' => 1, 'area' => true], ['col' => 1, 'label' => 'درخواست‌ها', 'cls' => 2], ['col' => 4, 'label' => 'خطای ۵xx', 'cls' => 4]], ['kind' => 'count', 'bucket' => $b, 'span' => $span]) ?></div><?php endif; ?>
  <div class="card"><h2>فضای دیسک</h2><?= chart_svg($sys, [['col' => 6, 'label' => 'فضای مصرفی', 'cls' => 1, 'area' => true]], ['kind' => 'bytes', 'max' => $diskTotal ?: null, 'bucket' => $b, 'span' => $span]) ?></div>
  <div class="card"><h2>خواندن و نوشتن دیسک</h2><?= chart_svg($sys, [['col' => 10, 'label' => 'خواندن', 'cls' => 3, 'area' => true], ['col' => 11, 'label' => 'نوشتن', 'cls' => 2]], ['kind' => 'rate', 'bucket' => $b, 'span' => $span]) ?></div>
  <div class="card"><h2>بار سیستم (load)</h2><?= chart_svg($sys, [['col' => 2, 'label' => 'load ۱ دقیقه', 'cls' => 1, 'area' => true]], ['kind' => 'load', 'bucket' => $b, 'span' => $span]) ?>
    <p class="muted small">تا عدد <?= fa((int)$m['cpus']) ?> (تعداد هسته‌ها) عادی است.</p></div>
</div>

<?php if ($hosting): ?>
<div class="card">
  <h2>مصرف هر اکانت</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>اکانت</th><th>پکیج</th><th>CPU الان / میانگین</th><th>رم الان / میانگین</th><th>روند رم</th><th>دیسک</th><th>بازدید</th><th>ترافیک</th><th></th></tr></thead>
    <tbody><?php foreach ($accounts as $u => $a): $x = $m['accts'][$u] ?? []; ?>
      <tr><td><a href="/account/<?= h($u) ?>"><strong><?= h($a['label'] ?? $u) ?></strong></a><div class="muted small ltr"><?= h($u) ?></div></td>
        <td><?= !empty($a['plan_info']) ? h($a['plan_info']['name']) : '<span class="muted">—</span>' ?></td>
        <td><?= fmt_val($x['cpu'] ?? null, 'pct') ?> <span class="muted">/ <?= fmt_val($x['cpu_avg'] ?? null, 'pct') ?></span></td>
        <td><?= fmt_val($x['mem'] ?? null, 'bytes') ?> <span class="muted">/ <?= fmt_val($x['mem_avg'] ?? null, 'bytes') ?></span></td>
        <td class="spark-cell"><?= row_spark($mx['acct_mem'][$u] ?? null, 3, null, 'mini', 'رم اکانت') ?></td>
        <td><?= fmt_val($x['disk'] ?? ($a['disk_used'] ?? null), 'bytes') ?><?php if (!empty($a['disk_total'])): ?> <span class="muted">از <?= size_fa($a['disk_total']) ?></span><?php endif; ?></td>
        <td><?= fmt_val($x['pv'] ?? 0, 'count') ?></td>
        <td><?= fmt_val($x['bytes'] ?? 0, 'bytes') ?></td>
        <td class="acts"><a class="btn small" href="/account/<?= h($u) ?>/usage?range=<?= h($range) ?>">جزئیات</a><a class="btn small" href="/account/<?= h($u) ?>/export?what=account&amp;range=<?= h($range) ?>" title="خروجی CSV این اکانت">⬇</a></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <p class="muted small">CPU به درصد یک هسته است (۱۰۰٪ = یک هسته‌ی کامل). مصرف رم مجموع پروسه‌های همان کاربر است (PHP و Node).</p>
</div>

<?php endif; ?>

<div class="grid2">
  <?php if ($hosting): ?>
  <div class="card">
    <h2>سایت‌ها بر اساس بازدید</h2>
    <?php $maxpv = max(1, ...array_map(fn($s) => (int)$s['pv'], $m['sites'] ?: [['pv' => 1]])); ?>
    <div class="table-wrap"><table>
      <thead><tr><th>دامنه</th><th class="bar-cell">بازدید صفحه</th><th>روند</th><th>بازدیدکننده</th><th>ترافیک</th><th>۵xx</th></tr></thead>
      <tbody><?php foreach (array_slice($m['sites'], 0, 30) as $s): ?>
        <tr><td><a class="ltr" href="/account/<?= h($s['acct']) ?>/usage?range=<?= h($range) ?>&amp;host=<?= h(rawurlencode($s['host'])) ?>"><?= h($s['host']) ?></a></td>
          <td class="bar-cell"><?= fa(number_format((int)$s['pv'])) ?><div class="hbar"><span class="w<?= (int)round($s['pv'] * 20 / $maxpv) * 5 ?>"></span></div></td>
          <td class="spark-cell"><?= row_spark($mx['hosts'][$s['host']] ?? null, 1, null, 'mini') ?></td>
          <td><?= fa(number_format((int)$s['uv'])) ?></td><td><?= size_fa((int)$s['bytes']) ?></td>
          <td><?= (int)$s['s5'] ? '<span class="badge bad">' . fa((int)$s['s5']) . '</span>' : '—' ?></td></tr>
      <?php endforeach; ?>
      <?php if (!$m['sites']): ?><tr><td colspan="6" class="muted">هنوز بازدیدی ثبت نشده.</td></tr><?php endif; ?></tbody>
    </table></div>
  </div>
  <?php endif; ?>
  <div class="card">
    <h2>سرویس‌ها</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>سرویس</th><th>CPU</th><th>رم الان</th><th>روند رم</th><th>بیشینه‌ی رم</th></tr></thead>
      <tbody><?php foreach ($m['units'] as $s): ?>
        <tr><?php if (isset($labels[$s['unit']])): ?><td><?= h($labels[$s['unit']]) ?><div class="muted small ltr"><?= h($s['unit']) ?></div></td>
          <?php elseif ($labels && str_starts_with($s['unit'], 'ct:')): ?><td>کانتینر <span class="ltr"><?= h(substr($s['unit'], 3)) ?></span></td>
          <?php else: ?><td class="ltr small"><?= h($s['unit']) ?></td><?php endif; ?><td><?= fmt_val($s['cpu_avg'] ?? $s['cpu'], 'pct') ?></td>
          <td><?= fmt_val($s['mem'], 'bytes') ?></td><td class="spark-cell"><?= row_spark($mx['unit_mem'][$s['unit']] ?? null, 2, null, 'mini') ?></td><td><?= fmt_val($s['mem_max'] ?? null, 'bytes') ?></td></tr>
      <?php endforeach; ?></tbody>
    </table></div>
  </div>
</div>
<?php if (!empty($fc['disks'])): ?>
<div class="card">
  <h2>دیسک‌ها: فضا و تعداد فایل (inode)</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>مسیر</th><th class="bar-cell">فضا</th><th>پر شدن فضا</th><th class="bar-cell">inode</th><th>تمام شدن inode</th></tr></thead>
    <tbody><?php foreach ($fc['disks'] as $k): ?>
      <tr><td class="ltr"><?= h($k['path']) ?></td>
      <?php if (empty($k['mounted'])): ?><td colspan="4"><span class="badge bad">وصل نیست</span></td>
      <?php else: $bp = pct($k['used'], $k['total']); $ip = pct($k['fused'], $k['files']); $bf = $k['bytes_fc'] ?? null; $if = $k['inodes_fc'] ?? null; ?>
        <td class="bar-cell"><?= size_fa($k['used']) ?> از <?= size_fa($k['total']) ?> · <?= fa($bp) ?>٪<div class="hbar"><span class="w<?= (int)round($bp / 5) * 5 ?>"></span></div></td>
        <td class="small"><?= isset($bf['days_left']) ? 'حدود ' . days_fa((int)$bf['days_left']) . '<div class="muted small">روزانه ' . size_fa((int)$bf['per_day']) . '</div>' : ($bf ? 'رشد محسوسی ندارد' : '<span class="muted">داده کم است</span>') ?></td>
        <td class="bar-cell"><?= fa(number_format((int)$k['fused'])) ?> از <?= fa(number_format((int)$k['files'])) ?> · <?= fa($ip) ?>٪<div class="hbar"><span class="w<?= (int)round($ip / 5) * 5 ?>"></span></div></td>
        <td class="small"><?= isset($if['days_left']) ? 'حدود ' . days_fa((int)$if['days_left']) . '<div class="muted small">روزانه ' . fa(number_format((int)$if['per_day'])) . ' فایل</div>' : ($if ? 'رشد محسوسی ندارد' : '<span class="muted">داده کم است</span>') ?></td>
      <?php endif; ?></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <p class="muted small">فقط اندازه‌ی کل پارتیشن خوانده می‌شود (statvfs)، هر دقیقه؛ پوشه‌ها هرگز پیمایش نمی‌شوند.</p>
</div>
<?php endif; ?>
<?php if (!empty($m['traffic_err'])): ?><p class="muted small ltr">traffic parser: <?= h((string)$m['traffic_err']) ?></p><?php endif; ?>

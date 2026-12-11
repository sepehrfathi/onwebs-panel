<?php $memUsed = $health['mem_total'] - $health['mem_avail']; $diskUsed = $health['disk_total'] - $health['disk_free']; ?>
<div class="stats">
  <div class="stat"><div class="stat-label">بار پردازنده</div><div class="stat-value"><?= fa(number_format($health['load'][0], 2)) ?> <span class="muted">/ <?= fa($health['cpus']) ?> هسته</span></div>
    <meter min="0" max="<?= (int)$health['cpus'] ?>" high="<?= $health['cpus'] * 0.8 ?>" value="<?= $health['load'][0] ?>"></meter></div>
  <div class="stat"><div class="stat-label">حافظه</div><div class="stat-value"><?= size_fa($memUsed) ?> <span class="muted">از <?= size_fa($health['mem_total']) ?></span></div>
    <meter min="0" max="100" low="70" high="90" optimum="10" value="<?= pct($memUsed, $health['mem_total']) ?>"></meter></div>
  <div class="stat"><div class="stat-label">دیسک سرور</div><div class="stat-value"><?= size_fa($diskUsed) ?> <span class="muted">از <?= size_fa($health['disk_total']) ?></span></div>
    <meter min="0" max="100" low="70" high="85" optimum="10" value="<?= pct($diskUsed, $health['disk_total']) ?>"></meter></div>
  <div class="stat"><div class="stat-label">روشن از</div><div class="stat-value"><?= fa(intdiv($health['uptime'], 86400)) ?> روز</div><div class="muted small ltr"><?= h($health['hostname'] . ' · ' . $health['kernel']) ?></div></div>
</div>

<?php if ($spark): $s = $spark['sys']; $td = $spark['today']; $down = array_filter($health['units'], fn($x) => $x['state'] !== 'active'); ?>
<?php if ($down): ?><div class="alert error">سرویس‌های از کار افتاده: <span class="ltr"><?= h(implode('، ', array_column($down, 'unit'))) ?></span></div><?php endif; ?>
<?php if (pct($diskUsed, $health['disk_total']) > 85): ?><div class="alert error">دیسک سرور بیش از ۸۵٪ پر است.</div><?php endif; ?>
<div class="card">
  <div class="row between"><h2>۲۴ ساعت اخیر</h2><a class="btn small" href="/reports">گزارش کامل و پیش‌بینی ←</a></div>
  <div class="stats">
    <div class="stat"><div class="stat-label">CPU</div><?= spark_svg(array_column($s, 1), 1, 100) ?></div>
    <div class="stat"><div class="stat-label">رم</div><?= spark_svg(array_column($s, 2), 3, (float)$health['mem_total']) ?></div>
    <div class="stat"><div class="stat-label">ترافیک خروجی</div><?= spark_svg(array_column($s, 5), 2) ?></div>
    <div class="stat"><div class="stat-label">بازدید امروز</div><div class="stat-value"><?= fa(number_format((int)($td[0] ?? 0))) ?> <span class="muted small"><?= fa(number_format((int)($td[1] ?? 0))) ?> نفر</span></div><?= spark_svg(array_column($spark['web'], 1), 1) ?></div>
  </div>
</div>
<?php endif; ?>
<div class="card">
  <div class="row between"><h2>اکانت‌ها و سایت‌ها</h2><a class="btn primary" href="/accounts/new">+ اکانت جدید</a></div>
  <div class="table-wrap"><table>
    <thead><tr><th>اکانت</th><th>دامنه‌ها</th><th>دیسک</th><th>وضعیت</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($accounts as $u => $a): ?>
      <tr>
        <td><a href="/account/<?= h($u) ?>"><strong><?= h($a['label'] ?? $u) ?></strong></a><div class="muted small ltr"><?= h($u) ?></div></td>
        <td class="ltr small"><?php $names = array_column($a['domains'], 'name'); echo h(implode('، ', array_slice($names, 0, 4))); if (count($names) > 4) echo ' +' . (count($names) - 4); ?></td>
        <td class="disk-cell"><?php if ($a['disk_total']): ?><?= size_fa($a['disk_used']) ?> / <?= size_fa($a['disk_total']) ?>
            <meter min="0" max="100" low="70" high="90" optimum="10" value="<?= pct($a['disk_used'], $a['disk_total']) ?>"></meter>
          <?php else: ?><?= size_fa($a['disk_used']) ?> <span class="muted small">(بدون سقف)</span><?php endif; ?></td>
        <td><?= !empty($a['suspended']) ? '<span class="badge bad">تعلیق</span>' : '<span class="badge good">فعال</span>' ?><?= !empty($a['system']) ? ' <span class="badge">سیستمی</span>' : '' ?></td>
        <td><a class="btn small" href="/account/<?= h($u) ?>">مدیریت</a></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</div>

<div class="card">
  <h2>سلامت سرویس‌ها</h2>
  <div class="svc-grid">
  <?php foreach ($health['units'] as $s): $ok = $s['state'] === 'active'; ?>
    <form method="post" action="/svc" class="svc <?= $ok ? 'up' : 'down' ?>"><?= csrf_field() ?><input type="hidden" name="unit" value="<?= h($s['unit']) ?>">
      <span class="dot"></span><span class="ltr"><?= h($s['unit']) ?></span><span class="muted small"><?= $ok ? 'فعال' : h($s['state']) ?></span>
      <button class="linkish small" data-confirm="سرویس <?= h($s['unit']) ?> دوباره راه‌اندازی شود؟">↻</button></form>
  <?php endforeach; ?>
  </div>
</div>

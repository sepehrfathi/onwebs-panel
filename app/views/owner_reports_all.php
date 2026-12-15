<?php
// v1.6 part C: reports with "همه" chosen: totals per server, every service and every site of every server (with a server column).
$srvBack = '/reports'; require __DIR__ . '/_srv_switch.php';
$T = ov_totals($servers);
$units = []; $sites = [];
foreach ($servers as $s) {
    if (!$s['ok']) continue;
    foreach ($s['data']['units'] ?? [] as $u) $units[] = ['srv' => $s] + $u;   // srv first: a row's own 'srv' never wins
    foreach ($s['data']['sites'] ?? [] as $x) $sites[] = ['srv' => $s] + $x;
}
$rank = fn($u) => ['bad' => 0, 'warn' => 1, 'good' => 2][unit_state_info($u)[1]] ?? 1;
usort($units, fn($a, $b) => [$rank($a), $a['srv']['idx'], (string)$a['label']] <=> [$rank($b), $b['srv']['idx'], (string)$b['label']]);
usort($sites, fn($a, $b) => [(int)$b['d7']['pv'], (string)$a['host']] <=> [(int)$a['d7']['pv'], (string)$b['host']]);
?>
<div class="card"><h2>جمع هر سرور</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>سرور</th><th>وضعیت</th><th>CPU</th><th>رم</th><th>پرترین دیسک</th><th>سرویس‌ها</th><th>کانتینرها</th><th>شبکه‌ی امروز</th><th>شبکه‌ی این ماه</th><th>بازدید امروز</th><th>بازدید ۷ روز</th><th>ترافیک سایت‌ها ۷ روز</th></tr></thead>
    <tbody>
    <?php foreach ($servers as $s): ?>
      <tr><td><i class="legend-dot k<?= $s['idx'] % 9 + 1 ?>"></i><strong><?= h($s['label']) ?></strong></td>
      <?php if (!$s['ok']): ?><td colspan="11"><span class="pill bad">در دسترس نیست</span> <span class="small"><?= h($s['error_fa']) ?></span></td></tr><?php continue; endif; $d = $s['data']; ?>
        <td><span class="pill <?= $s['bad'] ? 'bad' : 'good' ?>"><?= $s['bad'] ? 'مشکل دارد' : 'سالم' ?></span></td>
        <td><?= $d['cpu'] !== null ? fmt_val((float)$d['cpu'], 'pct') : '—' ?></td>
        <td><?= fa(pct($s['mem_used'], (int)$d['mem_total'])) ?>٪ <span class="muted small"><?= size_fa((int)$d['mem_total']) ?></span></td>
        <td class="<?= $s['disk_max'] >= 90 ? 'ov-bad' : '' ?>"><?= fa($s['disk_max']) ?>٪</td>
        <td><?= fa($s['svc_ok']) ?> / <?= fa($s['svc_n']) ?></td>
        <td><?= $d['containers'] !== null ? fa((int)$d['containers']['running']) . ' / ' . fa((int)$d['containers']['total']) : '—' ?></td>
        <td><?= size_fa(array_sum($s['net_today'])) ?></td><td><?= size_fa(array_sum($s['net_month'])) ?></td>
        <td><?= fa(number_format($s['visits']['pv'])) ?></td><td><?= fa(number_format($s['visits']['pv7'])) ?></td><td><?= size_fa($s['visits']['bytes7']) ?></td></tr>
    <?php endforeach; ?>
      <tr class="total"><td><strong>جمع</strong></td><td><?= fa($T['up']) ?> / <?= fa($T['n']) ?> در دسترس</td><td colspan="3"></td><td><?= $T['bad'] ? fa($T['bad']) . ' خراب' : 'همه فعال' ?></td><td></td>
        <td><?= size_fa($T['net_today']) ?></td><td><?= size_fa($T['net_month']) ?></td><td><?= fa(number_format($T['pv'])) ?></td><td><?= fa(number_format($T['pv7'])) ?></td><td></td></tr>
    </tbody>
  </table></div>
</div>

<?php require __DIR__ . '/_ov_charts.php'; ?>

<div class="card"><h2>سرویس‌های همه‌ی سرورها <span class="muted small">(<?= fa(count($units)) ?>؛ خراب‌ها اول)</span></h2>
  <div class="table-wrap"><table class="srv-table">
    <thead><tr><th>سرور</th><th>سرویس</th><th>گروه</th><th>وضعیت</th><th>CPU</th><th>رم</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($units as $u): [$st, $cls] = unit_state_info($u); ?>
      <tr><td><i class="legend-dot k<?= $u['srv']['idx'] % 9 + 1 ?>"></i><?= h($u['srv']['label']) ?></td>
        <td><strong><?= h((string)$u['label']) ?></strong><div class="muted small ltr"><?= h((string)$u['unit']) ?></div></td>
        <td class="small"><?= h((string)($u['group'] ?? '')) ?></td>
        <td><span class="sdot <?= h($cls) ?>"></span><?= h($st) ?></td>
        <td><?= $u['cpu'] !== null ? fmt_val((float)$u['cpu'], 'pct') : '—' ?></td>
        <td><?= $u['mem'] !== null ? size_fa((int)$u['mem']) : '—' ?></td>
        <td><?= srv_go($u['srv']['key'], '/server', 'باز کردن', 'u-' . $u['unit']) ?></td></tr>
    <?php endforeach; ?>
    <?php if (!$units): ?><tr><td colspan="7" class="muted">هیچ سرویسی خوانده نشد.</td></tr><?php endif; ?>
    </tbody>
  </table></div>
</div>

<div class="card"><h2>سایت‌های همه‌ی سرورها <span class="muted small">(بخش sites در server.json هر سرور؛ مرتب بر اساس بازدید ۷ روز)</span></h2>
  <?php if (!$sites): ?><p class="muted">هیچ سروری سایتی در server.json تعریف نکرده است (README، بخش «سایت‌ها»).</p><?php else: ?>
  <?php require __DIR__ . '/_sites_table.php'; ?>
  <?php endif; ?>
</div>

<?php
// v1.6 part C: server page with "همه" chosen: services, disks and containers of every server, read only.
// Restart/stop, logs and container actions stay on each server's own page (one click away: "باز کردن").
$srvBack = '/server'; require __DIR__ . '/_srv_switch.php';
?>
<?php foreach ($servers as $s): ?>
<div class="card">
  <div class="row between"><h2><i class="legend-dot k<?= $s['idx'] % 9 + 1 ?>"></i><?= h($s['label']) ?><?php if ($s['ok']): ?> <span class="muted small ltr"><?= h((string)$s['data']['hostname']) ?></span><?php endif; ?></h2>
    <?= srv_go($s['key'], '/server', 'صفحه‌ی این سرور (کارها و لاگ‌ها)') ?></div>
  <?php if (!$s['ok']): ?><div class="alert error">در دسترس نیست: <?= h($s['error_fa']) ?></div></div><?php continue; endif; $d = $s['data']; ?>
  <?php if (!empty($d['error'])): ?><div class="alert warn">server.json این سرور: <?= h(tr_error((string)$d['error'])) ?></div><?php endif; ?>
  <p class="small"><?= fa($s['svc_ok']) ?> از <?= fa($s['svc_n']) ?> سرویس فعال
    <?php if ($d['containers'] !== null): ?> · کانتینرها: <?= fa((int)$d['containers']['running']) ?> از <?= fa((int)$d['containers']['total']) ?> روشن<?php endif; ?>
    <?php foreach ($d['disks'] as $k): if (empty($k['mounted'])) { echo ' · <span class="ov-bad">دیسک <bdi dir="ltr">' . h((string)$k['path']) . '</bdi> وصل نیست</span>'; continue; } $fi = inode_free_pct($k); ?>
      · دیسک <bdi dir="ltr"><?= h((string)$k['path']) ?></bdi>: <?= fa(pct((int)$k['used'], (int)$k['total'])) ?>٪ (<?= size_fa((int)$k['avail']) ?> آزاد<?php if ($fi !== null): ?>، inode <span class="<?= $fi < 10 ? 'ov-bad' : '' ?>"><?= fa(number_format($fi, 0)) ?>٪ آزاد</span><?php endif; ?>)
    <?php endforeach; ?></p>
  <div class="table-wrap"><table class="srv-table">
    <thead><tr><th>سرویس</th><th>گروه</th><th>وضعیت</th><th>CPU</th><th>رم</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($d['units'] as $u): [$st, $cls] = unit_state_info($u); ?>
      <tr><td><strong><?= h((string)$u['label']) ?></strong><div class="muted small ltr"><?= h((string)$u['unit']) ?></div></td>
        <td class="small"><?= h((string)($u['group'] ?? '')) ?></td>
        <td><span class="sdot <?= h($cls) ?>"></span><?= h($st) ?></td>
        <td><?= $u['cpu'] !== null ? fmt_val((float)$u['cpu'], 'pct') : '—' ?></td>
        <td><?= $u['mem'] !== null ? size_fa((int)$u['mem']) : '—' ?></td>
        <td><?= srv_go($s['key'], '/server', 'باز کردن', 'u-' . $u['unit']) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</div>
<?php endforeach; ?>

<?php
// v1.6 part C: sites of several servers in one table (server column, visits, traffic, 5xx share, 24h sparkline).
// Needs $sites: site rows of site.list/srv.overview, each with 'srv' (an overall() server: key, label, idx).
$siteLink = sites_enabled();   // the /sites pages need "sites" in this server's own server.json
?>
  <div class="table-wrap"><table>
    <thead><tr><th>سرور</th><th>سایت</th><th>امروز</th><th>بازدیدکننده‌ی امروز</th><th>۷ روز</th><th>۳۰ روز</th><th>ترافیک ۷ روز</th><th>خطای ۵xx (۷ روز)</th><th>۲۴ ساعت</th></tr></thead>
    <tbody>
    <?php foreach ($sites as $x): $w = $x['d7']; ?>
      <tr><td><i class="legend-dot k<?= $x['srv']['idx'] % 9 + 1 ?>"></i><?= h($x['srv']['label']) ?></td>
        <td><?php if ($siteLink): ?><a href="<?= h('/sites/view?host=' . rawurlencode((string)$x['host']) . '&srv=' . rawurlencode($x['srv']['key'])) ?>"><strong><?= h((string)$x['label']) ?></strong></a><?php else: ?><strong><?= h((string)$x['label']) ?></strong><?php endif; ?><div class="muted small ltr"><?= h((string)$x['host']) ?></div></td>
        <td><?= fa(number_format((int)$x['today']['pv'])) ?></td><td><?= fa(number_format((int)$x['today']['uv'])) ?></td>
        <td><?= fa(number_format((int)$w['pv'])) ?></td><td><?= fa(number_format((int)$x['d30']['pv'])) ?></td><td><?= size_fa((int)$w['bytes']) ?></td>
        <td class="<?= $w['req'] && $w['s5'] * 100 / $w['req'] >= 1 ? 'ov-bad' : '' ?>"><?= $w['req'] ? fa(number_format($w['s5'] * 100 / $w['req'], 1)) . '٪' : '—' ?></td>
        <td class="spark-cell"><?= row_spark($x['spark'] ?? [], $x['srv']['idx'] % 9 + 1, null, 'mini', 'بازدید صفحه در ۲۴ ساعت') ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>

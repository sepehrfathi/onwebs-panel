<?php $memUsed = $health['mem_total'] - $health['mem_avail']; $diskUsed = $health['disk_total'] - $health['disk_free'];
$mx = $mx ?? null; $td = $spark['today'] ?? null;
$dayBytes = 0; $dayReq = 0; foreach (($mx['host_tot'] ?? []) as $h_ => $x_) { if (str_contains((string)$h_, '/')) continue; $dayReq += $x_[1]; $dayBytes += $x_[2]; }   // sub-service rows are already inside their domain
$downN = count(array_filter($health['units'], fn($x) => $x['state'] !== 'active'));
$hosting = hosting_on() && cur_server() === '';   // v1.6: without hosting (or for a remote server) the dashboard is about the server only
$local = cur_server() === '';
$cpus = (int)$health['cpus']; $load1 = (float)($health['load'][0] ?? 0);   // numbers only (they may come from another server)
$srvBack = '/'; require __DIR__ . '/_srv_switch.php'; ?>
<section class="hero">
  <div class="hero-top"><div><div class="hero-kicker">سلام · <?= h(jdate(time(), false)) ?></div><h2><?= $hosting ? 'وضعیت سرور و همه‌ی سایت‌ها در یک نگاه' : 'وضعیت سرور در یک نگاه' ?></h2>
    <p><?= $hosting ? fa(count($accounts)) . ' اکانت، ' . fa(array_sum(array_map(fn($a) => count($a['domains']), $accounts))) . ' دامنه و سرویس' : '<span class="ltr">' . h($health['hostname']) . '</span> · ' . fa(count($health['units'])) . ' سرویس' ?> · <?= $downN ? '<strong>' . fa($downN) . ' سرویس از کار افتاده</strong>' : 'همه‌ی سرویس‌ها فعال‌اند' ?></p></div>
    <div class="row inline"><?php if ($hosting): ?><a class="btn small light" href="/urls">URL Manager</a><?php endif; ?><a class="btn small light" href="/reports">گزارش کامل</a></div></div>
  <div class="hero-kpis">
    <?php if ($hosting): ?>
    <div class="kpi"><span>بازدید ۲۴ ساعت</span><b><?= fa(number_format(array_sum(array_map(fn($v) => array_sum($v), array_filter($mx['hosts'] ?? [], fn($h_) => !str_contains((string)$h_, '/'), ARRAY_FILTER_USE_KEY))))) ?></b><small>امروز <?= fa(number_format((int)($td[1] ?? 0))) ?> بازدیدکننده</small></div>
    <div class="kpi"><span>ترافیک ۲۴ ساعت</span><b><?= size_fa((int)$dayBytes) ?></b><small><?= fa(number_format($dayReq)) ?> درخواست</small></div>
    <?php else: ?>
    <div class="kpi"><span>بار پردازنده</span><b><?= fa(number_format($load1, 2)) ?></b><small>از <?= fa($cpus) ?> هسته</small></div>
    <div class="kpi"><span>شبکه ۲۴ ساعت</span><b><?= !empty($net) ? size_fa((int)($net['h24']['rx'] + $net['h24']['tx'])) : '—' ?></b><small><?= !empty($net) ? 'دریافت ' . size_fa((int)$net['h24']['rx']) . ' · ارسال ' . size_fa((int)$net['h24']['tx']) : 'هنوز داده‌ای نیست' ?></small></div>
    <?php endif; ?>
    <div class="kpi"><span>رم سرور</span><b><?= fa(pct($memUsed, $health['mem_total'])) ?>٪</b><small><?= size_fa($memUsed) ?> از <?= size_fa($health['mem_total']) ?></small></div>
    <div class="kpi"><span>دیسک سرور</span><b><?= fa(pct($diskUsed, $health['disk_total'])) ?>٪</b><small><?= size_fa($health['disk_free']) ?> آزاد</small></div>
  </div>
</section>
<div class="stats">
  <div class="stat"><div class="stat-label">بار پردازنده</div><div class="stat-value"><?= fa(number_format($load1, 2)) ?> <span class="muted">/ <?= fa($cpus) ?> هسته</span></div>
    <meter min="0" max="<?= $cpus ?>" high="<?= $cpus * 0.8 ?>" value="<?= $load1 ?>"></meter></div>
  <div class="stat"><div class="stat-label">حافظه</div><div class="stat-value"><?= size_fa($memUsed) ?> <span class="muted">از <?= size_fa($health['mem_total']) ?></span></div>
    <meter min="0" max="100" low="70" high="90" optimum="10" value="<?= pct($memUsed, $health['mem_total']) ?>"></meter></div>
  <div class="stat"><div class="stat-label">دیسک سرور</div><div class="stat-value"><?= size_fa($diskUsed) ?> <span class="muted">از <?= size_fa($health['disk_total']) ?></span></div>
    <meter min="0" max="100" low="70" high="85" optimum="10" value="<?= pct($diskUsed, $health['disk_total']) ?>"></meter></div>
  <div class="stat"><div class="stat-label">روشن از</div><div class="stat-value"><?= fa(intdiv($health['uptime'], 86400)) ?> روز</div><div class="muted small ltr"><?= h($health['hostname'] . ' · ' . $health['kernel']) ?></div></div>
</div>

<?php if ($spark): $s = $spark['sys']; $td = $spark['today']; $down = array_filter($health['units'], fn($x) => $x['state'] !== 'active'); ?>
<?php if ($down): ?><div class="alert error">سرویس‌های از کار افتاده: <span class="ltr"><?= h(implode('، ', array_map(fn($x) => $x['label'] ?? $x['unit'], $down))) ?></span></div><?php endif; ?>
<?php if (pct($diskUsed, $health['disk_total']) > 85): ?><div class="alert error">دیسک سرور بیش از ۸۵٪ پر است.</div><?php endif; ?>
<div class="card">
  <div class="row between"><h2>۲۴ ساعت اخیر</h2><a class="btn small" href="/reports">گزارش کامل و پیش‌بینی ←</a></div>
  <div class="stats">
    <div class="stat"><div class="stat-label">CPU</div><?= spark_svg(array_column($s, 1), 1, 100) ?></div>
    <div class="stat"><div class="stat-label">رم</div><?= spark_svg(array_column($s, 2), 3, (float)$health['mem_total']) ?></div>
    <div class="stat"><div class="stat-label">ترافیک خروجی</div><?= spark_svg(array_column($s, 5), 2) ?></div>
    <?php if ($hosting): ?>
    <div class="stat"><div class="stat-label">بازدید امروز</div><div class="stat-value"><?= fa(number_format((int)($td[0] ?? 0))) ?> <span class="muted small"><?= fa(number_format((int)($td[1] ?? 0))) ?> نفر</span></div><?= spark_svg(array_column($spark['web'], 1), 1) ?></div>
    <?php else: ?>
    <div class="stat"><div class="stat-label">ترافیک ورودی</div><?= spark_svg(array_column($s, 4), 3) ?></div>
    <?php endif; ?>
  </div>
</div>
<?php endif; ?>
<?php if (!empty($net)) require __DIR__ . '/_net.php'; ?>
<?php if ($hosting): ?>
<div class="card">
  <div class="row between"><h2>اکانت‌ها و سایت‌ها</h2><a class="btn primary" href="/accounts/new">+ اکانت جدید</a></div>
  <div class="table-wrap"><table>
    <thead><tr><th>اکانت</th><th>دامنه‌ها</th><th>بازدید ۲۴ ساعت</th><th>رم ۲۴ ساعت</th><th>دیسک</th><th>وضعیت</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($accounts as $u => $a): ?>
      <tr>
        <td><a href="/account/<?= h($u) ?>"><strong><?= h($a['label'] ?? $u) ?></strong></a><div class="muted small ltr"><?= h($u) ?></div></td>
        <td class="ltr small"><?php $names = array_column($a['domains'], 'name'); echo h(implode('، ', array_slice($names, 0, 4))); if (count($names) > 4) echo ' +' . (count($names) - 4); ?></td>
        <?php $hv = []; foreach (array_column($a['domains'], 'name') as $d_) foreach ($mx['hosts'][$d_] ?? [] as $i => $v) $hv[$i] = ($hv[$i] ?? 0) + $v; $am = $mx['last']['acct:' . $u][1] ?? null; ?>
        <td class="spark-cell"><?= row_spark($hv ?: null, 1, null, 'mini', 'بازدید صفحه') ?><span class="small"><?= fa(number_format(array_sum($hv))) ?></span></td>
        <td class="spark-cell"><?= row_spark($mx['acct_mem'][$u] ?? null, 3, null, 'mini', 'رم') ?><span class="small"><?= $am !== null ? size_fa((int)$am) : '—' ?></span></td>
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
<?php endif; ?>

<?php if (!empty($health['disks'])): ?>
<div class="card">
  <div class="row between"><h2>دیسک‌ها</h2><a class="btn small" href="/server#disks">جزئیات و پیش‌بینی</a></div>
  <div class="stats">
  <?php foreach ($health['disks'] as $k): ?>
    <div class="stat"><div class="stat-label ltr"><?= h($k['path']) ?></div>
    <?php if (empty($k['mounted'])): ?><div class="stat-value"><span class="badge bad">وصل نیست</span></div>
    <?php else: $bp = pct($k['used'], $k['total']); $ip = pct($k['fused'], $k['files']); ?>
      <div class="stat-value"><?= fa($bp) ?>٪ <span class="muted"><?= size_fa($k['avail']) ?> آزاد از <?= size_fa($k['total']) ?></span></div>
      <meter min="0" max="100" low="70" high="85" optimum="10" value="<?= $bp ?>"></meter>
      <div class="stat-label disk-inodes">inode: <?= fa($ip) ?>٪</div>
      <meter min="0" max="100" low="70" high="85" optimum="10" value="<?= $ip ?>"></meter>
    <?php endif; ?></div>
  <?php endforeach; ?>
  </div>
</div>
<?php endif; ?>

<div class="card">
  <?php if (!empty($health['server'])): ?><div class="row between"><h2>سلامت سرویس‌ها</h2><a class="btn small" href="/server">صفحه‌ی سرور</a></div>
  <?php else: ?><h2>سلامت سرویس‌ها</h2><?php endif; ?>
  <?php if (!empty($health['server_error'])): ?><div class="alert error"><?= h(tr_error((string)$health['server_error'])) ?></div><?php endif; ?>
  <?php $groups_ = []; foreach ($health['units'] as $s) $groups_[$s['group'] ?? 'سرویس‌های پایه'][] = $s; ?>
  <?php foreach ($groups_ as $g_ => $list_): ?>
  <?php if (count($groups_) > 1): ?><h3 class="svc-group"><?= h($g_) ?></h3><?php endif; ?>
  <div class="svc-grid">
  <?php foreach ($list_ as $s): $ok = $s['state'] === 'active'; ?>
    <?php if (!empty($s['cfg'])): ?>
    <div class="svc <?= $ok ? 'up' : 'down' ?>" title="<?= h($s['unit']) ?>"><span class="dot"></span><span class="nm"><?= h($s['label']) ?></span><span class="muted small"><?= $ok ? 'فعال' : h($s['state']) ?></span>
      <?php if (!empty($s['restart'])): ?><a class="linkish small" href="/server#u-<?= h($s['unit']) ?>" title="مدیریت در صفحه‌ی سرور">↻</a><?php endif; ?></div>
    <?php elseif ($local && ($s['restart'] ?? true)): ?>
    <form method="post" action="/svc" class="svc <?= $ok ? 'up' : 'down' ?>"><?= csrf_field() ?><input type="hidden" name="unit" value="<?= h($s['unit']) ?>">
      <span class="dot"></span><span class="ltr"><?= h($s['unit']) ?></span><span class="muted small"><?= $ok ? 'فعال' : h($s['state']) ?></span>
      <button class="linkish small" data-confirm="سرویس <?= h($s['unit']) ?> دوباره راه‌اندازی شود؟">↻</button></form>
    <?php else: ?>
    <div class="svc <?= $ok ? 'up' : 'down' ?>"><span class="dot"></span><span class="ltr"><?= h($s['unit']) ?></span><span class="muted small"><?= $ok ? 'فعال' : h($s['state']) ?></span></div>
    <?php endif; ?>
  <?php endforeach; ?>
  </div>
  <?php endforeach; ?>
</div>

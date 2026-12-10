<div class="card">
  <h2>IPهای مسدود (fail2ban)</h2>
  <?php foreach ($bans as $jail => $ips): ?>
    <div class="row wrap"><strong class="ltr"><?= h($jail) ?></strong>
    <?php foreach ($ips as $ip): ?>
      <form method="post" action="/security-center" class="chip"><?= csrf_field() ?><input type="hidden" name="do" value="unban"><input type="hidden" name="jail" value="<?= h($jail) ?>"><input type="hidden" name="ip" value="<?= h($ip) ?>">
        <span class="ltr"><?= h($ip) ?></span><button title="آزاد کردن" data-confirm="این IP آزاد شود؟">×</button></form>
    <?php endforeach; ?>
    <?php if (!$ips): ?><span class="muted small">هیچ</span><?php endif; ?></div>
  <?php endforeach; ?>
</div>
<div class="grid2">
  <div class="card"><h2>ورودهای پنل</h2><pre class="log ltr"><?= h(implode("\n", $authlog)) ?: '—' ?></pre></div>
  <div class="card"><h2>عملیات سطح root (audit)</h2><pre class="log ltr"><?= h(implode("\n", $audit)) ?: '—' ?></pre></div>
</div>
<div class="card">
  <h2>فعالیت کاربران پنل</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>زمان</th><th>کاربر</th><th>اکانت</th><th>IP</th><th>کار</th></tr></thead>
    <tbody><?php foreach ($activity as $x): ?><tr><td><?= jdate($x['ts']) ?></td><td class="ltr"><?= h($x['username']) ?></td><td class="ltr"><?= h($x['account']) ?></td><td class="ltr small"><?= h($x['ip']) ?></td><td><?= h($x['action']) ?></td></tr><?php endforeach; ?></tbody>
  </table></div>
</div>

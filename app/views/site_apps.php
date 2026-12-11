<?php require __DIR__ . '/_acct_tabs.php';
$ap = $base . '/apps';
$npm = $_SESSION['npm_out'] ?? null; unset($_SESSION['npm_out']);
$stateBadge = fn($s) => '<span class="badge ' . ($s === 'active' ? 'good' : ($s === 'activating' ? 'warn' : 'bad')) . '">' . h(['active' => 'روشن', 'inactive' => 'خاموش', 'failed' => 'خطا', 'activating' => 'در حال شروع'][$s] ?? (string)$s) . '</span>';
?>
<div class="card">
  <div class="row between"><h2>اپلیکیشن‌های Node.js</h2>
    <span class="muted small"><?php if ($l['limit_apps'] !== null): ?>سقف پکیج: <?= fa($l['limit_apps']) ?> اپ، رم کل <?= fa($l['limit_ram']) ?> مگ<?php endif; ?></span></div>
  <?php if (!$l['apps']): ?><p class="muted">هنوز اپ Node ندارید.</p><?php else: ?>
  <div class="table-wrap"><table>
    <thead><tr><th>دامنه</th><th>وضعیت</th><th>پورت</th><th>پوشه / فایل شروع</th><th>رم</th><th></th></tr></thead>
    <tbody><?php foreach ($l['apps'] as $x): ?>
      <tr><td><a class="ltr" href="https://<?= h($x['name']) ?>" target="_blank" rel="noopener noreferrer"><?= h($x['name']) ?></a><?php if (!$x['managed']): ?> <span class="badge" title="از قبل روی سرور ساخته شده">دستی</span><?php endif; ?></td>
        <td><?= $stateBadge($x['state']) ?><?php if ((int)$x['restarts'] > 0): ?> <span class="muted small"><?= fa($x['restarts']) ?> بار ری‌استارت</span><?php endif; ?></td>
        <td class="ltr"><?= h((string)$x['port']) ?></td>
        <td class="ltr small">~/<?= h((string)$x['dir']) ?><?= $x['entry'] ? ' · ' . h($x['entry']) : '' ?></td>
        <td><?= $x['mem'] ? size_fa($x['mem']) : '—' ?><?= $x['mem_mb'] ? ' <span class="muted small">/ ' . fa($x['mem_mb']) . ' مگ</span>' : '' ?></td>
        <td class="acts">
          <form method="post" action="<?= h($ap) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="action"><input type="hidden" name="domain" value="<?= h($x['name']) ?>">
            <button name="act" value="restart" class="btn small" data-busy="…">ری‌استارت</button>
            <?php if ($x['state'] === 'active'): ?><button name="act" value="stop" class="btn small" data-confirm="اپ متوقف شود؟">توقف</button><?php else: ?><button name="act" value="start" class="btn small primary">شروع</button><?php endif; ?></form>
          <a class="btn small" href="<?= h($ap . '?app=' . rawurlencode($x['name'])) ?>">مدیریت</a></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</div>

<?php if ($detail !== null): $x = array_values(array_filter($l['apps'], fn($y) => $y['name'] === $open))[0]; ?>
<div class="card">
  <h2>مدیریت <span class="ltr"><?= h($open) ?></span></h2>
  <div class="grid2 tight">
    <div>
      <h3>نصب پکیج‌ها و build</h3>
      <form method="post" action="<?= h($ap) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="npm"><input type="hidden" name="domain" value="<?= h($open) ?>">
        <button name="cmd" value="install" class="btn small" data-busy="در حال اجرا…">npm install</button>
        <button name="cmd" value="ci" class="btn small" data-busy="در حال اجرا…">npm ci</button>
        <button name="cmd" value="build" class="btn small" data-busy="در حال اجرا…">npm run build</button>
        <button name="cmd" value="prune" class="btn small" data-busy="در حال اجرا…">حذف وابستگی‌های dev</button></form>
      <p class="muted small">کد را با «مدیریت فایل» (آپلود zip و باز کردن) در پوشه‌ی <span class="ltr">~/<?= h((string)$x['dir']) ?></span> بگذارید، بعد npm install و ری‌استارت.</p>
      <?php if ($npm): ?><pre class="log out ltr"><?= h('$ npm ' . $npm['cmd'] . "\n" . implode("\n", $npm['out'])) ?></pre><?php endif; ?>
      <?php if ($x['managed']): ?>
      <h3>تنظیمات اجرا</h3>
      <form method="post" action="<?= h($ap) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="config"><input type="hidden" name="domain" value="<?= h($open) ?>">
        <div class="form-grid">
          <label>فایل شروع<input name="entry" value="<?= h((string)$x['entry']) ?>" class="ltr" placeholder="app.js یا npm start"></label>
          <label>سقف رم (مگابایت)<input name="mem_mb" value="<?= h((string)$x['mem_mb']) ?>" class="ltr" inputmode="numeric"></label>
          <label>نسخه‌ی Node<select name="node"><?php foreach ($l['node'] as $path => $v): ?><option value="<?= h($path) ?>" <?= $x['node'] === $path ? 'selected' : '' ?>><?= h($v) ?></option><?php endforeach; ?></select></label>
        </div><button class="btn small" data-confirm="ذخیره و ری‌استارت شود؟">ذخیره و ری‌استارت</button></form>
      <?php endif; ?>
    </div>
    <div>
      <h3>متغیرهای محیطی (env)</h3>
      <?php if ($detail['env'] === null): ?><p class="muted">این اپ دستی تنظیم شده و env آن از پنل قابل ویرایش نیست.</p><?php else: ?>
      <form method="post" action="<?= h($ap) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="env"><input type="hidden" name="domain" value="<?= h($open) ?>">
        <textarea name="env" rows="9" class="ltr editor-sm" spellcheck="false" placeholder="DATABASE_URL=mysql://..."><?= h(implode("\n", array_map(fn($p) => $p[0] . '=' . $p[1], array_filter($detail['env'], fn($p) => $p[0] !== 'PORT')))) ?></textarea>
        <p class="muted small">هر خط یک <span class="ltr">KEY=value</span>. PORT را پنل تعیین می‌کند. با ذخیره، اپ ری‌استارت می‌شود.</p>
        <button class="btn small">ذخیره</button></form>
      <?php endif; ?>
    </div>
  </div>
  <h3>لاگ اپ</h3>
  <pre class="log ltr"><?= h(implode("\n", array_slice($detail['log'], -200))) ?: '(خالی)' ?></pre>
  <?php if ($x['managed']): ?>
  <details class="danger-zone"><summary class="btn small danger">حذف اپ…</summary><div class="stack">
    <form method="post" action="<?= h($ap) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="delete"><input type="hidden" name="domain" value="<?= h($open) ?>">
      <label>برای تأیید نام دامنه را تایپ کنید<input name="confirm" class="ltr" required placeholder="<?= h($open) ?>"></label>
      <p class="muted small">سرویس و تنظیمات وب‌سرور حذف می‌شود؛ فایل‌های اپ سر جایش می‌ماند. (برای حذف دومرحله‌ای همراه دامنه، از URL Manager استفاده کنید.)</p>
      <button class="btn small danger">حذف اپ</button></form></div></details>
  <?php endif; ?>
</div>
<?php endif; ?>

<?php if ($l['node_allowed'] && $l['node']): ?>
<div class="card narrow">
  <h2>اپ Node.js جدید</h2>
  <form method="post" action="<?= h($ap) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="create">
    <label>دامنه یا زیردامنه<input name="domain" required class="ltr" placeholder="api.example.com"></label>
    <div class="form-grid">
      <label>پوشه (خالی = هم‌نام دامنه)<input name="dir" class="ltr" placeholder="api.example.com"></label>
      <label>فایل شروع<input name="entry" class="ltr" value="app.js" placeholder="app.js / server.js / npm start"></label>
      <label>سقف رم (مگابایت)<input name="mem_mb" class="ltr" value="512" inputmode="numeric"></label>
      <label>نسخه‌ی Node<select name="node"><?php foreach ($l['node'] as $path => $v): ?><option value="<?= h($path) ?>"><?= h($v) ?></option><?php endforeach; ?></select></label>
    </div>
    <p class="muted small">پنل یک پورت خالی می‌دهد (متغیر <span class="ltr">PORT</span>)، سرویس را با کاربر همین اکانت و ری‌استارت خودکار اجرا می‌کند و دامنه را به آن وصل می‌کند. اگر پوشه خالی باشد یک برنامه‌ی نمونه ساخته می‌شود.</p>
    <button class="btn primary" data-busy="در حال ساخت…">ساخت و اجرا</button></form>
</div>
<?php elseif (!$l['node_allowed']): ?><p class="muted">اپ Node در پکیج این اکانت نیست.</p><?php endif; ?>

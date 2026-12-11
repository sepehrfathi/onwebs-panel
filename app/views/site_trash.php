<?php require __DIR__ . '/_acct_tabs.php'; $tr = $base . '/trash'; $tot = array_sum(array_column($t['files'], 'size')); ?>
<div class="card">
  <div class="row between"><h2>فایل‌ها و پوشه‌های حذف‌شده <span class="muted small">(<?= fa(count($t['files'])) ?> مورد، <?= size_fa($tot) ?>)</span></h2>
    <?php if ($t['files']): ?><form method="post" action="<?= h($tr) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="empty">
      <input name="confirm" placeholder="برای تأیید: empty" class="ltr short" required><button class="btn small danger">خالی کردن سطل زباله</button></form><?php endif; ?></div>
  <?php if (!$t['files']): ?><p class="muted">سطل زباله خالی است.</p><?php else: ?>
  <form method="post" action="<?= h($tr) ?>"><?= csrf_field() ?>
    <div class="table-wrap"><table>
      <thead><tr><th><input type="checkbox" data-all="ids[]"></th><th>مسیر اصلی</th><th>اندازه</th><th>زمان حذف</th></tr></thead>
      <tbody><?php foreach ($t['files'] as $x): ?>
        <tr><td><input type="checkbox" name="ids[]" value="<?= h($x['id']) ?>"></td><td class="ltr"><?= $x['dir'] ? '📁 ' : '' ?>~/<?= h($x['orig']) ?></td><td><?= size_fa($x['size']) ?></td><td><?= jdate((int)$x['t']) ?></td></tr>
      <?php endforeach; ?></tbody>
    </table></div>
    <div class="bulk"><span class="muted">با موارد انتخاب‌شده:</span>
      <button name="do" value="restore" class="btn small primary">بازگردانی به جای قبلی</button>
      <button name="do" value="purge" class="btn small danger" data-confirm="موارد انتخاب‌شده برای همیشه پاک شوند؟ این کار برگشت ندارد.">حذف همیشگی</button></div>
  </form>
  <?php endif; ?>
  <p class="muted small">موارد سطل زباله بعد از <?= fa($t['days']) ?> روز خودکار پاک می‌شوند و تا آن زمان جزو فضای دیسک اکانت حساب می‌شوند.</p>
</div>

<div class="card">
  <h2>دامنه‌های حذف‌شده</h2>
  <?php if (!$t['domains']): ?><p class="muted">دامنه‌ای در سطل زباله نیست.</p><?php else: ?>
  <div class="table-wrap"><table>
    <thead><tr><th>دامنه</th><th>نوع / پوشه</th><th>زمان حذف</th><th></th></tr></thead>
    <tbody><?php foreach ($t['domains'] as $x): $d = $x['domain']; ?>
      <tr><td class="ltr"><strong><?= h($d['name']) ?></strong></td>
        <td><?= h($d['type'] ?? '') ?> <span class="muted ltr small">~/<?= h($d['dir'] ?? $d['docroot'] ?? '') ?></span></td>
        <td><?= jdate((int)$x['t']) ?></td>
        <td><div class="acts">
          <form method="post" action="<?= h($tr) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="domain_restore"><input type="hidden" name="domain" value="<?= h($d['name']) ?>"><button class="btn small primary">بازگردانی</button></form>
          <details><summary class="btn small danger">حذف همیشگی…</summary><div class="stack">
            <form method="post" action="<?= h($tr) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="domain_purge"><input type="hidden" name="domain" value="<?= h($d['name']) ?>">
              <label>برای تأیید، نام دامنه را تایپ کنید<input name="confirm" class="ltr" required placeholder="<?= h($d['name']) ?>"></label>
              <label class="check"><input type="checkbox" name="keep_files" value="1"> پوشه‌ی سایت نگه داشته شود</label>
              <p class="muted small">تنظیمات وب‌سرور این دامنه پاک می‌شود. پوشه‌اش (اگر نگه ندارید) به سطل زباله‌ی فایل‌ها می‌رود. دیتابیس‌ها و ایمیل‌ها دست نمی‌خورند.</p>
              <button class="btn small danger">حذف همیشگی دامنه</button></form></div></details>
        </div></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</div>

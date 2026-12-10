<?php require __DIR__ . '/_acct_tabs.php'; ?>
<?php if (!empty($a['suspended'])): ?><div class="alert error">این اکانت تعلیق شده است. برای فعال‌سازی با پشتیبانی تماس بگیرید.</div><?php endif; ?>
<div class="stats">
  <?php require __DIR__ . '/_disk.php'; ?>
  <div class="stat"><div class="stat-label">دامنه‌ها</div><div class="stat-value"><?= fa(count($a['domains'])) ?></div></div>
  <div class="stat"><div class="stat-label">نام کاربری سرور</div><div class="stat-value ltr"><?= h($acct) ?></div></div>
  <div class="stat"><div class="stat-label">پیشوند دیتابیس</div><div class="stat-value ltr"><?= h($a['db_prefix']) ?></div></div>
</div>
<?php require __DIR__ . '/_domains.php'; ?>
<div class="tiles">
  <a class="tile" href="<?= h($base) ?>/files"><i class="ic ic-folder"></i>مدیریت فایل</a>
  <a class="tile" href="<?= h($base) ?>/databases"><i class="ic ic-db"></i>دیتابیس‌ها</a>
  <a class="tile" href="<?= h($base) ?>/email"><i class="ic ic-mail"></i>ایمیل</a>
  <a class="tile" href="<?= h($base) ?>/cron"><i class="ic ic-clock"></i>کرون‌جاب</a>
  <a class="tile" href="<?= h($base) ?>/logs"><i class="ic ic-list"></i>لاگ‌ها</a>
  <a class="tile" href="<?= h($base) ?>/backups"><i class="ic ic-archive"></i>بکاپ</a>
</div>

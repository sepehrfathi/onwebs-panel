<?php require __DIR__ . '/_acct_tabs.php'; $mg = $base . '/manage'; ?>
<?php if (!empty($a['suspended'])): ?><div class="alert error">این اکانت از <?= jdate($a['suspended_at'] ?? null) ?> تعلیق است.</div><?php endif; ?>
<div class="stats">
  <?php require __DIR__ . '/_disk.php'; ?>
  <div class="stat"><div class="stat-label">ساخته‌شده</div><div class="stat-value"><?= jdate($a['created'] ?? null, false) ?></div></div>
  <div class="stat"><div class="stat-label">پیشوند دیتابیس</div><div class="stat-value ltr"><?= h($a['db_prefix']) ?></div></div>
  <div class="stat"><div class="stat-label">ورودهای مشتری</div><div class="stat-value"><?= fa(count($logins)) ?></div></div>
</div>
<?php require __DIR__ . '/_domains.php'; ?>
<div class="grid2">
  <?php if (empty($a['system'])): ?>
  <div class="card">
    <h2>مدیریت اکانت</h2>
    <?php if ($a['volume'] ?? null): ?>
    <form method="post" action="<?= h($mg) ?>" class="row"><?= csrf_field() ?><input type="hidden" name="do" value="resize">
      <label>سقف جدید دیسک (GB)<input type="number" name="quota_gb" min="<?= (int)ceil(($a['disk_total'] ?? 0) / 1073741824) + 1 ?>" max="500" required class="short"></label>
      <button class="btn" data-confirm="فضای دیسک افزایش یابد؟ (کاهش ممکن نیست)">افزایش</button></form>
    <?php endif; ?>
    <form method="post" action="<?= h($mg) ?>" class="row"><?= csrf_field() ?><input type="hidden" name="do" value="label">
      <label>نام نمایشی<input name="label" value="<?= h($a['label'] ?? '') ?>" required maxlength="60"></label><button class="btn">ذخیره</button></form>
    <form method="post" action="<?= h($mg) ?>"><?= csrf_field() ?>
      <?php if (!empty($a['suspended'])): ?><input type="hidden" name="do" value="unsuspend"><button class="btn primary" data-confirm="اکانت دوباره فعال شود؟">رفع تعلیق</button>
      <?php else: ?><input type="hidden" name="do" value="suspend"><button class="btn danger" data-confirm="همه‌ی سایت‌های این اکانت صفحه‌ی «تعلیق» نشان دهند و کرون‌ها متوقف شوند؟">تعلیق اکانت</button><?php endif; ?>
    </form>
    <form method="post" action="<?= h($mg) ?>" class="row inline danger-zone"><?= csrf_field() ?><input type="hidden" name="do" value="delete">
      <input name="confirm" placeholder="برای حذف بنویسید: <?= h($acct) ?>" class="ltr short" required>
      <button class="btn danger" data-confirm="اکانت حذف شود؟ سایت‌ها، دیتابیس‌ها و ورود مشتری از کار می‌افتند. (دیسک و نسخه‌ی آخر دیتابیس‌ها بایگانی می‌شود)">حذف اکانت</button></form>
  </div>
  <form method="post" action="<?= h($mg) ?>" class="card"><?= csrf_field() ?><input type="hidden" name="do" value="domain_add">
    <h2>افزودن دامنه (Addon)</h2>
    <label>دامنه<input name="domain" class="ltr" required placeholder="another.ir"></label>
    <label>پوشه‌ی سایت (خالی = هم‌نام دامنه)<input name="docroot" class="ltr" placeholder="another.ir"></label>
    <label>PHP<select name="php" class="short"><option>8.3</option><option>7.4</option></select></label>
    <button class="btn">افزودن</button>
  </form>
  <?php else: ?>
  <div class="card"><h2>اکانت سیستمی</h2><p class="muted">سایت‌های خود شرکت. تعلیق، تغییر سقف و افزودن دامنه برای این اکانت از پنل غیرفعال است.</p></div>
  <?php endif; ?>
  <div class="card">
    <h2>ورود مشتری</h2>
    <?php foreach ($logins as $l): ?>
      <p><span class="ltr"><?= h($l['username']) ?></span> <?= $l['disabled'] ? '<span class="badge bad">غیرفعال</span>' : '' ?> <?= $l['totp_enabled'] ? '<span class="badge good">2FA</span>' : '' ?>
        <span class="muted small">آخرین ورود: <?= jdate($l['last_login']) ?></span></p>
    <?php endforeach; ?>
    <?php if (!$logins): ?><p class="muted">ورودی برای مشتری ساخته نشده.</p><?php endif; ?>
    <a class="btn small" href="/users">مدیریت کاربران پنل</a>
  </div>
</div>

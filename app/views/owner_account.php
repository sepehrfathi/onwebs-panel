<?php require __DIR__ . '/_acct_tabs.php'; $mg = $base . '/manage'; ?>
<?php if (!empty($a['suspended'])): ?><div class="alert error">این اکانت از <?= jdate($a['suspended_at'] ?? null) ?> تعلیق است.</div><?php endif; ?>
<div class="stats">
  <?php require __DIR__ . '/_disk.php'; ?>
  <div class="stat"><div class="stat-label">ساخته‌شده</div><div class="stat-value"><?= jdate($a['created'] ?? null, false) ?></div></div>
  <div class="stat"><div class="stat-label">پیشوند دیتابیس</div><div class="stat-value ltr"><?= h($a['db_prefix']) ?></div></div>
  <div class="stat"><div class="stat-label">ورودهای مشتری</div><div class="stat-value"><?= fa(count($logins)) ?></div></div>
</div>
<?php if (!empty($a['box'])): $bs = $a['box_state']; ?>
<div class="card">
  <div class="row between"><h2>کانتینر جدا</h2>
    <?php if (empty($a['suspended'])): ?><form method="post" action="<?= h($mg) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="box_restart"><button class="btn small" data-confirm="کانتینر دوباره راه‌اندازی شود؟ (چند ثانیه قطعی، فقط همین مشتری)" data-busy="در حال راه‌اندازی…">ری‌استارت کانتینر</button></form><?php endif; ?></div>
  <?php if ($bs['db_locked']): ?><div class="alert error">فضای این کانتینر پر است؛ دیتابیس‌هایش تا خالی شدن جا فقط خواندنی و پاک‌کردنی‌اند.</div><?php endif; ?>
  <p><?php foreach ($bs['units'] as $un => $st): ?><span class="badge <?= $st === 'active' ? 'good' : 'bad' ?>"><?= str_ends_with($un, '-web') ? 'وب‌سرور' : 'PHP ' . h(fa(substr($un, -3))) ?></span> <?php endforeach; ?>
    <span class="muted small">فایل‌ها <?= size_fa($a['disk_files']) ?> · دیتابیس <?= size_fa($bs['db_used']) ?></span></p>
  <p class="muted small">ورود به داخل کانتینر روی سرور: <code class="ltr copy">sudo ow-box shell <?= h($acct) ?></code></p>
</div>
<?php endif; ?>
<?php require __DIR__ . '/_domains.php'; ?>
<div class="grid2">
  <div class="card">
    <h2>پکیج</h2>
    <?php $pi = $a['plan_info'] ?? null; ?>
    <p><?= $pi ? '<strong>' . h($pi['name']) . '</strong> — دیسک ' . fa($pi['disk_gb']) . ' گیگ، رم ' . fa($pi['ram_mb']) . ' مگ، CPU ' . fa($pi['cpu_pct']) . '٪، ' . fa($pi['domains']) . ' دامنه، ' . fa($pi['dbs']) . ' دیتابیس، ' . fa($pi['mailboxes']) . ' ایمیل' : '<span class="muted">بدون پکیج (بدون محدودیت رم/CPU/تعداد)</span>' ?></p>
    <form method="post" action="<?= h($mg) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="plan">
      <select name="plan" class="short"><option value="">بدون پکیج</option><?php foreach ($plans as $p): ?><option value="<?= h($p['slug']) ?>" <?= ($a['plan'] ?? '') === $p['slug'] ? 'selected' : '' ?>><?= h($p['name']) ?></option><?php endforeach; ?></select>
      <button class="btn small" data-confirm="پکیج اکانت عوض شود؟ (دیسک فقط بزرگ می‌شود)">اعمال</button> <a class="btn small" href="/plans">پکیج‌ها</a></form>
  </div>
  <div class="card">
    <h2>اتصال دامنه‌ی مشتری</h2>
    <p class="muted small">مشتری این رکوردها را در DNS دامنه‌اش ثبت کند (یا nameserverها را به DNS شما بدهد):</p>
    <table class="kv small"><tr><th>A  @</th><td class="ltr"><code class="copy"><?= h($dns['server_ips'][0] ?? '') ?></code></td></tr><tr><th>A  www</th><td class="ltr"><code class="copy"><?= h($dns['server_ips'][0] ?? '') ?></code></td></tr></table>
    <ul class="plain"><?php foreach ($dns['domains'] as $n => $x): ?><li><span class="ltr"><?= h($n) ?></span> <?= $x['ok'] ? '<span class="badge good">به این سرور وصل است</span>' : ($x['a'] ? '<span class="badge warn">به ' . h(implode(', ', $x['a'])) . '</span>' : '<span class="badge bad">رکورد ندارد</span>') ?></li><?php endforeach; ?></ul>
    <p class="muted small">وقتی وصل شد، از جدول دامنه‌ها SSL بگیرید. رکوردهای ایمیل (MX، SPF، DKIM) در تب ایمیل است.</p>
  </div>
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

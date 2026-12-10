<?php require __DIR__ . '/_acct_tabs.php'; $pre = $d['prefix']; $dbnames = array_column($d['databases'], 'name'); ?>
<div class="grid2">
  <form method="post" class="card"><?= csrf_field() ?><input type="hidden" name="do" value="create_db">
    <h2>دیتابیس جدید</h2>
    <label>نام<div class="prefixed ltr"><span><?= h($pre) ?></span><input name="name" pattern="[a-z0-9]{1,32}" required placeholder="shop"></div></label>
    <button class="btn primary">ساخت</button>
  </form>
  <form method="post" class="card"><?= csrf_field() ?><input type="hidden" name="do" value="create_user">
    <h2>کاربر دیتابیس جدید</h2>
    <label>نام<div class="prefixed ltr"><span><?= h($pre) ?></span><input name="name" pattern="[a-z0-9]{1,32}" required placeholder="app"></div></label>
    <label>رمز (خالی = ساخت خودکار)<input name="password" class="ltr" autocomplete="new-password" minlength="10"></label>
    <label>دسترسی کامل به<select name="db"><option value="">—</option><?php foreach ($dbnames as $n): ?><option><?= h($n) ?></option><?php endforeach; ?></select></label>
    <button class="btn primary">ساخت</button>
  </form>
</div>

<div class="card">
  <h2>دیتابیس‌ها</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>نام</th><th>حجم</th><th>جدول</th><th>خروجی / ورود</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($d['databases'] as $x): ?>
      <tr>
        <td class="ltr"><?= h($x['name']) ?></td><td><?= size_fa($x['size']) ?></td><td><?= fa($x['tables']) ?></td>
        <td class="row inline">
          <form method="post"><?= csrf_field() ?><input type="hidden" name="do" value="export"><input type="hidden" name="db" value="<?= h($x['name']) ?>"><button class="btn small">دانلود ‎.sql.gz‎</button></form>
          <form method="post" enctype="multipart/form-data" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="import"><input type="hidden" name="db" value="<?= h($x['name']) ?>">
            <input type="file" name="sql" accept=".sql,.gz" required class="short"><button class="btn small" data-confirm="فایل SQL روی این دیتابیس اجرا شود؟ جدول‌های هم‌نام ممکن است بازنویسی شوند." data-busy="در حال ورود…">ورود</button></form>
        </td>
        <td><form method="post" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="drop_db"><input type="hidden" name="db" value="<?= h($x['name']) ?>">
          <input name="confirm" placeholder="نام را تایپ کنید" class="ltr short"><button class="btn small danger" data-confirm="این دیتابیس برای همیشه حذف شود؟">حذف</button></form></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$d['databases']): ?><tr><td colspan="5" class="muted">دیتابیسی ندارید.</td></tr><?php endif; ?>
    </tbody>
  </table></div>
</div>

<div class="card">
  <h2>کاربران دیتابیس</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>کاربر</th><th>دسترسی به</th><th>افزودن دسترسی</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($d['users'] as $x): ?>
      <tr>
        <td class="ltr"><?= h($x['name']) ?></td>
        <td><?php foreach ($x['dbs'] as $g): ?>
          <form method="post" class="chip"><?= csrf_field() ?><input type="hidden" name="do" value="revoke"><input type="hidden" name="dbuser" value="<?= h($x['name']) ?>"><input type="hidden" name="db" value="<?= h($g) ?>">
            <span class="ltr"><?= h($g) ?></span><button title="برداشتن دسترسی" data-confirm="دسترسی برداشته شود؟">×</button></form>
        <?php endforeach; ?></td>
        <td><form method="post" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="grant"><input type="hidden" name="dbuser" value="<?= h($x['name']) ?>">
          <select name="db" class="short"><?php foreach ($dbnames as $n): ?><option><?= h($n) ?></option><?php endforeach; ?></select><button class="btn small">بده</button></form></td>
        <td class="row inline">
          <form method="post"><?= csrf_field() ?><input type="hidden" name="do" value="passwd"><input type="hidden" name="dbuser" value="<?= h($x['name']) ?>"><button class="btn small" data-confirm="رمز تازه ساخته شود؟ برنامه‌هایی که از رمز قبلی استفاده می‌کنند باید به‌روز شوند.">رمز تازه</button></form>
          <form method="post"><?= csrf_field() ?><input type="hidden" name="do" value="drop_user"><input type="hidden" name="dbuser" value="<?= h($x['name']) ?>"><button class="btn small danger" data-confirm="کاربر حذف شود؟">حذف</button></form>
        </td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$d['users']): ?><tr><td colspan="4" class="muted">کاربری ندارید.</td></tr><?php endif; ?>
    </tbody>
  </table></div>
  <p class="muted small">اتصال از داخل سایت: میزبان <code class="ltr">localhost</code>. دسترسی از بیرون سرور بسته است.</p>
</div>

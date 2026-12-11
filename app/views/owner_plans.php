<?php $e = $edit ?? ['slug' => '', 'name' => '', 'price' => '', 'disk_gb' => 5, 'ram_mb' => 1024, 'cpu_pct' => 100, 'domains' => 3, 'dbs' => 5,
    'mailboxes' => 10, 'mail_mb' => 1024, 'apps' => 1, 'traffic_gb' => 100, 'terminal' => false, 'node' => true]; ?>
<div class="card">
  <div class="row between"><h2>پکیج‌ها</h2><a class="btn primary" href="/plans#new">+ پکیج جدید</a></div>
  <?php if (!$plans): ?><p class="muted">هنوز پکیجی تعریف نشده. با پکیج می‌توانید سرویس میزبانی بفروشید: فضا، رم، CPU، تعداد دامنه، دیتابیس، ایمیل و … برای هر مشتری.</p><?php endif; ?>
  <div class="plan-grid">
  <?php foreach ($plans as $p): ?>
    <div class="plan">
      <h3><?= h($p['name']) ?> <span class="muted ltr small"><?= h($p['slug']) ?></span></h3>
      <?php if ($p['price'] !== ''): ?><div class="ok-text"><?= h($p['price']) ?></div><?php endif; ?>
      <ul>
        <li>دیسک: <?= fa($p['disk_gb']) ?> گیگ</li><li>رم: <?= fa($p['ram_mb']) ?> مگ · CPU: <?= fa($p['cpu_pct']) ?>٪ (<?= fa(round($p['cpu_pct'] / 100, 1)) ?> هسته)</li>
        <li>دامنه: <?= fa($p['domains']) ?> · دیتابیس: <?= fa($p['dbs']) ?></li><li>ایمیل: <?= fa($p['mailboxes']) ?> صندوق، هرکدام <?= fa($p['mail_mb']) ?> مگ</li>
        <li>اپ Node: <?= $p['node'] ? fa($p['apps']) : 'ندارد' ?> · ترمینال: <?= $p['terminal'] ? 'دارد' : 'ندارد' ?></li><li>ترافیک ماهانه: <?= $p['traffic_gb'] ? fa($p['traffic_gb']) . ' گیگ' : 'نامحدود' ?></li>
      </ul>
      <div class="muted small"><?= fa($p['used']) ?> اکانت روی این پکیج</div>
      <div class="acts"><a class="btn small" href="/plans?edit=<?= h(rawurlencode($p['slug'])) ?>#new">ویرایش</a>
        <?php if (!$p['used']): ?><form method="post" action="/plans"><?= csrf_field() ?><input type="hidden" name="do" value="delete"><input type="hidden" name="slug" value="<?= h($p['slug']) ?>"><button class="btn small danger" data-confirm="پکیج حذف شود؟">حذف</button></form><?php endif; ?></div>
    </div>
  <?php endforeach; ?>
  </div>
</div>
<div class="card" id="new">
  <h2><?= $edit ? 'ویرایش پکیج «' . h($e['name']) . '»' : 'پکیج جدید' ?></h2>
  <form method="post" action="/plans"><?= csrf_field() ?><input type="hidden" name="do" value="save">
    <div class="form-grid">
      <label>شناسه (انگلیسی)<input name="slug" value="<?= h($e['slug']) ?>" class="ltr" required pattern="[a-z][a-z0-9-]{1,30}" placeholder="silver" <?= $edit ? 'readonly' : '' ?>></label>
      <label>نام<input name="name" value="<?= h($e['name']) ?>" required placeholder="پکیج نقره‌ای"></label>
      <label>قیمت (برای نمایش)<input name="price" value="<?= h($e['price']) ?>" placeholder="۲۵۰ هزار تومان ماهانه"></label>
      <label>دیسک (گیگ)<input name="disk_gb" value="<?= h((string)$e['disk_gb']) ?>" class="ltr" inputmode="numeric"></label>
      <label>رم (مگابایت)<input name="ram_mb" value="<?= h((string)$e['ram_mb']) ?>" class="ltr" inputmode="numeric"></label>
      <label>CPU (٪، ۱۰۰ = یک هسته)<input name="cpu_pct" value="<?= h((string)$e['cpu_pct']) ?>" class="ltr" inputmode="numeric"></label>
      <label>تعداد دامنه<input name="domains" value="<?= h((string)$e['domains']) ?>" class="ltr" inputmode="numeric"></label>
      <label>تعداد دیتابیس<input name="dbs" value="<?= h((string)$e['dbs']) ?>" class="ltr" inputmode="numeric"></label>
      <label>تعداد ایمیل<input name="mailboxes" value="<?= h((string)$e['mailboxes']) ?>" class="ltr" inputmode="numeric"></label>
      <label>فضای هر ایمیل (مگ)<input name="mail_mb" value="<?= h((string)$e['mail_mb']) ?>" class="ltr" inputmode="numeric"></label>
      <label>تعداد اپ Node<input name="apps" value="<?= h((string)$e['apps']) ?>" class="ltr" inputmode="numeric"></label>
      <label>ترافیک ماهانه (گیگ، ۰ = نامحدود)<input name="traffic_gb" value="<?= h((string)$e['traffic_gb']) ?>" class="ltr" inputmode="numeric"></label>
    </div>
    <label class="check"><input type="checkbox" name="node" value="1" <?= $e['node'] ? 'checked' : '' ?>> اپ Node.js مجاز است</label>
    <label class="check"><input type="checkbox" name="terminal" value="1" <?= $e['terminal'] ? 'checked' : '' ?>> مشتری به ترمینال دسترسی دارد (با کاربر خودش، با ورود دومرحله‌ای)</label>
    <button class="btn primary">ذخیره</button> <?php if ($edit): ?><a class="btn" href="/plans">انصراف</a><?php endif; ?>
  </form>
  <p class="muted small">رم و CPU برای اپ‌های Node و ترمینال اکانت سقف سخت است و تعداد پروسه‌های PHP هم بر اساس رم تنظیم می‌شود. با تغییر پکیج، روی همه‌ی اکانت‌های آن اعمال می‌شود. فضای دیسک فقط افزایش پیدا می‌کند.</p>
</div>

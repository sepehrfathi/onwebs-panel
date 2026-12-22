<form method="post" action="/accounts/new" class="card narrow">
  <?= csrf_field() ?>
  <h2>اکانت میزبانی ایزوله</h2>
  <p class="muted small">کاربر لینوکسی جدا، دیسک جدا با سقف حجم، استخر PHP جدا، vhost در Apache و nginx. فضای آزاد سرور: <?= size_fa($health['disk_free']) ?></p>
  <label>نام نمایشی (مثلاً نام مشتری)<input name="label" required maxlength="60"></label>
  <label>دامنه‌ی اصلی<input name="domain" class="ltr" required placeholder="example.ir"></label>
  <label>نام کاربری سرور<input name="user" class="ltr" required pattern="[a-z][a-z0-9]{2,15}" placeholder="example" maxlength="16"><small class="muted">۳ تا ۱۶ نویسه، حروف کوچک انگلیسی و عدد؛ پیشوند دیتابیس‌ها هم همین می‌شود.</small></label>
  <label class="check"><input type="checkbox" name="box" value="1" checked> کانتینر جدا (پیشنهادی برای فروش)</label>
  <p class="muted small">وب‌سرور، PHP، اپ‌های Node، کرون و ترمینال این مشتری در یک محیط بسته و با سقف رم و CPU پکیج اجرا می‌شود و به سایت‌های دیگر دسترسی ندارد. انتخاب پکیج لازم است.</p>
  <label>پکیج<select name="plan" data-plan><option value="">بدون پکیج (سقف دیسک دستی، بدون محدودیت دیگر)</option>
    <?php foreach ($plans as $p): ?><option value="<?= h($p['slug']) ?>"><?= h($p['name']) ?> — <?= fa($p['disk_gb']) ?> گیگ، رم <?= fa($p['ram_mb']) ?> مگ</option><?php endforeach; ?></select>
    <small class="muted"><a href="/plans">تعریف پکیج‌ها</a> · با انتخاب پکیج، سقف دیسک از پکیج می‌آید.</small></label>
  <div class="row">
    <label>سقف دیسک (گیگابایت)<input name="quota_gb" type="number" min="1" max="200" value="5" required class="short"></label>
    <label>نسخه‌ی PHP<select name="php" class="short"><option>8.3</option><option>7.4</option></select></label>
  </div>
  <label class="check"><input type="checkbox" name="make_login" value="1" checked> ساخت ورود پنل برای مشتری (رمز موقت یک بار نمایش داده می‌شود)</label>
  <button class="btn primary" data-busy="در حال ساخت…">ساخت اکانت</button>
  <p class="muted small">SSL بعد از اشاره‌ی DNS دامنه به این سرور، از صفحه‌ی اکانت صادر می‌شود.</p>
</form>

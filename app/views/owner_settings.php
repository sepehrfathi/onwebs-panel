<form method="post" action="/settings" enctype="multipart/form-data" class="card narrow"><?= csrf_field() ?>
  <h2>برند پنل</h2>
  <p class="muted small">نام، رنگ و لوگو در همه‌ی صفحه‌ها (پنل مدیر و پنل مشتری) نمایش داده می‌شود؛ برای فروش پنل به شرکت دیگر همین‌ها را عوض کنید.</p>
  <label>نام پنل<input name="brand_name" value="<?= h($brand['name']) ?>" required maxlength="60"></label>
  <label>نام شرکت<input name="brand_company" value="<?= h($brand['company']) ?>" maxlength="60"></label>
  <label>رنگ اصلی<input type="color" name="brand_color" value="<?= h($brand['color']) ?>"></label>
  <label>متن پشتیبانی (زیر فرم ورود)<input name="brand_support" value="<?= h($brand['support']) ?>" maxlength="200" placeholder="پشتیبانی: ۰۲۱-…"></label>
  <div class="row wrap">
    <label>لوگوی افقی (PNG/WebP/JPG، تا ۱MB)<input type="file" name="logo" accept="image/png,image/webp,image/jpeg"></label>
    <img class="logo-prev" src="<?= h($brand['logo']) ?>" alt="">
  </div>
  <div class="row wrap">
    <label>نشان کوچک / favicon<input type="file" name="mark" accept="image/png,image/webp,image/jpeg"></label>
    <img class="mark-prev" src="<?= h($brand['mark']) ?>" alt="">
  </div>
  <label class="check"><input type="checkbox" name="reset_logo" value="1"> برگرداندن لوگوی پیش‌فرض</label>
  <button class="btn primary">ذخیره</button>
</form>

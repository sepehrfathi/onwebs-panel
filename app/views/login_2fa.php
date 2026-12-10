<form method="post" action="/login/2fa" class="auth card">
  <img class="auth-logo" src="<?= h($brand['logo']) ?>" alt="">
  <h1>کد ورود دومرحله‌ای</h1>
  <p class="muted">کد ۶ رقمی برنامه‌ی Authenticator گوشی را وارد کنید.</p>
  <?= csrf_field() ?>
  <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9۰-۹ ]{6,7}" maxlength="7" required autofocus class="ltr code-input">
  <button class="btn primary wide">تأیید</button>
  <p class="small"><a href="/login">بازگشت</a></p>
</form>

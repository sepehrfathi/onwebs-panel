<div class="grid2">
  <form method="post" action="/security/password" class="card">
    <h2>تغییر رمز عبور</h2>
    <?= csrf_field() ?>
    <label>رمز فعلی<input type="password" name="current" autocomplete="current-password" required class="ltr"></label>
    <label>رمز جدید<input type="password" name="new" autocomplete="new-password" minlength="10" required class="ltr"></label>
    <label>تکرار رمز جدید<input type="password" name="repeat" autocomplete="new-password" minlength="10" required class="ltr"></label>
    <p class="muted small">دست‌کم ۱۰ نویسه، شامل حرف انگلیسی و عدد.</p>
    <button class="btn primary">ذخیره</button>
  </form>
  <div class="card">
    <h2>ورود دومرحله‌ای (TOTP)</h2>
    <?php if ($me['totp_enabled']): ?>
      <p class="ok-text">✓ فعال است.</p>
      <?php if ($me['role'] !== 'owner'): ?>
      <form method="post" action="/security/2fa" class="row"><?= csrf_field() ?><input type="hidden" name="a" value="disable">
        <input name="code" placeholder="کد فعلی" inputmode="numeric" maxlength="7" class="ltr short" required>
        <button class="btn danger">خاموش کردن</button></form>
      <?php else: ?><p class="muted small">برای مدیر سرور همیشه روشن می‌ماند. اگر گوشی را گم کردید، مدیر دیگری می‌تواند از «کاربران پنل» آن را ریست کند.</p><?php endif; ?>
    <?php elseif ($newSecret): ?>
      <p>این کد را با Google Authenticator یا هر برنامه‌ی TOTP اسکن کنید:</p>
      <?php if ($qr): ?><img class="qr" src="<?= h($qr) ?>" alt="QR"><?php endif; ?>
      <p class="small">یا دستی وارد کنید: <code class="ltr copy"><?= h(trim(chunk_split($newSecret, 4, ' '))) ?></code></p>
      <form method="post" action="/security/2fa" class="row"><?= csrf_field() ?><input type="hidden" name="a" value="confirm">
        <input name="code" placeholder="کد ۶ رقمی" inputmode="numeric" maxlength="7" class="ltr short" required autofocus>
        <button class="btn primary">فعال کن</button></form>
      <form method="post" action="/security/2fa"><?= csrf_field() ?><input type="hidden" name="a" value="cancel"><button class="linkish small">انصراف</button></form>
    <?php else: ?>
      <p class="muted">با ورود دومرحله‌ای، داشتن رمز به‌تنهایی برای ورود کافی نیست.</p>
      <form method="post" action="/security/2fa"><?= csrf_field() ?><input type="hidden" name="a" value="start"><button class="btn primary">راه‌اندازی</button></form>
    <?php endif; ?>
  </div>
</div>

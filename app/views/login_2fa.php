<div class="auth card">
  <img class="auth-logo" src="<?= h($brand['logo']) ?>" alt="">
  <h1>ورود دومرحله‌ای</h1>
  <?php if ($hasPasskey): ?>
  <form method="post" action="/login/2fa/passkey" class="pk-form" data-passkey="get"><?= csrf_field() ?>
    <p class="muted">برای تأیید، Passkey خود را استفاده کنید.</p>
    <button type="submit" class="btn primary wide pk-btn"><i class="ic ic-key"></i> تأیید با Passkey</button>
    <p class="pk-msg small" role="alert" hidden></p>
  </form>
  <?php endif; ?>
  <?php if ($hasPasskey && $hasTotp): ?><div class="or"><span>یا</span></div><?php endif; ?>
  <?php if ($hasTotp): ?>
  <form method="post" action="/login/2fa" class="stack-form">
    <p class="muted">کد ۶ رقمی برنامه‌ی Authenticator گوشی را وارد کنید.</p>
    <?= csrf_field() ?>
    <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9۰-۹ ]{6,7}" maxlength="7" required <?= $hasPasskey ? '' : 'autofocus' ?> class="ltr code-input">
    <button class="btn <?= $hasPasskey ? '' : 'primary' ?> wide">تأیید کد</button>
  </form>
  <?php endif; ?>
  <p class="small"><a href="/login">بازگشت</a></p>
</div>

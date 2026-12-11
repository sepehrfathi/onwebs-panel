<div class="auth card">
  <img class="auth-logo" src="<?= h($brand['logo']) ?>" alt="<?= h($brand['company']) ?>">
  <h1><?= role() === 'admin' ? 'ورود مدیر سرور' : 'ورود به پنل میزبانی' ?></h1>
  <form method="post" action="/login" class="stack-form">
    <?= csrf_field() ?>
    <label>نام کاربری<input name="username" autocomplete="username webauthn" required autofocus class="ltr" maxlength="64"></label>
    <label>رمز عبور<input type="password" name="password" autocomplete="current-password" required class="ltr"></label>
    <button class="btn primary wide">ورود</button>
  </form>
  <div class="or"><span>یا</span></div>
  <form method="post" action="/login/passkey" class="pk-form" data-passkey="get"><?= csrf_field() ?>
    <button type="submit" class="btn wide pk-btn"><i class="ic ic-key"></i> ورود با Passkey</button>
    <p class="pk-msg small" role="alert" hidden></p>
    <p class="muted small">با اثر انگشت، Face ID، قفل گوشی یا کلید امنیتی؛ بدون رمز و کد.</p>
  </form>
  <p class="muted small"><?= h($brand['name']) ?> · <?= h($brand['company']) ?><?php if ($brand['support']): ?><br><?= h($brand['support']) ?><?php endif; ?></p>
</div>

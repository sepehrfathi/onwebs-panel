<form method="post" action="/login" class="auth card">
  <img class="auth-logo" src="<?= h($brand['logo']) ?>" alt="<?= h($brand['company']) ?>">
  <h1><?= role() === 'admin' ? 'ورود مدیر سرور' : 'ورود به پنل میزبانی' ?></h1>
  <?= csrf_field() ?>
  <label>نام کاربری<input name="username" autocomplete="username" required autofocus class="ltr" maxlength="64"></label>
  <label>رمز عبور<input type="password" name="password" autocomplete="current-password" required class="ltr"></label>
  <button class="btn primary wide">ورود</button>
  <p class="muted small"><?= h($brand['name']) ?> · <?= h($brand['company']) ?><?php if ($brand['support']): ?><br><?= h($brand['support']) ?><?php endif; ?></p>
</form>

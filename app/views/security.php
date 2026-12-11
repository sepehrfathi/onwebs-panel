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
      <?php if ($me['role'] !== 'owner' || $passkeys): ?>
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

<div class="card passkeys">
  <div class="row between"><h2>Passkeyها <span class="muted small">(<?= fa(count($passkeys)) ?> از <?= fa(PASSKEY_MAX) ?>)</span></h2></div>
  <p class="muted">با Passkey بدون رمز و کد وارد می‌شوید: اثر انگشت، Face ID، قفل گوشی یا کلید امنیتی (مثل YubiKey). جعل‌شدنی نیست و روی سایت‌های تقلبی کار نمی‌کند. هر Passkey فقط روی همین آدرس (<span class="ltr"><?= h($_SERVER['HTTP_HOST'] ?? '') ?></span>) معتبر است.</p>
  <?php if ($passkeys): ?>
  <div class="table-wrap"><table>
    <thead><tr><th>نام</th><th>ساخته‌شده</th><th>آخرین استفاده</th><th></th></tr></thead>
    <tbody><?php foreach ($passkeys as $p): ?>
      <tr><td><i class="ic ic-key"></i> <strong><?= h($p['name']) ?></strong></td><td><?= jdate($p['created']) ?></td>
        <td><?= $p['last_used'] ? jdate($p['last_used']) . ' <span class="muted small ltr">' . h((string)$p['last_ip']) . '</span>' : '<span class="muted">هنوز نه</span>' ?></td>
        <td class="acts">
          <details class="acts-menu"><summary class="btn small">تغییر نام</summary><div class="stack">
            <form method="post" action="/security/passkey" class="row inline"><?= csrf_field() ?><input type="hidden" name="a" value="rename"><input type="hidden" name="id" value="<?= (int)$p['id'] ?>">
              <input name="name" value="<?= h($p['name']) ?>" maxlength="40" required><button class="btn small">ذخیره</button></form></div></details>
          <form method="post" action="/security/passkey"><?= csrf_field() ?><input type="hidden" name="a" value="delete"><input type="hidden" name="id" value="<?= (int)$p['id'] ?>">
            <button class="btn small danger" data-confirm="Passkey «<?= h($p['name']) ?>» حذف شود؟ با آن دیگر نمی‌شود وارد شد.">حذف</button></form></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
  <?php if (count($passkeys) < PASSKEY_MAX): ?>
  <form method="post" action="/security/passkey" class="pk-form pk-add" data-passkey="create"><?= csrf_field() ?>
    <h3>افزودن Passkey</h3>
    <div class="row">
      <label>نام (برای شناختن)<input name="name" maxlength="40" required placeholder="مثلاً آیفون، مک‌بوک، YubiKey"></label>
      <label>رمز عبور فعلی (برای تأیید)<input type="password" name="password" autocomplete="current-password" required class="ltr"></label>
    </div>
    <button type="submit" class="btn primary pk-btn"><i class="ic ic-key"></i> ساخت Passkey</button>
    <p class="pk-msg small" role="alert" hidden></p>
  </form>
  <?php else: ?><p class="muted small">به سقف <?= fa(PASSKEY_MAX) ?> Passkey رسیده‌اید؛ برای افزودن، یکی را حذف کنید.</p><?php endif; ?>
  <?php if ($me['role'] === 'owner'): ?><p class="muted small">برای مدیر، دست‌کم یکی از این دو لازم است: یک Passkey یا کد Authenticator. با داشتن Passkey می‌توانید کد Authenticator را خاموش کنید. اگر همه را گم کردید: <span class="ltr">reset-2fa</span> روی سرور.</p><?php endif; ?>
</div>


<?php require __DIR__ . '/_acct_tabs.php';
$ai_ = account_info($acct); ?>
<?php if (role() === 'admin' && empty($ai_['system'])): ?>
<div class="card row between">
  <div><strong>دسترسی ترمینال مشتری:</strong> <?= !empty($ai_['terminal']) ? '<span class="badge good">باز</span>' : '<span class="badge">بسته</span>' ?>
    <span class="muted small">پیش‌فرض بسته است؛ ترمینال فقط مال مدیر است مگر اینجا برای این اکانت باز کنید.</span></div>
  <form method="post" action="/terminal"><?= csrf_field() ?><input type="hidden" name="acct" value="<?= h($acct) ?>"><input type="hidden" name="back" value="<?= h($base) ?>/terminal">
    <?php if (!empty($ai_['terminal'])): ?><button name="enabled" value="0" class="btn small danger" data-confirm="دسترسی ترمینال مشتری بسته شود؟ ترمینال‌های باز او هم همین الان بسته می‌شوند.">بستن برای مشتری</button>
    <?php else: ?><button name="enabled" value="1" class="btn small" data-confirm="مشتری این اکانت بتواند ترمینال باز کند؟">باز کردن برای مشتری</button><?php endif; ?></form>
</div>
<?php endif; ?>
<?php if ($ticket): ?>
<div class="card">
  <div class="row between"><h2>ترمینال <span class="ltr muted small"><?= h($acct) ?>@<?= h(gethostname() ?: 'server') ?></span></h2>
    <span class="muted small">با کاربر <span class="ltr"><?= h($acct) ?></span> (نه root) · بعد از ۱۵ دقیقه بی‌کاری بسته می‌شود · همه‌چیز ثبت می‌شود</span></div>
  <link rel="stylesheet" href="/assets/xterm/xterm.css?v=<?= PANEL_VERSION ?>">
  <div id="term" class="term-box" data-ticket="<?= h($ticket) ?>"></div>
  <script src="/assets/xterm/xterm.js?v=<?= PANEL_VERSION ?>"></script>
  <script src="/assets/xterm/addon-fit.js?v=<?= PANEL_VERSION ?>"></script>
  <script src="/assets/term.js?v=<?= PANEL_VERSION ?>"></script>
  <p class="muted small">Node و npm در دسترس است (<span class="ltr">node -v</span>). برای اپ‌ها از تب Node.js استفاده کنید؛ پروسه‌هایی که اینجا اجرا می‌کنید با بستن ترمینال بسته می‌شوند.</p>
</div>
<?php else: ?>
<div class="card narrow">
  <h2>باز کردن ترمینال</h2>
  <p>ترمینال با کاربر همین اکانت (<span class="ltr"><?= h($acct) ?></span>) و فقط با دسترسی به فایل‌های همین اکانت باز می‌شود؛ دسترسی root ندارد. محدودیت رم و CPU پکیج روی آن هم اعمال می‌شود.</p>
  <?php if (!$has2fa && !$hasPasskey): ?>
    <div class="alert warn">برای استفاده از ترمینال، ابتدا در <a href="/security">امنیت حساب</a> یک Passkey بسازید یا ورود دومرحله‌ای را فعال کنید.</div>
  <?php else: ?>
    <?php if ($hasPasskey): ?>
    <form method="post" action="<?= h($base) ?>/terminal/passkey" class="pk-form" data-passkey="get"><?= csrf_field() ?>
      <button type="submit" class="btn primary wide pk-btn"><i class="ic ic-key"></i> باز کردن ترمینال با Passkey</button>
      <p class="pk-msg small" role="alert" hidden></p></form>
    <?php endif; ?>
    <?php if ($hasPasskey && $has2fa): ?><div class="or"><span>یا</span></div><?php endif; ?>
    <?php if ($has2fa): ?>
    <form method="post" action="<?= h($base) ?>/terminal"><?= csrf_field() ?>
      <label>کد ۶ رقمی برنامه‌ی Authenticator<input name="code" class="code-input ltr" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required <?= $hasPasskey ? '' : 'autofocus' ?>></label>
      <button class="btn <?= $hasPasskey ? '' : 'primary' ?> wide">باز کردن ترمینال با کد</button></form>
    <?php endif; ?>
  <?php endif; ?>
</div>
<?php endif; ?>

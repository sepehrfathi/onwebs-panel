<?php require __DIR__ . '/_acct_tabs.php'; ?>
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
  <?php if (!$has2fa): ?>
    <div class="alert warn">برای استفاده از ترمینال، ابتدا <a href="/security">ورود دومرحله‌ای</a> حسابتان را فعال کنید.</div>
  <?php else: ?>
    <form method="post" action="<?= h($base) ?>/terminal"><?= csrf_field() ?>
      <label>کد ۶ رقمی برنامه‌ی Authenticator<input name="code" class="code-input ltr" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required autofocus></label>
      <button class="btn primary wide">باز کردن ترمینال</button></form>
  <?php endif; ?>
</div>
<?php endif; ?>

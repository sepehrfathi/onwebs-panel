<?php $srvBack = $back; require __DIR__ . '/_srv_switch.php'; ?>
<div class="card">
  <h2>سرور «<?= h(cur_server_label()) ?>» پاسخ نداد</h2>
  <div class="alert error"><?= h($err) ?></div>
  <p class="muted">با دکمه‌های بالا به سرور دیگری بروید، یا چند لحظه‌ی دیگر دوباره امتحان کنید.</p>
  <a class="btn" href="<?= h($back) ?>">تلاش دوباره</a>
</div>

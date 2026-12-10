<?php require __DIR__ . '/_acct_tabs.php'; ?>
<?php if ($jobs === null): ?>
  <div class="card"><p class="muted">کرون‌های این اکانت سیستمی در فایل‌های <code class="ltr">/etc/cron.d</code> تعریف شده و از اینجا ویرایش نمی‌شود.</p></div>
<?php else: ?>
<form method="post" class="card"><?= csrf_field() ?><input type="hidden" name="do" value="add">
  <h2>کرون‌جاب جدید</h2>
  <div class="row">
    <label>زمان‌بندی<select data-fill="schedule" class="short">
      <option value="">دلخواه…</option><option value="*/5 * * * *">هر ۵ دقیقه</option><option value="*/15 * * * *">هر ۱۵ دقیقه</option>
      <option value="0 * * * *">هر ساعت</option><option value="0 3 * * *">هر روز ساعت ۳</option><option value="0 4 * * 6">هر شنبه ساعت ۴</option></select></label>
    <label>عبارت کرون<input name="schedule" id="schedule" class="ltr short" placeholder="*/5 * * * *" required></label>
  </div>
  <label>فرمان<input name="command" class="ltr" required placeholder="/usr/bin/php ~/public_html/cron.php"></label>
  <p class="muted small">فرمان با کاربر خود سایت (<span class="ltr"><?= h($acct) ?></span>) اجرا می‌شود. PHP: <code class="ltr">/usr/bin/php8.3</code> یا <code class="ltr">/usr/bin/php7.4</code>.</p>
  <button class="btn primary">افزودن</button>
</form>
<div class="card">
  <h2>کرون‌جاب‌ها</h2>
  <div class="table-wrap"><table><tbody>
  <?php foreach ($jobs as $i => $j): ?>
    <tr><td class="ltr"><code><?= h($j) ?></code></td>
      <td><form method="post"><?= csrf_field() ?><input type="hidden" name="do" value="delete"><input type="hidden" name="i" value="<?= (int)$i ?>"><button class="btn small danger" data-confirm="حذف شود؟">حذف</button></form></td></tr>
  <?php endforeach; ?>
  <?php if (!$jobs): ?><tr><td class="muted">کرون‌جابی ندارید.</td></tr><?php endif; ?>
  </tbody></table></div>
</div>
<?php endif; ?>

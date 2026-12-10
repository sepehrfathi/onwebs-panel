<div class="card">
  <h2>بکاپ شبانه‌ی سرور</h2>
  <p class="muted">مسیر <code class="ltr">/var/backups/onwebs</code> — هر شب ۳:۳۰، نگهداری ۱۴ روز (ایمیل ۷ روز). بکاپ هر اکانت از صفحه‌ی همان اکانت دانلود می‌شود.</p>
  <div class="table-wrap"><table>
    <thead><tr><th>تاریخ</th><th>حجم کل</th><th>فایل‌ها</th></tr></thead>
    <tbody>
    <?php foreach ($b['days'] as $d): ?>
      <tr><td><?= jdate($d['date'], false) ?></td><td><?= size_fa($d['total']) ?></td>
        <td class="small ltr"><?php foreach ($d['files'] as $f): ?><span class="chip"><?= h($f['file']) ?> · <?= h(size_fa($f['size'])) ?></span><?php endforeach; ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <h3>لاگ بکاپ</h3>
  <pre class="log ltr"><?= h(implode("\n", $b['log'])) ?></pre>
</div>

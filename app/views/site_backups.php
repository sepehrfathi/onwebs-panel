<?php require __DIR__ . '/_acct_tabs.php'; ?>
<div class="card">
  <h2>بکاپ‌های شبانه</h2>
  <p class="muted">هر شب ساعت ۳:۳۰ از فایل‌ها و دیتابیس‌ها بکاپ گرفته می‌شود و ۱۴ روز نگه داشته می‌شود.</p>
  <?php foreach ($days as $day): if (!$day['files']) continue; ?>
    <h3><?= jdate($day['date'], false) ?></h3>
    <div class="table-wrap"><table><tbody>
    <?php foreach ($day['files'] as $f): ?>
      <tr><td class="ltr"><?= h($f['file']) ?></td><td><?= size_fa($f['size']) ?></td>
        <td><form method="post"><?= csrf_field() ?><input type="hidden" name="date" value="<?= h($day['date']) ?>"><input type="hidden" name="file" value="<?= h($f['file']) ?>"><button class="btn small" data-busy="در حال آماده‌سازی…">دانلود</button></form></td></tr>
    <?php endforeach; ?>
    </tbody></table></div>
  <?php endforeach; ?>
  <?php if (!array_filter($days, fn($d) => $d['files'])): ?><p class="muted">هنوز بکاپی برای این اکانت ثبت نشده.</p><?php endif; ?>
</div>

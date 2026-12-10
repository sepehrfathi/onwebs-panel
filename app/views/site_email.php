<?php require __DIR__ . '/_acct_tabs.php'; ?>
<div class="card">
  <h2>صندوق‌های ایمیل</h2>
  <div class="alert warn">مدیریت ایمیل از این پنل به‌زودی فعال می‌شود. فعلاً فقط فهرست صندوق‌ها نمایش داده می‌شود.</div>
  <?php foreach ($boxes as $dom => $list): ?>
    <h3 class="ltr"><?= h($dom) ?></h3>
    <?php if ($list): ?>
      <div class="table-wrap"><table><tbody>
      <?php foreach ($list as $b): ?><tr><td class="ltr"><?= h($b['email']) ?></td><td><?= size_fa($b['bytes']) ?> <?= $b['quota_mb'] ? '/ ' . size_fa($b['quota_mb'] * 1048576) : '' ?></td><td><?= $b['active'] ? '<span class="badge good">فعال</span>' : '<span class="badge bad">غیرفعال</span>' ?></td></tr><?php endforeach; ?>
      </tbody></table></div>
    <?php else: ?><p class="muted">صندوقی ندارد.</p><?php endif; ?>
  <?php endforeach; ?>
  <p class="muted small">ورود به ایمیل: <a href="<?= h(webmail_url()) ?>" target="_blank" rel="noopener" class="ltr"><?= h(preg_replace('#^https://#', '', webmail_url())) ?></a> — تنظیم برنامه‌ها: IMAP ‎993‎ و SMTP ‎465‎ (SSL).</p>
</div>

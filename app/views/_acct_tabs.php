<?php if (!empty($isOwner) || (role() === 'admin')): $tabs = ['home' => ['', 'خلاصه'], 'files' => ['/files', 'فایل‌ها'], 'databases' => ['/databases', 'دیتابیس'], 'email' => ['/email', 'ایمیل'], 'cron' => ['/cron', 'کرون'], 'logs' => ['/logs', 'لاگ'], 'backups' => ['/backups', 'بکاپ']]; ?>
<div class="acct-head">
  <div><strong><?= h($a['label'] ?? $acct) ?></strong> <span class="ltr muted"><?= h($acct) ?></span>
    <?php if (!empty($a['suspended'])): ?><span class="badge bad">تعلیق</span><?php endif; ?>
    <?php if (!empty($a['system'])): ?><span class="badge">سیستمی</span><?php endif; ?></div>
  <nav class="tabs"><?php foreach ($tabs as $k => [$p, $l]): ?><a href="<?= h($base . $p) ?>" class="<?= $tab === $k ? 'on' : '' ?>"><?= $l ?></a><?php endforeach; ?></nav>
</div>
<?php endif; ?>

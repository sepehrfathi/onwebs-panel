<?php
// Top lists of visit analytics (pages, referrers, browsers, 404s). Needs $tops: ['p' => [[key, n], ...], 'r' => …, 'b' => …, 'e' => …].
// Shared by the per-domain usage page of an account and (v1.6 part C) the per-site page of server.json sites.
?>
<div class="grid2">
  <?php foreach (['p' => 'صفحه‌های پربازدید', 'r' => 'از کجا آمده‌اند (ارجاع‌دهنده)', 'b' => 'مرورگرها', 'e' => 'صفحه‌های پیدانشده (۴۰۴)'] as $k_ => $title_): $list_ = $tops[$k_] ?? []; ?>
  <div class="card"><h2><?= $title_ ?></h2>
    <?php if (!$list_): ?><p class="muted">هنوز داده‌ای نیست.</p><?php else: ?><ul class="toplist">
      <?php foreach ($list_ as [$key_, $n_]): ?><li><span class="<?= $k_ === 'b' ? '' : 'ltr' ?>"><?= h((string)$key_) ?></span><span><?= fa(number_format((int)$n_)) ?></span></li><?php endforeach; ?></ul><?php endif; ?>
  </div>
  <?php endforeach; ?>
</div>

<?php require __DIR__ . '/_acct_tabs.php'; ?>
<div class="card">
  <div class="chips">
    <?php foreach ($list as $k => $sz): ?><a class="chip-link <?= $k === $name ? 'on' : '' ?>" href="<?= h($base . '/logs?name=' . rawurlencode($k)) ?>"><span class="ltr"><?= h($k) ?></span> <small><?= size_fa($sz) ?></small></a><?php endforeach; ?>
    <?php if (!$list): ?><p class="muted">لاگی پیدا نشد.</p><?php endif; ?>
  </div>
  <?php if ($lines !== null): ?><pre class="log ltr"><?= h(implode("\n", $lines)) ?: '(خالی)' ?></pre><p class="muted small">۳۰۰ خط آخر</p><?php endif; ?>
</div>

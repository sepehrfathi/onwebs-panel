<div class="stat">
  <div class="stat-label">فضای دیسک</div>
  <?php if (!empty($a['disk_total'])): ?>
    <div class="stat-value"><?= size_fa($a['disk_used']) ?> <span class="muted">از <?= size_fa($a['disk_total']) ?></span></div>
    <meter min="0" max="100" low="70" high="90" optimum="10" value="<?= pct($a['disk_used'], $a['disk_total']) ?>"></meter>
  <?php else: ?>
    <div class="stat-value"><?= size_fa($a['disk_used']) ?> <span class="muted">بدون سقف</span></div>
  <?php endif; ?>
</div>

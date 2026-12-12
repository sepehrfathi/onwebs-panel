<?php
// Whole-server network traffic (public interfaces): 24h / 7d / 30d charts and Jalali-month totals. Needs $net (helper metrics.net).
$jMonths = ['فروردین', 'اردیبهشت', 'خرداد', 'تیر', 'مرداد', 'شهریور', 'مهر', 'آبان', 'آذر', 'دی', 'بهمن', 'اسفند'];
$netMonths = [];
foreach ($net['days'] as [$d_, $rx_, $tx_]) {
    [$gy, $gm, $gd] = array_map('intval', explode('-', $d_));
    [$jy, $jm] = g2j($gy, $gm, $gd);
    $k_ = sprintf('%04d-%02d', $jy, $jm);
    $netMonths[$k_] ??= ['y' => $jy, 'm' => $jm, 'rx' => 0, 'tx' => 0, 'from' => $d_];
    $netMonths[$k_]['rx'] += $rx_; $netMonths[$k_]['tx'] += $tx_;
}
krsort($netMonths);
[$cjy, $cjm] = g2j((int)date('Y'), (int)date('n'), (int)date('j'));
$curKey = sprintf('%04d-%02d', $cjy, $cjm);
$netCur = $netMonths[$curKey] ?? ['rx' => 0, 'tx' => 0, 'from' => date('Y-m-d')];
$since = $net['since'] ? (int)$net['since'] : null;
$monthMax = 1; foreach ($netMonths as $m_) $monthMax = max($monthMax, $m_['rx'] + $m_['tx']);
$netWins = [['h24', '۲۴ ساعت اخیر', 'نیم‌ساعتی', 'line'], ['d7', '۷ روز اخیر', 'سه‌ساعتی', 'bar'], ['d30', '۳۰ روز اخیر', 'روزانه', 'bar']];
// a month counts from day 1, except the month collection started in (counted from that moment)
$sinceKey = null;
if ($since) { [$sy_, $sm_, $sd_] = g2j((int)date('Y', $since), (int)date('n', $since), (int)date('j', $since)); $sinceKey = $sd_ > 1 ? sprintf('%04d-%02d', $sy_, $sm_) : null; }
$curPartial = $sinceKey === $curKey;
?>
<div class="card net-card">
  <div class="row between"><h2>ترافیک کل سرور (ورودی و خروجی)</h2>
    <span class="muted small">کارت شبکه‌ی <span class="ltr"><?= h(implode('، ', $net['ifaces'])) ?></span> · همه‌ی سایت‌ها، ایمیل، بکاپ و آپدیت‌ها</span></div>
  <div class="net-month">
    <div class="kpi"><span>این ماه · <?= h($jMonths[$cjm - 1] . ' ' . fa($cjy)) ?></span><b><?= size_fa($netCur['rx'] + $netCur['tx']) ?></b>
      <small>ورودی <?= size_fa($netCur['rx']) ?> · خروجی <?= size_fa($netCur['tx']) ?></small>
      <small class="muted">از <?= $curPartial ? h(jdate($since)) . ' (شروع جمع‌آوری)' : '۱ ' . h($jMonths[$cjm - 1]) ?> تا الان؛ ماه بعد از ۱ <?= h($jMonths[$cjm % 12]) ?> از صفر</small></div>
    <?php foreach ($netWins as [$k_, $lab_]): $w_ = $net[$k_]; ?>
    <div class="kpi"><span><?= h($lab_) ?></span><b><?= size_fa($w_['rx'] + $w_['tx']) ?></b><small>ورودی <?= size_fa($w_['rx']) ?> · خروجی <?= size_fa($w_['tx']) ?></small></div>
    <?php endforeach; ?>
  </div>
  <?php if ($since): ?><p class="muted small">جمع‌آوری ترافیک کل سرور از <?= h(jdate($since)) ?> است؛ قبل از آن عددی ثبت نشده و نمودارها و جمع‌ها فقط از همین تاریخ به بعد را نشان می‌دهند.</p><?php endif; ?>
  <div class="grid2 charts tight">
  <?php foreach ($netWins as [$k_, $lab_, $res_, $type_]): $w_ = $net[$k_]; ?>
    <div class="net-chart"><div class="row between"><h3><?= h($lab_) ?> <span class="muted small">(<?= h($res_) ?>)</span></h3>
      <span class="small"><b><?= size_fa($w_['rx'] + $w_['tx']) ?></b> <span class="muted">کل</span></span></div>
      <?= chart_svg($w_['rows'], [['col' => 1, 'label' => 'ورودی (دریافت)', 'cls' => 3, 'area' => $type_ === 'line'], ['col' => 2, 'label' => 'خروجی (ارسال)', 'cls' => 1, 'area' => $type_ === 'line']],
        ['kind' => 'bytes', 'bucket' => $w_['bucket'], 'span' => $w_['span'], 'type' => $type_, 'h' => 190]) ?>
    </div>
  <?php endforeach; ?>
  </div>
  <h3>ماه‌های شمسی</h3>
  <div class="table-wrap"><table class="net-months">
    <thead><tr><th>ماه</th><th>ورودی</th><th>خروجی</th><th>جمع</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($netMonths as $k_ => $m_): $t_ = $m_['rx'] + $m_['tx']; ?>
      <tr><td><strong><?= h($jMonths[$m_['m'] - 1] . ' ' . fa($m_['y'])) ?></strong><?= $k_ === $curKey ? ' <span class="badge">جاری</span>' : '' ?>
          <?php if ($k_ === $sinceKey): ?><div class="muted small">ناقص: از <?= h(jdate($since, false)) ?></div><?php endif; ?></td>
        <td><?= size_fa($m_['rx']) ?></td><td><?= size_fa($m_['tx']) ?></td><td><b><?= size_fa($t_) ?></b></td>
        <td class="net-bar"><div class="hbar"><span class="w<?= (int)(round($t_ * 20 / $monthMax) * 5) ?>"></span></div></td></tr>
    <?php endforeach; ?>
    <?php if (!$netMonths): ?><tr><td colspan="5" class="muted">هنوز داده‌ای نیست.</td></tr><?php endif; ?>
    </tbody>
  </table></div>
</div>

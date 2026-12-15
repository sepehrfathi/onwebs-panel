<?php
// v1.6 part C: combined charts of the all-servers overview, one line (or bar) per server, colors k1…k9 in server order.
// Needs $servers (overall()). Servers that did not answer have no series.
$ok_ = array_values(array_filter($servers, fn($s) => $s['ok']));
$ser_ = fn(string $suffix = '') => array_map(fn($i, $s) => ['col' => $i + 1, 'label' => (string)$s['label'] . $suffix, 'cls' => $s['idx'] % 9 + 1], array_keys($ok_), $ok_);
$cpu_ = ov_rows($ok_, fn($s) => array_map(fn($r) => [(int)$r[0], $r[1]], $s['data']['series'] ?? []));
$ram_ = ov_rows($ok_, fn($s) => array_map(fn($r) => [(int)$r[0], !empty($r[3]) && $r[2] !== null ? $r[2] * 100 / $r[3] : null], $s['data']['series'] ?? []));
$net_ = ov_rows($ok_, fn($s) => array_map(fn($r) => [(int)$r[0], $r[4] === null && $r[5] === null ? null : (float)$r[4] + (float)$r[5]], $s['data']['series'] ?? []));
$vis_ = ov_rows($ok_, fn($s) => array_map(fn($r) => [strtotime($r[0] . ' 12:00'), (int)$r[1]], $s['data']['vdays'] ?? []));
$nday_ = ov_rows($ok_, fn($s) => array_map(fn($r) => [strtotime($r[0] . ' 12:00'), (int)$r[1] + (int)$r[2]], array_slice($s['data']['net_days'] ?? [], -30)));
?>
<?php if ($ok_): ?>
<div class="grid2 charts">
  <div class="card"><h2>CPU همه‌ی سرورها <span class="muted small">(۲۴ ساعت، ٪ کل پردازنده)</span></h2><?= chart_svg($cpu_, $ser_(), ['kind' => 'pct', 'bucket' => 900, 'span' => 86400, 'max' => 100]) ?></div>
  <div class="card"><h2>رم همه‌ی سرورها <span class="muted small">(۲۴ ساعت، ٪ رم هر سرور)</span></h2><?= chart_svg($ram_, $ser_(), ['kind' => 'pct', 'bucket' => 900, 'span' => 86400, 'max' => 100]) ?></div>
  <div class="card"><h2>شبکه به تفکیک سرور <span class="muted small">(۲۴ ساعت، ورودی + خروجی)</span></h2><?= chart_svg($net_, $ser_(), ['kind' => 'rate', 'bucket' => 900, 'span' => 86400]) ?></div>
  <div class="card"><h2>شبکه‌ی روزانه <span class="muted small">(۳۰ روز، ورودی + خروجی)</span></h2><?= chart_svg($nday_, $ser_(), ['kind' => 'bytes', 'bucket' => 86400, 'type' => 'bar', 'span' => 30 * 86400]) ?></div>
  <div class="card"><h2>بازدید روزانه‌ی همه‌ی سرورها <span class="muted small">(۳۰ روز، بازدید صفحه)</span></h2><?= chart_svg($vis_, $ser_(), ['kind' => 'count', 'bucket' => 86400, 'type' => 'bar', 'span' => 30 * 86400]) ?></div>
</div>
<?php endif; ?>

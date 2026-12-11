<?php
// Server-side SVG charts (no JS library, no CDN; CSP-safe: colors come from classes in app.css, tooltips are <title>).
declare(strict_types=1);

function jshort(int $ts): string {
    [$y, $m, $d] = g2j((int)date('Y', $ts), (int)date('n', $ts), (int)date('j', $ts));
    return fa($m . '/' . $d);
}

function fmt_val(?float $v, string $kind): string {
    if ($v === null) return '—';
    return match ($kind) {
        'pct' => fa(number_format($v, $v < 10 ? 1 : 0)) . '٪',
        'bytes' => size_fa((int)round($v)),
        'rate' => size_fa((int)round($v)) . '/ث',
        'load' => fa(number_format($v, 2)),
        default => fa(number_format($v)),
    };
}

/**
 * $rows: [[ts, c1, c2, ...], ...]; $series: [['col' => 1, 'label' => '…', 'cls' => 1, 'area' => true, 'scale' => 1.0], ...]
 * $o: kind (pct|bytes|rate|count|load), bucket (s), max (y max, optional), type (line|bar), span (s, for x labels), h
 */
function chart_svg(array $rows, array $series, array $o): string {
    $W = 600; $H = $o['h'] ?? 210; $L = 70; $R = 10; $T = 12; $B = 24;
    $pw = $W - $L - $R; $ph = $H - $T - $B;
    $kind = $o['kind'] ?? 'count';
    $type = $o['type'] ?? 'line';
    $bucket = (int)($o['bucket'] ?? 300);
    if (!$rows) {
        return '<div class="chart-empty">هنوز داده‌ای جمع نشده؛ نمودار از چند دقیقه‌ی بعد پر می‌شود.</div>';
    }
    $t0 = (int)$rows[0][0]; $t1 = (int)end($rows)[0];
    if (!empty($o['span'])) { $t1 = max($t1, (int)(floor(time() / $bucket) * $bucket)); $t0 = min($t0, $t1 - (int)$o['span'] + $bucket); }
    if ($t1 <= $t0) $t1 = $t0 + $bucket;
    $max = (float)($o['max'] ?? 0);
    if (!$max) {
        foreach ($rows as $r) foreach ($series as $s) { $v = $r[$s['col']] ?? null; if ($v !== null) $max = max($max, (float)$v * ($s['scale'] ?? 1)); }
        $max = $max > 0 ? nice_max($max) : 1;
    }
    $x = fn(int $t) => $L + ($t - $t0) / ($t1 - $t0) * $pw;
    $y = fn(float $v) => $T + $ph - min(1, $v / $max) * $ph;
    $out = '<svg class="chart" viewBox="0 0 ' . $W . ' ' . $H . '" role="img" xmlns="http://www.w3.org/2000/svg">';
    for ($i = 0; $i <= 4; $i++) {
        $yy = $T + $ph * $i / 4;
        $out .= '<line class="grid" x1="' . $L . '" x2="' . ($W - $R) . '" y1="' . round($yy, 1) . '" y2="' . round($yy, 1) . '"/>';
        $out .= '<text class="yl" x="' . ($L - 6) . '" y="' . round($yy + 4, 1) . '" text-anchor="end">' . h(fmt_val($max * (4 - $i) / 4, $kind)) . '</text>';
    }
    $span = $t1 - $t0;
    for ($i = 0; $i <= 5; $i++) {
        $t = (int)($t0 + $span * $i / 5);
        $lab = $span <= 2 * 86400 ? fa(date('H:i', $t)) : jshort($t);
        $out .= '<text class="xl" x="' . round($x($t), 1) . '" y="' . ($H - 6) . '" text-anchor="' . ($i === 0 ? 'start' : ($i === 5 ? 'end' : 'middle')) . '">' . h($lab) . '</text>';
    }
    if ($type === 'bar') {
        $n = count($series);
        $bw = max(1.5, $pw / max(1, ($t1 - $t0) / $bucket + 1) * .8 / $n);
        foreach ($rows as $r) foreach ($series as $k => $s) {
            $v = $r[$s['col']] ?? null;
            if ($v === null) continue;
            $v = (float)$v * ($s['scale'] ?? 1);
            $xx = $x((int)$r[0]) - $bw * $n / 2 + $k * $bw;
            $out .= '<rect class="b' . $s['cls'] . '" x="' . round($xx, 1) . '" y="' . round($y($v), 1) . '" width="' . round($bw, 1) . '" height="' . round($T + $ph - $y($v), 1) . '"/>';
        }
    } else {
        foreach ($series as $s) {
            $segs = []; $cur = []; $prev = null;
            foreach ($rows as $r) {
                $v = $r[$s['col']] ?? null;
                if ($v === null || ($prev !== null && $r[0] - $prev > 2.5 * $bucket)) { if ($cur) $segs[] = $cur; $cur = []; }
                if ($v !== null) $cur[] = [$x((int)$r[0]), $y((float)$v * ($s['scale'] ?? 1))];
                $prev = $r[0];
            }
            if ($cur) $segs[] = $cur;
            foreach ($segs as $seg) {
                $d = '';
                foreach ($seg as $j => [$px, $py]) $d .= ($j ? 'L' : 'M') . round($px, 1) . ' ' . round($py, 1);
                if (!empty($s['area']) && count($seg) > 1) {
                    $out .= '<path class="a' . $s['cls'] . '" d="' . $d . 'L' . round(end($seg)[0], 1) . ' ' . ($T + $ph) . 'L' . round($seg[0][0], 1) . ' ' . ($T + $ph) . 'Z"/>';
                }
                $out .= '<path class="s' . $s['cls'] . '" d="' . $d . '"/>';
                if (count($seg) === 1) $out .= '<circle class="p' . $s['cls'] . '" cx="' . round($seg[0][0], 1) . '" cy="' . round($seg[0][1], 1) . '" r="2.5"/>';
            }
        }
    }
    // hover targets with native tooltips
    $cw = max(2, $pw / max(1, count($rows)));
    foreach ($rows as $r) {
        $t = (int)$r[0];
        $tip = ($span <= 2 * 86400 ? fa(date('H:i', $t)) : jdate($t, $bucket < 86400));
        foreach ($series as $s) $tip .= "\n" . $s['label'] . ': ' . fmt_val(isset($r[$s['col']]) ? (float)$r[$s['col']] * ($s['scale'] ?? 1) : null, $kind);
        $out .= '<rect class="hit" x="' . round($x($t) - $cw / 2, 1) . '" y="' . $T . '" width="' . round($cw, 1) . '" height="' . $ph . '"><title>' . h($tip) . '</title></rect>';
    }
    $out .= '</svg>';
    $leg = '<div class="legend">';
    foreach ($series as $s) $leg .= '<span><i class="k' . $s['cls'] . '"></i>' . h($s['label']) . '</span>';
    return '<div class="chart-wrap">' . $out . $leg . '</div></div>';
}

function nice_max(float $v): float {
    $e = 10 ** floor(log10($v));
    foreach ([1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10] as $m) if ($m * $e >= $v) return $m * $e;
    return 10 * $e;
}

/** Tiny inline sparkline. */
/** Small area chart for a list row or card; empty series draw a flat baseline so rows line up. */
function row_spark(?array $vals, int $cls = 1, ?float $max = null, string $extra = '', string $tip = ''): string {
    $vals = array_values(array_map('floatval', $vals ?? []));
    if (count($vals) < 2) $vals = [0, 0];
    $max = $max ?: (max($vals) ?: 1);
    $n = count($vals); $d = '';
    foreach ($vals as $i => $v) $d .= ($i ? 'L' : 'M') . round($i / ($n - 1) * 200, 1) . ' ' . round(46 - min(1, $v / $max) * 42, 1);
    return '<svg class="rspark ' . $extra . '" viewBox="0 0 200 48" preserveAspectRatio="none" role="img">' . ($tip !== '' ? '<title>' . h($tip) . '</title>' : '')
        . '<path class="a' . $cls . '" d="' . $d . 'L200 48L0 48Z"/><path class="s' . $cls . '" d="' . $d . '"/></svg>';
}

/** Trend arrow comparing the second half of a series with the first half. */
function trend(?array $vals): string {
    $vals = $vals ?? []; $n = count($vals);
    if ($n < 4) return '';
    $a = array_sum(array_slice($vals, 0, intdiv($n, 2))); $b = array_sum(array_slice($vals, intdiv($n, 2)));
    if ($a == 0) return $b > 0 ? '<span class="trend up">▲ تازه</span>' : '';
    $p = ($b - $a) / $a * 100;
    if (abs($p) < 5) return '<span class="trend">≈</span>';
    return '<span class="trend ' . ($p > 0 ? 'up' : 'down') . '">' . ($p > 0 ? '▲ ' : '▼ ') . fa(number_format(abs($p), 0)) . '٪</span>';
}

function spark_svg(array $vals, int $cls = 1, ?float $max = null): string {
    $vals = array_values(array_filter($vals, fn($v) => $v !== null));
    if (count($vals) < 2) return '';
    $max = $max ?: (max($vals) ?: 1);
    $n = count($vals); $d = '';
    foreach ($vals as $i => $v) $d .= ($i ? 'L' : 'M') . round($i / ($n - 1) * 120, 1) . ' ' . round(28 - min(1, $v / $max) * 26, 1);
    return '<svg class="spark" viewBox="0 0 120 30" preserveAspectRatio="none"><path class="a' . $cls . '" d="' . $d . 'L120 30L0 30Z"/><path class="s' . $cls . '" d="' . $d . '"/></svg>';
}

function range_tabs(string $base, string $cur, string $extra = ''): string {
    $o = '<nav class="tabs ranges">';
    foreach (['24h' => '۲۴ ساعت', '7d' => '۷ روز', '30d' => '۳۰ روز', '365d' => 'یک سال'] as $k => $l) {
        $o .= '<a class="' . ($k === $cur ? 'on' : '') . '" href="' . h($base . '?range=' . $k . $extra) . '">' . $l . '</a>';
    }
    return $o . '</nav>';
}

function days_fa(?int $d): string {
    if ($d === null) return '—';
    if ($d > 3650) return 'بیش از ۱۰ سال';
    if ($d > 365) return 'حدود ' . fa(round($d / 365, 1)) . ' سال';
    if ($d > 60) return 'حدود ' . fa(round($d / 30)) . ' ماه';
    return fa($d) . ' روز';
}

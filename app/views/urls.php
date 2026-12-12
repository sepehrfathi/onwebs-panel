<?php
if (!$global) require __DIR__ . '/_acct_tabs.php';
$own = role() === 'admin';
$act = $global ? '/urls' : $base . '/urls';
$fm = fn($r) => ($own ? '/account/' . $r['acct'] : '') ;
$f = mb_strtolower(trim($filter));
$live = array_filter($rows, fn($r) => empty($r['trashed']) && empty($r['hidden']) && ($f === '' || str_contains($r['domain'], $f) || str_contains(mb_strtolower($r['acct'] . ' ' . $r['label'] . ' ' . ($r['name'] ?? '')), $f)));
$hiddenSubs = array_filter($rows, fn($r) => !empty($r['hidden']));
$subCount = [];
foreach ($rows as $r) if (($r['type'] ?? '') === 'sub' && empty($r['hidden'])) $subCount[$r['parent']] = ($subCount[$r['parent']] ?? 0) + 1;
$href = fn($r) => (!empty($r['ssl']) ? 'https' : 'http') . '://' . ($r['type'] === 'sub' ? $r['parent'] . $r['entry'] : $r['domain']);
$uTitle = fn($r) => $r['type'] === 'sub' && !empty($r['name']) ? $r['name'] : $r['domain'];
$trashed = array_filter($rows, fn($r) => !empty($r['trashed']));
$canAdd = !$global && ($own || !empty($a['plan_info']));

$hid = fn($r, $do) => csrf_field() . '<input type="hidden" name="do" value="' . $do . '"><input type="hidden" name="acct" value="' . h($r['acct']) . '"><input type="hidden" name="domain" value="' . h($r['parent'] ?? $r['domain']) . '">';
$acts = function (array $r) use ($fm, $act, $hid) { $pre = $fm($r);
  if ($r['type'] === 'sub'): ?>
<details class="acts-menu"><summary class="btn small">کارها ▾</summary><div class="stack">
          <a class="btn small" href="<?= h($pre . '/files?path=' . rawurlencode($r['folder'])) ?>">باز کردن پوشه در مدیریت فایل</a>
          <a class="btn small" href="<?= h($pre . '/usage?host=' . rawurlencode($r['domain'])) ?>">مصرف و بازدید</a>
          <a class="btn small" href="<?= h($pre . '/export?what=host&host=' . rawurlencode($r['domain']) . '&range=30d') ?>">⬇ خروجی CSV این سرویس (۳۰ روز)</a>
          <form method="post" action="<?= h($act) ?>" class="stack"><?= $hid($r, 'sub') ?><input type="hidden" name="sub" value="<?= h($r['sub']) ?>">
            <label class="small">نام نمایشی<input name="label" value="<?= h($r['name'] ?? '') ?>" maxlength="60" placeholder="مثلاً سامانه‌ی شهرداری"></label>
            <label class="small">صفحه‌ی ورود / شروع<input name="entry" value="<?= h($r['entry']) ?>" class="ltr" maxlength="200"></label>
            <button class="btn small">ذخیره</button></form>
          <form method="post" action="<?= h($act) ?>"><?= $hid($r, 'sub') ?><input type="hidden" name="sub" value="<?= h($r['sub']) ?>"><input type="hidden" name="op" value="hide">
            <button class="btn small" data-confirm="«<?= h($r['domain']) ?>» از این فهرست پنهان شود؟ سایت دست نمی‌خورد.">پنهان کردن از فهرست</button></form>
        </div></details>
<?php return; endif; ?>
<details class="acts-menu"><summary class="btn small">کارها ▾</summary><div class="stack">
          <?php if ($r['folder']): ?><a class="btn small" href="<?= h($pre . '/files?path=' . rawurlencode($r['folder'])) ?>">باز کردن پوشه در مدیریت فایل</a><?php endif; ?>
          <a class="btn small" href="<?= h($pre . '/usage?host=' . rawurlencode($r['domain'])) ?>">مصرف و بازدید</a>
          <a class="btn small" href="<?= h($pre . '/export?what=host&host=' . rawurlencode($r['domain']) . '&range=30d') ?>">⬇ خروجی CSV این دامنه (۳۰ روز)</a>
          <a class="btn small" href="<?= h($pre . '/logs') ?>">لاگ‌ها</a>
          <a class="btn small" href="<?= h($pre . '/cache') ?>">کش</a>
          <?php if ($r['type'] === 'node'): ?>
            <a class="btn small" href="<?= h($pre . '/apps?app=' . rawurlencode($r['domain'])) ?>">مدیریت اپ Node</a>
            <form method="post" action="<?= h($act) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="app"><input type="hidden" name="acct" value="<?= h($r['acct']) ?>"><input type="hidden" name="domain" value="<?= h($r['domain']) ?>">
              <button name="act" value="restart" class="btn small" data-busy="…">ری‌استارت</button><button name="act" value="stop" class="btn small" data-confirm="اپ متوقف شود؟">توقف</button><button name="act" value="start" class="btn small">شروع</button></form>
          <?php endif; ?>
          <?php if ($r['type'] === 'php'): ?>
            <form method="post" action="<?= h($act) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="php"><input type="hidden" name="acct" value="<?= h($r['acct']) ?>"><input type="hidden" name="domain" value="<?= h($r['domain']) ?>">
              <select name="php" class="short"><?php foreach (['8.3', '7.4'] as $v): ?><option value="<?= $v ?>" <?= ($r['php'] ?? '') === $v ? 'selected' : '' ?>>PHP <?= fa($v) ?></option><?php endforeach; ?></select><button class="btn small" data-confirm="نسخه‌ی PHP عوض شود؟">اعمال</button></form>
          <?php endif; ?>
          <form method="post" action="<?= h($act) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="ssl"><input type="hidden" name="acct" value="<?= h($r['acct']) ?>"><input type="hidden" name="domain" value="<?= h($r['domain']) ?>">
            <button class="btn small" data-busy="در حال صدور…" data-confirm="گواهی Let's Encrypt گرفته شود؟ DNS باید به این سرور اشاره کند."><?= !empty($r['ssl']) ? 'تمدید SSL' : 'صدور SSL' ?></button></form>
          <?php if ($r['type'] === 'php'): ?>
          <form method="post" action="<?= h($act) ?>" class="row inline"><?= $hid($r, 'sub') ?><input type="hidden" name="op" value="add">
            <input name="sub" class="ltr short" placeholder="پوشه، مثلاً app" pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,59}" required title="نام یک پوشه داخل ریشه‌ی سایت"><button class="btn small">ثبت زیرپوشه به‌عنوان سرویس جدا</button></form>
          <?php endif; ?>
          <form method="post" action="<?= h($act) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="trash"><input type="hidden" name="acct" value="<?= h($r['acct']) ?>"><input type="hidden" name="domain" value="<?= h($r['domain']) ?>">
            <button class="btn small danger" data-confirm="«<?= h($r['domain']) ?>» از دسترس خارج شود و به سطل زباله برود؟ فایل‌ها و دیتابیس‌ها دست نمی‌خورند و از سطل زباله برمی‌گردد.">حذف (به سطل زباله)</button></form>
        </div></details>
<?php };
$mx = $mx ?? null;
$pvs = fn($d) => $mx['hosts'][$d] ?? null;
$tot = fn($d) => $mx['host_tot'][$d] ?? [0, 0, 0, 0];
$umem = fn($r) => !empty($r['unit']) ? ($mx['last']['unit:' . $r['unit']][1] ?? null) : null;
$attn = fn($r) => (!$r['dns_ok'] ? 1 : 0) + (empty($r['ssl']) || $r['ssl']['days'] <= 14 ? 1 : 0) + (($r['state'] ?? 'active') !== 'active' ? 2 : 0) + ($r['suspended'] ? 1 : 0) + ($tot($r['domain'])[3] > 0 ? 1 : 0);
$live = array_values($live);
usort($live, match ($sort) {
    'az' => fn($x, $y) => strcmp($x['domain'], $y['domain']),
    'attn' => fn($x, $y) => [$attn($y), $tot($y['domain'])[0]] <=> [$attn($x), $tot($x['domain'])[0]],
    default => fn($x, $y) => $tot($y['domain'])[0] <=> $tot($x['domain'])[0] ?: strcmp($x['domain'], $y['domain']),
});
$qs = fn(array $o) => $act . '?' . http_build_query(array_filter(array_merge(['f' => $filter, 'range' => $rng, 'view' => $vmode, 'sort' => $sort], $o), fn($v) => $v !== '' && $v !== null));
$sumPv = 0; $sumBytes = 0; $sumReq = 0; $sum5 = 0;
foreach ($live as $r) { if ($r['type'] === 'sub') continue; [$p_, $q_, $b_, $e_] = $tot($r['domain']); $sumPv += $p_; $sumReq += $q_; $sumBytes += $b_; $sum5 += $e_; }
$nAttn = count(array_filter($live, fn($r) => $attn($r) > 0));
$rngFa = $rng === '7d' ? '۷ روز' : '۲۴ ساعت';
?>
<section class="hero">
  <div class="hero-top"><div><div class="hero-kicker">URL Manager<?= $global ? ' · همه‌ی اکانت‌ها' : '' ?></div><h2>وضعیت همه‌ی دامنه‌ها و سرویس‌ها در یک نگاه</h2>
    <p>بازدید، ترافیک، SSL و DNS هر دامنه؛ سرویس‌هایی که داخل یک پوشه‌ی دامنه هستند (مثل <span class="ltr">example.com/app</span>) هم کارت جدا دارند. روی هر کارت بزنید تا مصرف و بازدید همان سرویس باز شود.</p></div>
    <nav class="tabs ranges light"><a class="<?= $rng === '24h' ? 'on' : '' ?>" href="<?= h($qs(['range' => '24h'])) ?>">۲۴ ساعت</a><a class="<?= $rng === '7d' ? 'on' : '' ?>" href="<?= h($qs(['range' => '7d'])) ?>">۷ روز</a></nav></div>
  <div class="hero-kpis">
    <div class="kpi"><span>دامنه و سرویس</span><b><?= fa(count($live)) ?></b><small><?= fa(count(array_filter($live, fn($r) => $r['type'] === 'node'))) ?> اپ Node · <?= fa(count(array_filter($live, fn($r) => $r['type'] === 'sub'))) ?> زیرسرویس</small></div>
    <div class="kpi"><span>بازدید صفحه · <?= $rngFa ?></span><b><?= fa(number_format($sumPv)) ?></b><small><?= fa(number_format($sumReq)) ?> درخواست</small></div>
    <div class="kpi"><span>ترافیک مصرفی · <?= $rngFa ?></span><b><?= size_fa((int)$sumBytes) ?></b><small><?= fa(number_format($sum5)) ?> خطای ۵xx</small></div>
    <div class="kpi"><span>نیازمند توجه</span><b><?= fa($nAttn) ?></b><small>DNS، SSL، سرویس خاموش یا خطا</small></div>
  </div>
</section>

<div class="toolbar">
  <form method="get" action="<?= h($act) ?>" class="search"><input type="hidden" name="range" value="<?= h($rng) ?>"><input type="hidden" name="view" value="<?= h($vmode) ?>"><input type="hidden" name="sort" value="<?= h($sort) ?>">
    <input name="f" value="<?= h($filter) ?>" placeholder="جستجوی نام یا دامنه…" class="ltr"><?php if ($f !== ''): ?><a class="btn small" href="<?= h($qs(['f' => ''])) ?>">همه</a><?php endif; ?></form>
  <nav class="seg"><?php foreach (['visits' => 'بیشترین بازدید', 'attn' => 'نیازمند توجه', 'az' => 'الفبایی'] as $k => $l): ?><a class="<?= $sort === $k ? 'on' : '' ?>" href="<?= h($qs(['sort' => $k])) ?>"><?= $l ?></a><?php endforeach; ?></nav>
  <nav class="seg"><a class="<?= $vmode === 'cards' ? 'on' : '' ?>" href="<?= h($qs(['view' => 'cards'])) ?>">کارت</a><a class="<?= $vmode === 'table' ? 'on' : '' ?>" href="<?= h($qs(['view' => 'table'])) ?>">جدول</a></nav>
  <a class="btn small" href="<?= h(($global ? '/export' : $base . '/export') . '?what=urls&range=' . $rng) ?>">⬇ خروجی CSV</a>
</div>

<?php if ($vmode === 'cards'): ?>
<div class="ucards">
<?php foreach ($live as $r): $pre = $fm($r); [$tp, $tq, $tb, $t5] = $tot($r['domain']); $series = $pvs($r['domain']); $st = $r['state'] ?? 'active';
  $isSub = $r['type'] === 'sub';
  $tone = $r['suspended'] ? 'gray' : ($r['type'] === 'node' ? ($st === 'active' ? 'green' : 'red') : (!$r['dns_ok'] ? 'orange' : ($isSub ? 'purple' : 'blue'))); $m = $umem($r); ?>
  <article class="ucard t-<?= $tone ?><?= $isSub ? ' is-sub' : '' ?>">
    <header>
      <span class="avatar t-<?= $tone ?>"><?= h(mb_strtoupper(mb_substr($isSub ? $r['sub'] : $r['domain'], 0, 1))) ?></span>
      <div class="uname"><a class="<?= $uTitle($r) === $r['domain'] ? 'ltr' : '' ?>" href="<?= h($pre . '/usage?host=' . rawurlencode($r['domain'])) ?>"><strong><?= h($uTitle($r)) ?></strong></a>
        <?php if ($isSub && $uTitle($r) !== $r['domain']): ?><div class="small ltr sub-url"><?= h($r['domain']) ?></div><?php endif; ?>
        <div class="muted small"><?php if ($global): ?><?= h($r['label']) ?> · <?php endif; ?><a class="muted" href="<?= h($href($r)) ?>" target="_blank" rel="noopener noreferrer"><?= $isSub ? 'باز کردن <bdi dir="ltr">' . h($r['entry']) . '</bdi>' : 'باز کردن سایت' ?> ↗</a></div></div>
      <?php $acts($r); ?>
    </header>
    <?= row_spark($series, $tone === 'green' ? 3 : ($tone === 'orange' ? 2 : 1), null, '', 'بازدید صفحه در ' . $rngFa) ?>
    <div class="ustats">
      <div><span>بازدید</span><b><?= fa(number_format($tp)) ?></b><?= trend($series) ?></div>
      <div><span>ترافیک</span><b><?= size_fa((int)$tb) ?></b><small><?= fa(number_format($tq)) ?> درخواست</small></div>
      <?php if ($r['type'] === 'node'): ?><div><span>رم اپ</span><b><?= $m !== null ? size_fa((int)$m) : '—' ?></b><small>پورت <?= fa((string)$r['port']) ?></small></div>
      <?php else: ?><div><span>خطای ۵xx</span><b class="<?= $t5 ? 'bad' : '' ?>"><?= fa(number_format($t5)) ?></b><small>&nbsp;</small></div><?php endif; ?>
    </div>
    <footer class="uchips">
      <?php if ($r['type'] === 'node'): ?><span class="pill <?= $st === 'active' ? 'good' : 'bad' ?>">Node.js · <?= h($st) ?></span><?php elseif ($isSub): ?><span class="pill sub">زیرسرویس <span class="ltr"><?= h($r['parent']) ?></span></span><span class="pill"><?= $r['kind'] === 'php' ? 'PHP ' . fa((string)($r['php'] ?? '')) : 'HTML' ?></span><?php else: ?><span class="pill">PHP <?= fa((string)($r['php'] ?? '')) ?></span><?php endif; ?>
      <?php if (!empty($subCount[$r['domain']])): ?><a class="pill sub" href="<?= h($qs(['f' => $r['domain'] . '/'])) ?>"><?= fa($subCount[$r['domain']]) ?> سرویس داخلی</a><?php endif; ?>
      <?php if (!empty($r['ssl'])): ?><span class="pill <?= $r['ssl']['days'] > 14 ? 'good' : 'warn' ?>">SSL <?= fa($r['ssl']['days']) ?> روز</span><?php else: ?><span class="pill warn">بدون SSL</span><?php endif; ?>
      <?php if ($r['dns_ok']): ?><span class="pill good">DNS ✓</span><?php elseif ($r['dns']): ?><span class="pill warn" title="<?= h(implode(', ', $r['dns'])) ?>">DNS جای دیگر</span><?php else: ?><span class="pill bad">بدون DNS</span><?php endif; ?>
      <?php if ($r['main']): ?><span class="pill">اصلی</span><?php endif; ?><?php if ($r['suspended']): ?><span class="pill bad">تعلیق</span><?php endif; ?>
      <?php if ($r['folder']): ?><a class="pill link ltr" href="<?= h($pre . '/files?path=' . rawurlencode($r['folder'])) ?>">~/<?= h($r['folder']) ?></a><?php endif; ?>
    </footer>
  </article>
<?php endforeach; ?>
<?php if (!$live): ?><div class="card empty muted">چیزی پیدا نشد.</div><?php endif; ?>
</div>
<p class="muted small">«حذف» دو مرحله‌ای است: اول سایت از دسترس خارج می‌شود و به سطل زباله می‌رود (فایل‌ها، دیتابیس و ایمیل دست نمی‌خورند). حذف همیشگی فقط از تب «سطل زباله» انجام می‌شود.</p>
<?php else: ?>
<div class="card">
  <div class="table-wrap"><table>
    <thead><tr><th>دامنه</th><?php if ($global): ?><th>اکانت</th><?php endif; ?><th>سرویس</th><th>پوشه</th><th>DNS</th><th>SSL</th><th>بازدید · <?= $rngFa ?></th><th>کارها</th></tr></thead>
    <tbody>
    <?php foreach ($live as $r): $pre = $fm($r); ?>
      <tr class="<?= $r['suspended'] ? 'dim' : '' ?>">
        <td><a class="ltr" href="<?= h($href($r)) ?>" target="_blank" rel="noopener noreferrer"><strong><?= h($r['domain']) ?></strong></a><?php if (!empty($r['name'])): ?><div class="small"><?= h($r['name']) ?></div><?php endif; ?>
          <?php if ($r['main']): ?><span class="badge">اصلی</span><?php endif; ?><?php if ($r['suspended']): ?><span class="badge bad">تعلیق</span><?php endif; ?></td>
        <?php if ($global): ?><td><a href="/account/<?= h($r['acct']) ?>"><?= h($r['label']) ?></a><div class="muted small ltr"><?= h($r['acct']) ?></div></td><?php endif; ?>
        <td><?php if ($r['type'] === 'node'): ?>Node.js <span class="badge <?= ($r['state'] ?? '') === 'active' ? 'good' : 'bad' ?>"><?= h($r['state'] ?? '') ?></span><div class="muted small ltr">:<?= h((string)$r['port']) ?></div>
          <?php elseif ($r['type'] === 'php'): ?>PHP <?= fa((string)($r['php'] ?? '')) ?><?php elseif ($r['type'] === 'sub'): ?>زیرسرویس · <?= $r['kind'] === 'php' ? 'PHP' : 'HTML' ?><div class="muted small ltr"><?= h($r['entry']) ?></div><?php else: ?><?= h((string)$r['type']) ?><?php endif; ?></td>
        <td><?php if ($r['folder']): ?><a class="ltr small" href="<?= h($pre . '/files?path=' . rawurlencode($r['folder'])) ?>">~/<?= h($r['folder']) ?></a><?php else: ?>—<?php endif; ?></td>
        <td><?php if ($r['dns_ok']): ?><span class="badge good">به این سرور</span><?php elseif ($r['dns']): ?><span class="badge warn" title="<?= h(implode(', ', $r['dns'])) ?>">جای دیگر</span><?php else: ?><span class="badge bad">ندارد</span><?php endif; ?></td>
        <td><?php if (!empty($r['ssl'])): ?><span class="badge <?= $r['ssl']['days'] > 14 ? 'good' : 'warn' ?>"><?= fa($r['ssl']['days']) ?> روز</span><?php else: ?><span class="badge warn">ندارد</span><?php endif; ?></td>
        <td class="spark-cell"><?= row_spark($pvs($r['domain']), 1, null, 'mini') ?><span class="small"><?= fa(number_format($tot($r['domain'])[0])) ?></span></td>
        <td><?php $acts($r); ?></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$live): ?><tr><td colspan="8" class="muted">چیزی پیدا نشد.</td></tr><?php endif; ?>
    </tbody>
  </table></div>
</div>
<?php endif; ?>

<?php if ($hiddenSubs): ?>
<details class="card"><summary><strong>زیرسرویس‌های پنهان (<?= fa(count($hiddenSubs)) ?>)</strong> <span class="muted small">پوشه‌هایی که از فهرست پنهان کرده‌اید</span></summary>
  <div class="table-wrap"><table><tbody><?php foreach ($hiddenSubs as $r): ?><tr><td class="ltr"><?= h($r['domain']) ?></td><td><?= h($r['name'] ?? '') ?></td>
    <td class="acts"><form method="post" action="<?= h($act) ?>"><?= $hid($r, 'sub') ?><input type="hidden" name="sub" value="<?= h($r['sub']) ?>"><input type="hidden" name="op" value="show"><button class="btn small">نمایش دوباره</button></form></td></tr><?php endforeach; ?></tbody></table></div>
</details>
<?php endif; ?>

<?php if ($trashed): ?>
<div class="card"><h2>در سطل زباله</h2><div class="table-wrap"><table>
  <thead><tr><th>دامنه</th><?php if ($global): ?><th>اکانت</th><?php endif; ?><th>از</th><th></th></tr></thead>
  <tbody><?php foreach ($trashed as $r): ?><tr><td class="ltr"><?= h($r['domain']) ?></td><?php if ($global): ?><td><?= h($r['label']) ?></td><?php endif; ?><td><?= jdate((int)$r['trashed']) ?></td>
    <td class="acts"><form method="post" action="<?= h($act) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="restore"><input type="hidden" name="acct" value="<?= h($r['acct']) ?>"><input type="hidden" name="domain" value="<?= h($r['domain']) ?>"><button class="btn small">بازگردانی</button></form>
      <a class="btn small" href="<?= h(($own ? '/account/' . $r['acct'] : '') . '/trash') ?>">سطل زباله</a></td></tr><?php endforeach; ?></tbody>
</table></div></div>
<?php endif; ?>

<?php if ($canAdd): ?>
<div class="grid2">
  <div class="card"><h2>افزودن دامنه / زیردامنه (سایت PHP)</h2>
    <form method="post" action="<?= h($own ? $base . '/manage' : '/manage') ?>"><?= csrf_field() ?><input type="hidden" name="do" value="domain_add">
      <label>دامنه یا زیردامنه<input name="domain" required class="ltr" placeholder="shop.example.com"></label>
      <label>پوشه‌ی سایت (خالی = هم‌نام دامنه)<input name="docroot" class="ltr" placeholder="shop.example.com"></label>
      <label>PHP<select name="php"><option value="8.3">۸.۳</option><option value="7.4">۷.۴</option></select></label>
      <button class="btn primary">افزودن</button></form>
    <p class="muted small">بعد از افزودن، رکورد A دامنه را به IP این سرور بدهید و از همین صفحه SSL بگیرید.</p></div>
  <div class="card"><h2>اپ Node.js جدید</h2><p>برای راه‌اندازی یک سرویس Node روی دامنه یا زیردامنه‌ی جدید:</p><a class="btn primary" href="<?= h($base) ?>/apps">ساخت اپ Node.js</a></div>
</div>
<?php elseif ($global): ?>
<p class="muted">برای افزودن دامنه، اکانت را باز کنید (یا از «اکانت جدید» یک اکانت برای مشتری بسازید).</p>
<?php endif; ?>

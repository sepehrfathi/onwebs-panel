<?php
if (!$global) require __DIR__ . '/_acct_tabs.php';
$own = role() === 'admin';
$act = $global ? '/urls' : $base . '/urls';
$fm = fn($r) => ($own ? '/account/' . $r['acct'] : '') ;
$f = mb_strtolower(trim($filter));
$live = array_filter($rows, fn($r) => empty($r['trashed']) && ($f === '' || str_contains($r['domain'], $f) || str_contains(mb_strtolower($r['acct'] . ' ' . $r['label']), $f)));
$trashed = array_filter($rows, fn($r) => !empty($r['trashed']));
$canAdd = !$global && ($own || !empty($a['plan_info']));
?>
<div class="card">
  <div class="row between">
    <h2>دامنه‌ها، سایت‌ها و سرویس‌ها <span class="muted small">(<?= fa(count($live)) ?>)</span></h2>
    <form method="get" action="<?= h($act) ?>" class="filters"><input name="f" value="<?= h($filter) ?>" placeholder="جستجوی دامنه یا اکانت…" class="ltr"><button class="btn small">جستجو</button>
      <?php if ($f !== ''): ?><a class="btn small" href="<?= h($act) ?>">همه</a><?php endif; ?></form>
  </div>
  <div class="table-wrap"><table>
    <thead><tr><th>دامنه</th><?php if ($global): ?><th>اکانت</th><?php endif; ?><th>سرویس</th><th>پوشه</th><th>DNS</th><th>SSL</th><th>امروز</th><th>کارها</th></tr></thead>
    <tbody>
    <?php foreach ($live as $r): $pre = $fm($r); ?>
      <tr class="<?= $r['suspended'] ? 'dim' : '' ?>">
        <td><a class="ltr" href="<?= !empty($r['ssl']) ? 'https' : 'http' ?>://<?= h($r['domain']) ?>" target="_blank" rel="noopener noreferrer"><strong><?= h($r['domain']) ?></strong></a>
          <?php if ($r['main']): ?><span class="badge">اصلی</span><?php endif; ?><?php if ($r['suspended']): ?><span class="badge bad">تعلیق</span><?php endif; ?></td>
        <?php if ($global): ?><td><a href="/account/<?= h($r['acct']) ?>"><?= h($r['label']) ?></a><div class="muted small ltr"><?= h($r['acct']) ?></div></td><?php endif; ?>
        <td><?php if ($r['type'] === 'node'): ?>Node.js <span class="badge <?= ($r['state'] ?? '') === 'active' ? 'good' : 'bad' ?>"><?= h($r['state'] ?? '') ?></span><div class="muted small ltr">:<?= h((string)$r['port']) ?></div>
          <?php elseif ($r['type'] === 'php'): ?>PHP <?= fa((string)($r['php'] ?? '')) ?><?php else: ?><?= h((string)$r['type']) ?><?php endif; ?></td>
        <td><?php if ($r['folder']): ?><a class="ltr small" href="<?= h($pre . '/files?path=' . rawurlencode($r['folder'])) ?>">~/<?= h($r['folder']) ?></a><?php else: ?>—<?php endif; ?></td>
        <td><?php if ($r['dns_ok']): ?><span class="badge good">به این سرور</span><?php elseif ($r['dns']): ?><span class="badge warn" title="<?= h(implode(', ', $r['dns'])) ?>">جای دیگر</span><?php else: ?><span class="badge bad">ندارد</span><?php endif; ?></td>
        <td><?php if (!empty($r['ssl'])): ?><span class="badge <?= $r['ssl']['days'] > 14 ? 'good' : 'warn' ?>"><?= fa($r['ssl']['days']) ?> روز</span><?php else: ?><span class="badge warn">ندارد</span><?php endif; ?></td>
        <td><?= $r['today'] ? fa(number_format((int)$r['today'][0])) : '—' ?></td>
        <td><details><summary class="btn small">کارها ▾</summary><div class="stack">
          <?php if ($r['folder']): ?><a class="btn small" href="<?= h($pre . '/files?path=' . rawurlencode($r['folder'])) ?>">باز کردن پوشه در مدیریت فایل</a><?php endif; ?>
          <a class="btn small" href="<?= h($pre . '/usage?host=' . rawurlencode($r['domain'])) ?>">مصرف و بازدید</a>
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
          <form method="post" action="<?= h($act) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="trash"><input type="hidden" name="acct" value="<?= h($r['acct']) ?>"><input type="hidden" name="domain" value="<?= h($r['domain']) ?>">
            <button class="btn small danger" data-confirm="«<?= h($r['domain']) ?>» از دسترس خارج شود و به سطل زباله برود؟ فایل‌ها و دیتابیس‌ها دست نمی‌خورند و از سطل زباله برمی‌گردد.">حذف (به سطل زباله)</button></form>
        </div></details></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$live): ?><tr><td colspan="8" class="muted">چیزی پیدا نشد.</td></tr><?php endif; ?>
    </tbody>
  </table></div>
  <p class="muted small">«حذف» دو مرحله‌ای است: اول سایت از دسترس خارج می‌شود و به سطل زباله می‌رود (فایل‌ها، دیتابیس و ایمیل دست نمی‌خورند). حذف همیشگی فقط از تب «سطل زباله» انجام می‌شود.</p>
</div>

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

<?php require __DIR__ . '/_acct_tabs.php'; $cp = $base . '/cache'; ?>
<div class="grid2">
  <div class="card"><h2>کش PHP (OPcache)</h2>
    <p class="muted">بعد از آپلود کد جدید، اگر سایت هنوز نسخه‌ی قبلی را نشان می‌دهد، کش PHP را تازه کنید. سایت‌ها قطع نمی‌شوند.</p>
    <?php if (!$c['php']): ?><p class="muted">سایت PHP در این اکانت نیست.</p><?php endif; ?>
    <?php foreach ($c['php'] as $v): ?><form method="post" action="<?= h($cp) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="opcache"><input type="hidden" name="php" value="<?= h($v) ?>">
      <button class="btn" data-busy="…">تازه کردن کش PHP <?= fa($v) ?></button></form><?php endforeach; ?>
  </div>
  <div class="card"><h2>کش CDN و مرورگر</h2>
    <p class="muted">اگر دامنه پشت CDN (مثل آروان) است، کش CDN را از پنل همان CDN پاک کنید. برای دیدن نسخه‌ی تازه در مرورگر، Ctrl+Shift+R بزنید.</p></div>
</div>
<div class="card">
  <h2>کش اپلیکیشن‌ها</h2>
  <?php if (!$c['dirs']): ?><p class="muted">پوشه‌ی کش شناخته‌شده‌ای (وردپرس، لاراول، Next.js و …) در سایت‌های این اکانت پیدا نشد.</p><?php else: ?>
  <form method="post" action="<?= h($cp) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="dirs">
    <div class="table-wrap"><table>
      <thead><tr><th><input type="checkbox" data-all="paths[]"></th><th>سایت</th><th>نوع</th><th>پوشه</th><th>حجم</th></tr></thead>
      <tbody><?php foreach ($c['dirs'] as $d): ?><tr><td><input type="checkbox" name="paths[]" value="<?= h($d['path']) ?>"></td><td class="ltr"><?= h($d['domain']) ?></td><td><?= h($d['label']) ?></td>
        <td class="ltr small">~/<?= h($d['path']) ?></td><td><?= size_fa($d['size']) ?> <span class="muted small">(<?= fa(number_format($d['files'])) ?> فایل)</span></td></tr><?php endforeach; ?></tbody>
    </table></div>
    <div class="bulk"><button class="btn danger" data-confirm="محتوای پوشه‌های کش انتخاب‌شده پاک شود؟ (خود سایت دست نمی‌خورد)">پاک کردن کش انتخاب‌شده</button></div>
  </form>
  <?php endif; ?>
</div>

<?php require __DIR__ . '/_acct_tabs.php'; $act = $base . '/email'; ?>
<p class="row between"><span class="muted">کاربران ایمیل با آدرس و رمز خودشان وارد <a href="<?= h(webmail_url()) ?>" target="_blank" rel="noopener" class="ltr"><?= h(preg_replace('#^https://#', '', webmail_url())) ?></a> می‌شوند. برنامه‌ها: IMAP ‎993‎ و SMTP ‎465‎ (SSL).</span></p>
<?php foreach ($data as $d => $x): ?>
<div class="card">
  <h2 class="ltr"><?= h($d) ?></h2>
  <?php if ($x === null): ?>
    <?php if ($isOwner): ?>
      <form method="post" action="<?= h($act) ?>" class="row"><?= csrf_field() ?><input type="hidden" name="do" value="domain_enable"><input type="hidden" name="domain" value="<?= h($d) ?>">
        <span class="muted">این دامنه هنوز روی سرور ایمیل نیست.</span>
        <label>حداکثر صندوق (۰ = نامحدود)<input name="max_mailboxes" type="number" min="0" value="10" class="tiny ltr"></label>
        <label>حجم کل (MB، ۰ = نامحدود)<input name="max_quota_mb" type="number" min="0" value="10240" class="tiny2 ltr"></label>
        <button class="btn primary" data-confirm="ایمیل برای این دامنه فعال شود؟">فعال کردن ایمیل</button></form>
    <?php else: ?><p class="muted">ایمیل این دامنه هنوز فعال نشده است. از پشتیبانی بخواهید آن را فعال کند.</p><?php endif; ?>
  <?php else: ?>
  <?php $dm = $x['domain'] ?? []; $lim = $dm['limits'] ?? []; $use = $dm['usage'] ?? []; ?>
  <p class="muted small">صندوق‌ها: <?= fa((int)($use['mailboxes'] ?? count($x['mailboxes']))) ?> از <?= !empty($lim['max_mailboxes']) ? fa($lim['max_mailboxes']) : 'نامحدود' ?>
    · حجم تخصیص‌یافته: <?= size_fa((int)($use['allocated_mb'] ?? 0) * 1048576) ?> از <?= !empty($lim['max_quota_mb']) ? size_fa($lim['max_quota_mb'] * 1048576) : 'نامحدود' ?>
    · مصرف واقعی: <?= size_fa((int)($use['used_bytes'] ?? 0)) ?></p>

  <div class="table-wrap"><table>
    <thead><tr><th>آدرس</th><th>مصرف / حجم</th><th>وضعیت</th><th>کارها</th></tr></thead>
    <tbody>
    <?php foreach ($x['mailboxes'] as $b): $e = (string)pick($b, ['email', 'address'], ''); $qmb = (int)pick($b, ['quota_mb'], 0); $used = pick($b, ['used_bytes', 'bytes', 'usage_bytes']); $on = (bool)pick($b, ['active'], true); ?>
      <tr class="<?= $on ? '' : 'dim' ?>">
        <td class="ltr"><?= h($e) ?><div class="muted small"><?= h((string)pick($b, ['name'], '')) ?></div></td>
        <td><?= $used !== null ? size_fa((int)$used) : '—' ?> / <?= $qmb ? size_fa($qmb * 1048576) : 'نامحدود' ?>
          <?php if ($qmb && $used !== null): ?><meter min="0" max="100" low="75" high="90" optimum="10" value="<?= pct((int)$used, $qmb * 1048576) ?>"></meter><?php endif; ?></td>
        <td><?= $on ? '<span class="badge good">فعال</span>' : '<span class="badge bad">غیرفعال</span>' ?><?= pick($b, ['vacation_active'], false) ? ' <span class="badge">پاسخ خودکار</span>' : '' ?><?= !empty($b['forward']['to']) ? ' <span class="badge">فوروارد</span>' : '' ?></td>
        <td>
          <details><summary class="btn small">مدیریت</summary>
            <div class="stack">
              <form method="post" action="<?= h($act) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="passwd"><input type="hidden" name="email" value="<?= h($e) ?>">
                <input name="password" placeholder="رمز جدید (خالی = خودکار)" class="ltr short" autocomplete="new-password"><button class="btn small" data-confirm="رمز این صندوق عوض شود؟">تغییر رمز</button></form>
              <form method="post" action="<?= h($act) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="quota"><input type="hidden" name="email" value="<?= h($e) ?>">
                <input name="quota_mb" type="number" min="0" value="<?= $qmb ?>" class="tiny ltr"> مگابایت <button class="btn small">ذخیره‌ی حجم</button></form>
              <form method="post" action="<?= h($act) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="forward"><input type="hidden" name="email" value="<?= h($e) ?>">
                <input name="to" placeholder="فوروارد به (چند آدرس با ویرگول)" class="ltr short" value="<?= h(implode(', ', (array)($b['forward']['to'] ?? []))) ?>">
                <label class="check"><input type="checkbox" name="keep" value="1" <?= ($b['forward']['keep_copy'] ?? true) ? 'checked' : '' ?>> نسخه بماند</label><button class="btn small">ذخیره</button></form>
              <form method="post" action="<?= h($act) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="toggle"><input type="hidden" name="email" value="<?= h($e) ?>"><input type="hidden" name="active" value="<?= $on ? '0' : '1' ?>">
                <button class="btn small" data-confirm="وضعیت صندوق عوض شود؟"><?= $on ? 'غیرفعال کردن' : 'فعال کردن' ?></button></form>
              <form method="post" action="<?= h($act) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="delete"><input type="hidden" name="email" value="<?= h($e) ?>">
                <input name="confirm" placeholder="برای حذف آدرس را تایپ کنید" class="ltr short"><button class="btn small danger" data-confirm="صندوق و همه‌ی نامه‌هایش حذف شود؟">حذف</button></form>
            </div>
          </details>
        </td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$x['mailboxes']): ?><tr><td colspan="4" class="muted">صندوقی ندارد.</td></tr><?php endif; ?>
    </tbody>
  </table></div>

  <div class="grid2 tight">
    <form method="post" action="<?= h($act) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="create"><input type="hidden" name="domain" value="<?= h($d) ?>">
      <h3>صندوق جدید</h3>
      <label>آدرس<div class="prefixed ltr"><input name="local" required pattern="[a-z0-9._-]{1,64}" placeholder="info"><span>@<?= h($d) ?></span></div></label>
      <div class="row"><label>نام<input name="name" class="short" maxlength="128"></label><label>حجم (MB)<input name="quota_mb" type="number" min="0" placeholder="<?= (int)($lim['default_quota_mb'] ?? 1024) ?>" class="tiny ltr"></label></div>
      <label>رمز (خالی = ساخت خودکار)<input name="password" class="ltr" autocomplete="new-password"></label>
      <button class="btn primary">ساخت صندوق</button>
    </form>
    <div>
      <h3>آدرس‌های جایگزین (Alias)</h3>
      <?php foreach ($x['aliases'] as $al): $src = (string)pick($al, ['source'], ''); ?>
        <form method="post" action="<?= h($act) ?>" class="chip"><?= csrf_field() ?><input type="hidden" name="do" value="alias_del"><input type="hidden" name="source" value="<?= h($src) ?>">
          <span class="ltr"><?= h($src) ?> → <?= h(implode(', ', (array)($al['to'] ?? []))) ?></span><button data-confirm="حذف شود؟">×</button></form>
      <?php endforeach; ?>
      <form method="post" action="<?= h($act) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="alias_add"><input type="hidden" name="domain" value="<?= h($d) ?>">
        <input name="source" placeholder="sales" class="ltr tiny2" required> → <input name="destination" placeholder="info@<?= h($d) ?>, other@gmail.com" class="ltr short" required><button class="btn small">افزودن</button></form>
      <h3>مدیر ایمیل دامنه</h3>
      <?php foreach ($x['admins'] as $ad): $un = (string)pick($ad, ['username'], ''); ?>
        <form method="post" action="<?= h($act) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="sso"><input type="hidden" name="username" value="<?= h($un) ?>">
          <span class="ltr"><?= h($un) ?></span><button class="btn small">ورود به پنل ایمیل ↗</button></form>
      <?php endforeach; ?>
      <?php if (!$x['admins'] && !$isOwner): ?><p class="muted small">برای ساخت مدیر ایمیل دامنه با پشتیبانی تماس بگیرید.</p><?php endif; ?>
      <?php if ($isOwner): ?>
        <form method="post" action="<?= h($act) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="admin_add"><input type="hidden" name="domain" value="<?= h($d) ?>">
          <input name="username" placeholder="نام کاربری مدیر" pattern="[a-z0-9._-]{3,32}" class="ltr short" required><button class="btn small">ساخت</button></form>
      <?php endif; ?>
    </div>
  </div>

  <?php if ($x['dns']): ?>
  <details class="dns"><summary>رکوردهای DNS ایمیل این دامنه</summary>
    <div class="table-wrap"><table><thead><tr><th>نوع</th><th>نام</th><th>مقدار</th></tr></thead><tbody>
    <?php foreach ($x['dns'] as $r): ?><tr><td class="ltr"><?= h((string)pick($r, ['type'], '')) ?><?= isset($r['priority']) ? ' ' . (int)$r['priority'] : '' ?></td><td class="ltr"><?= h((string)pick($r, ['host', 'name'], '')) ?></td><td class="ltr small"><code class="copy"><?= h((string)pick($r, ['value', 'content', 'data'], '')) ?></code></td></tr><?php endforeach; ?>
    </tbody></table></div>
  </details>
  <?php endif; ?>
  <?php endif; ?>
</div>
<?php endforeach; ?>
<?php if (!$data): ?><div class="card"><p class="muted">این اکانت دامنه‌ی ایمیلی ندارد.</p></div><?php endif; ?>

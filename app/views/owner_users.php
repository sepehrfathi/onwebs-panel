<form method="post" action="/users" class="card"><?= csrf_field() ?><input type="hidden" name="do" value="create">
  <h2>کاربر جدید</h2>
  <div class="row wrap">
    <label>نام کاربری<input name="username" class="ltr short" required pattern="[a-z][a-z0-9._-]{2,31}"></label>
    <label>نام<input name="name" class="short" maxlength="60"></label>
    <?php if (hosting_on()): ?>
    <label>نقش<select name="role" class="short" data-show="acct-pick"><option value="client">مشتری (یک اکانت)</option><option value="owner">مدیر سرور</option></select></label>
    <label id="acct-pick">اکانت<select name="account" class="short"><?php foreach ($accounts as $u => $a): ?><option value="<?= h($u) ?>"><?= h(($a['label'] ?? $u) . ' (' . $u . ')') ?></option><?php endforeach; ?></select></label>
    <?php else: ?><input type="hidden" name="role" value="owner"><span class="muted small">نقش: مدیر سرور (این سرور میزبانی مشتری ندارد)</span><?php endif; ?>
  </div>
  <button class="btn primary">ساخت (رمز موقت نمایش داده می‌شود)</button>
</form>
<div class="card">
  <h2>کاربران</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>کاربر</th><th>نقش</th><th>2FA</th><th>آخرین ورود</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($users as $x): ?>
      <tr class="<?= $x['disabled'] ? 'dim' : '' ?>">
        <td><span class="ltr"><?= h($x['username']) ?></span><div class="muted small"><?= h($x['name']) ?></div></td>
        <td><?= $x['role'] === 'owner' ? 'مدیر سرور' : 'مشتری · <a class="ltr" href="/account/' . h($x['account']) . '">' . h($x['account']) . '</a>' ?></td>
        <td><?= $x['totp_enabled'] ? '<span class="badge good">فعال</span>' : '<span class="badge">ندارد</span>' ?></td>
        <td><?= jdate($x['last_login']) ?><div class="muted small ltr"><?= h($x['last_ip']) ?></div></td>
        <td class="row inline">
          <?php foreach (['reset' => ['رمز موقت', 'رمز تازه ساخته شود؟'], 'reset2fa' => ['ریست 2FA', 'ورود دومرحله‌ای این کاربر پاک شود؟'], ($x['disabled'] ? 'enable' : 'disable') => [$x['disabled'] ? 'فعال' : 'غیرفعال', 'وضعیت کاربر عوض شود؟'], 'delete' => ['حذف', 'این کاربر پنل حذف شود؟ (اکانت و سایت دست نمی‌خورد)']] as $do => [$lbl, $cf]): ?>
            <form method="post" action="/users"><?= csrf_field() ?><input type="hidden" name="id" value="<?= (int)$x['id'] ?>"><input type="hidden" name="do" value="<?= $do ?>">
              <button class="btn small <?= $do === 'delete' ? 'danger' : '' ?>" data-confirm="<?= h($cf) ?>"><?= $lbl ?></button></form>
          <?php endforeach; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</div>

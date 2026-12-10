<?php $manage = role() === 'admin' ? $base . '/manage' : '/manage'; ?>
<div class="card">
  <h2>دامنه‌ها</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>دامنه</th><th>نوع</th><th>PHP</th><th>SSL</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($a['domains'] as $d): ?>
      <tr>
        <td><a class="ltr" href="http://<?= h($d['name']) ?>" target="_blank" rel="noopener noreferrer"><?= h($d['name']) ?></a>
          <?php if (!empty($d['docroot'])): ?><div class="muted small ltr">~/<?= h($d['docroot']) ?></div><?php endif; ?></td>
        <td><?php if (($d['type'] ?? '') === 'node'): ?>Node.js <span class="badge <?= ($d['unit_state'] ?? '') === 'active' ? 'good' : 'bad' ?>"><?= h($d['unit_state'] ?? '') ?></span><?php elseif (($d['type'] ?? '') === 'php'): ?>PHP<?php else: ?><?= h($d['type'] ?? '') ?><?php endif; ?></td>
        <td><?php if (($d['type'] ?? '') === 'php'): ?>
          <form method="post" action="<?= h($manage) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="do" value="php"><input type="hidden" name="domain" value="<?= h($d['name']) ?>">
            <select name="php" class="short"><?php foreach (['8.3', '7.4'] as $v): ?><option value="<?= $v ?>" <?= ($d['php'] ?? '') === $v ? 'selected' : '' ?>><?= fa($v) ?></option><?php endforeach; ?></select>
            <button class="btn small" data-confirm="نسخه‌ی PHP این سایت عوض شود؟">اعمال</button></form>
        <?php else: ?>—<?php endif; ?></td>
        <td><?php if (!empty($d['ssl'])): ?>
            <span class="badge <?= $d['ssl']['days'] > 14 ? 'good' : 'warn' ?>">تا <?= jdate($d['ssl']['expires'], false) ?></span>
          <?php else: ?><span class="badge warn">ندارد</span><?php endif; ?></td>
        <td><form method="post" action="<?= h($manage) ?>"><?= csrf_field() ?><input type="hidden" name="do" value="ssl"><input type="hidden" name="domain" value="<?= h($d['name']) ?>">
            <button class="btn small" data-confirm="گواهی رایگان Let's Encrypt گرفته شود؟ (DNS دامنه باید به این سرور اشاره کند)" data-busy="در حال صدور…"><?= !empty($d['ssl']) ? 'تمدید SSL' : 'صدور SSL' ?></button></form></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</div>

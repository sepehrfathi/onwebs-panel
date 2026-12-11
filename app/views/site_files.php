<?php require __DIR__ . '/_acct_tabs.php';
$crumbs = $path === '' ? [] : explode('/', $path);
$fm = $base . '/files'; ?>
<div class="card">
  <div class="crumbs ltr">
    <a href="<?= h($fm) ?>">~</a><?php $acc = ''; foreach ($crumbs as $c): $acc = ltrim($acc . '/' . $c, '/'); ?> / <a href="<?= h($fm . '?path=' . rawurlencode($acc)) ?>"><?= h($c) ?></a><?php endforeach; ?>
  </div>

  <div class="toolbar">
    <form method="post" action="<?= h($fm) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="dir" value="<?= h($path) ?>"><input type="hidden" name="do" value="mkdir">
      <input name="name" placeholder="نام پوشه‌ی جدید" required class="ltr short"><button class="btn small">+ پوشه</button></form>
    <form method="post" action="<?= h($fm) ?>" class="row inline"><?= csrf_field() ?><input type="hidden" name="dir" value="<?= h($path) ?>"><input type="hidden" name="do" value="touch">
      <input name="name" placeholder="نام فایل جدید" required class="ltr short"><button class="btn small">+ فایل</button></form>
    <form method="post" action="<?= h($fm) ?>" enctype="multipart/form-data" class="row inline"><?= csrf_field() ?><input type="hidden" name="dir" value="<?= h($path) ?>"><input type="hidden" name="do" value="upload">
      <input type="file" name="files[]" multiple required><button class="btn small primary" data-busy="در حال آپلود…">آپلود</button></form>
  </div>

  <form method="post" action="<?= h($fm) ?>" id="fm"><?= csrf_field() ?><input type="hidden" name="dir" value="<?= h($path) ?>">
    <div class="table-wrap"><table class="files">
      <thead><tr><th><input type="checkbox" data-all="sel[]" aria-label="همه"></th><th>نام</th><th>اندازه</th><th>دسترسی</th><th>تغییر</th></tr></thead>
      <tbody>
      <?php if ($path !== ''): ?><tr><td></td><td colspan="4"><a href="<?= h($fm . '?path=' . rawurlencode((string)dirname('/' . $path) === '/' ? '' : ltrim(dirname('/' . $path), '/'))) ?>">⬑ ..</a></td></tr><?php endif; ?>
      <?php foreach ($entries as $e): $rel = ltrim($path . '/' . $e['name'], '/'); ?>
        <tr>
          <td><input type="checkbox" name="sel[]" value="<?= h($e['name']) ?>"></td>
          <td class="ltr name">
            <?php if ($e['type'] === 'dir'): ?><a href="<?= h($fm . '?path=' . rawurlencode($rel)) ?>">📁 <?= h($e['name']) ?></a>
            <?php elseif ($e['type'] === 'link'): ?>🔗 <?= h($e['name']) ?>
            <?php else: ?><a href="<?= h($fm . '/edit?path=' . rawurlencode($rel)) ?>" title="ویرایش">📄 <?= h($e['name']) ?></a><?php endif; ?>
          </td>
          <td><?= $e['type'] === 'file' ? size_fa($e['size']) : '' ?></td>
          <td class="ltr"><?= h($e['mode']) ?></td>
          <td><?= jdate($e['mtime']) ?></td>
        </tr>
      <?php endforeach; ?>
      <?php if (!$entries): ?><tr><td colspan="5" class="muted">این پوشه خالی است.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
    <?php if ($truncated): ?><p class="muted small">فقط ۵۰۰۰ مورد اول نمایش داده شد.</p><?php endif; ?>

    <div class="bulk">
      <span class="muted">با موارد انتخاب‌شده:</span>
      <button name="do" value="download" class="btn small">دانلود</button>
      <button name="do" value="extract" class="btn small">باز کردن فشرده</button>
      <span class="row inline"><input name="name" placeholder="نام جدید / نام zip" class="ltr short"><button name="do" value="rename" class="btn small">تغییر نام</button><button name="do" value="compress" class="btn small">فشرده (zip)</button></span>
      <span class="row inline"><input name="target" placeholder="پوشه‌ی مقصد مثل public_html/img" class="ltr short"><button name="do" value="move" class="btn small">انتقال</button><button name="do" value="copy" class="btn small">کپی</button></span>
      <span class="row inline"><input name="mode" placeholder="644" maxlength="3" class="ltr tiny"><button name="do" value="chmod" class="btn small">دسترسی</button></span>
      <span class="row inline"><button name="do" value="delete" class="btn small danger" data-confirm="موارد انتخاب‌شده به سطل زباله بروند؟">حذف (به سطل زباله)</button>
        <label class="check small"><input type="checkbox" name="skip_trash" value="1"> بدون سطل زباله، دائمی</label></span>
      <a class="btn small" href="<?= h($base) ?>/trash">سطل زباله</a>
    </div>
  </form>
</div>

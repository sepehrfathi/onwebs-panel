<?php require __DIR__ . '/_acct_tabs.php'; $dir = dirname('/' . $path); ?>
<form method="post" action="<?= h($base) ?>/files/edit" class="card">
  <?= csrf_field() ?><input type="hidden" name="path" value="<?= h($path) ?>">
  <div class="row between"><code class="ltr">~/<?= h($path) ?></code>
    <span><a class="btn small" href="<?= h($base . '/files?path=' . rawurlencode(ltrim($dir, '/'))) ?>">بازگشت</a> <button class="btn small primary">ذخیره</button></span></div>
  <textarea name="text" class="editor ltr" spellcheck="false" wrap="off"><?= h($text) ?></textarea>
</form>

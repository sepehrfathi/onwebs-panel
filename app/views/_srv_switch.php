<?php
// v1.6: switch between this server and the remote servers of server.json (dashboard, reports and the server page).
// v1.6 part C: "همه" = all servers at once (dashboard, reports, server and sites pages).
$sv_ = servers();
if (!empty($sv_['remotes'])):
  $all_ = srv_all(); $rs_ = $all_ ? '*' : cur_server(); ?>
<form method="post" action="/server/switch" class="srv-switch"><?= csrf_field() ?><input type="hidden" name="back" value="<?= h($srvBack ?? '/') ?>">
  <span class="muted small">سرور:</span>
  <span class="seg">
    <button name="server" value="" class="<?= $rs_ === '' ? 'on' : '' ?>"><?= h($sv_['local']['label'] ?? 'این سرور') ?></button>
    <?php foreach ($sv_['remotes'] as $r_): ?><button name="server" value="<?= h($r_['name']) ?>" class="<?= $rs_ === $r_['name'] ? 'on' : '' ?>"><?= h($r_['label']) ?></button><?php endforeach; ?>
    <button name="server" value="*" class="<?= $all_ ? 'on' : '' ?>">همه</button>
  </span>
  <?php if ($all_): ?><span class="muted small">نمای کلی همه‌ی سرورها؛ برای جزئیات یا کار روی یک سرور، همان سرور را انتخاب کنید.</span>
  <?php elseif ($rs_ !== ''): ?><span class="muted small">داده‌ها از سرور «<?= h(cur_server_label()) ?>» خوانده می‌شود؛ اکانت‌ها، کاربران و تنظیمات همیشه مال همین پنل است.</span><?php endif; ?>
</form>
<?php endif; ?>

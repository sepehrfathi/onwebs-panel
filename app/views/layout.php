<?php
/** @var array $brand */ /** @var ?array $me */ /** @var string $content */
$nav = $nav ?? '';
$isAdmin = role() === 'admin';
$items = $isAdmin
  ? [['/', 'home', 'داشبورد', 'grid'], ['/reports', 'reports', 'گزارش‌ها', 'chart'], ['/urls', 'urls', 'URL Manager', 'globe'], ['/accounts/new', 'new', 'اکانت جدید', 'plus'], ['/plans', 'plans', 'پکیج‌ها', 'box'], ['/users', 'users', 'کاربران پنل', 'users'], ['/backups', 'backups', 'بکاپ‌ها', 'archive'], ['/security-center', 'sec', 'مرکز امنیت', 'shield'], ['/settings', 'settings', 'تنظیمات و برند', 'sliders']]
  : [['/', 'home', 'پیشخوان', 'grid'], ['/usage', 'usage', 'مصرف و بازدید', 'chart'], ['/urls', 'urls', 'URL Manager', 'globe'], ['/files', 'files', 'مدیریت فایل', 'folder'], ['/apps', 'apps', 'اپ Node.js', 'node'], ['/cache', 'cache', 'کش', 'bolt'], ['/terminal', 'terminal', 'ترمینال', 'term'], ['/trash', 'trash', 'سطل زباله', 'trash'], ['/databases', 'databases', 'دیتابیس', 'db'], ['/email', 'email', 'ایمیل', 'mail'], ['/cron', 'cron', 'کرون‌جاب', 'clock'], ['/logs', 'logs', 'لاگ‌ها', 'list'], ['/backups', 'backups', 'بکاپ', 'archive']];
$flash = take_flash();
$once = $_SESSION['once'] ?? null; unset($_SESSION['once']);
?><!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title><?= h($title ?? '') ?> — <?= h($brand['name']) ?></title>
<link rel="icon" href="<?= h($brand['mark']) ?>">
<link rel="stylesheet" href="/assets/app.css?v=<?= PANEL_VERSION ?>">
<link rel="stylesheet" href="/brand.css?v=<?= h(substr(md5($brand['color']), 0, 8)) ?>">
<script src="/assets/app.js?v=<?= PANEL_VERSION ?>" defer></script>
</head>
<body class="<?= !empty($bare) ? 'bare' : 'app' ?>">
<?php if (!empty($bare)): ?>
<main class="auth-wrap"><?php foreach ($flash as [$t, $msg]): ?><div class="alert <?= h($t) ?>"><?= h($msg) ?></div><?php endforeach; ?><?= $content ?></main>
<?php else: ?>
<aside class="side" id="side">
  <a class="brand" href="/"><img src="<?= h($brand['logo']) ?>" alt="<?= h($brand['company']) ?>"></a>
  <div class="role-chip"><?= $isAdmin ? 'مدیریت سرور' : 'پنل میزبانی' ?></div>
  <nav>
    <?php foreach ($items as [$href, $key, $label, $ic]): ?>
      <a href="<?= $href ?>" class="<?= $nav === $key ? 'on' : '' ?>"><i class="ic ic-<?= $ic ?>"></i><?= $label ?></a>
    <?php endforeach; ?>
  </nav>
  <div class="side-foot">
    <a href="/security" class="<?= $nav === 'security' ? 'on' : '' ?>"><i class="ic ic-key"></i>امنیت حساب من</a>
    <form method="post" action="/logout"><?= csrf_field() ?><button class="linkish"><i class="ic ic-out"></i>خروج</button></form>
    <small><?= h($brand['company']) ?> · نسخه‌ی <?= fa(PANEL_VERSION) ?></small>
  </div>
</aside>
<div class="main">
  <header class="top">
    <button class="menu-btn" data-toggle="side" aria-label="منو">☰</button>
    <h1><?= h($title ?? '') ?></h1>
    <div class="who"><?= h($me['name'] ?: $me['username']) ?><?php if (!$isAdmin): ?> · <span class="ltr"><?= h($me['account']) ?></span><?php endif; ?></div>
  </header>
  <section class="content">
    <?php foreach ($flash as [$t, $msg]): ?><div class="alert <?= h($t) ?>"><?= h($msg) ?></div><?php endforeach; ?>
    <?php if ($once): ?>
      <div class="once card">
        <h3><?= h($once['title']) ?> — فقط همین یک بار نمایش داده می‌شود</h3>
        <table class="kv"><?php foreach ($once['rows'] as [$k, $v]): ?><tr><th><?= h($k) ?></th><td><code class="ltr copy"><?= h($v) ?></code></td></tr><?php endforeach; ?></table>
        <p class="muted">این اطلاعات را جایی امن ذخیره کنید؛ بعد از ترک صفحه دیگر دیده نمی‌شود.</p>
      </div>
    <?php endif; ?>
    <?= $content ?>
  </section>
</div>
<?php endif; ?>
</body>
</html>

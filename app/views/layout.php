<?php
/** @var array $brand */ /** @var ?array $me */ /** @var string $content */
$nav = $nav ?? '';
$isAdmin = role() === 'admin';
$items = $isAdmin
  ? [['/', 'home', 'داشبورد', 'grid'], ['/reports', 'reports', 'گزارش‌ها', 'chart'], ['/urls', 'urls', 'URL Manager', 'globe'], ['/terminal', 'terminal', 'ترمینال', 'term'], ['/accounts/new', 'new', 'اکانت جدید', 'plus'], ['/plans', 'plans', 'پکیج‌ها', 'box'], ['/users', 'users', 'کاربران پنل', 'users'], ['/backups', 'backups', 'بکاپ‌ها', 'archive'], ['/security-center', 'sec', 'مرکز امنیت', 'shield'], ['/settings', 'settings', 'تنظیمات و برند', 'sliders']]
  : [['/', 'home', 'پیشخوان', 'grid'], ['/usage', 'usage', 'مصرف و بازدید', 'chart'], ['/urls', 'urls', 'URL Manager', 'globe'], ['/files', 'files', 'مدیریت فایل', 'folder'], ['/apps', 'apps', 'اپ Node.js', 'node'], ['/cache', 'cache', 'کش', 'bolt'], ['/terminal', 'terminal', 'ترمینال', 'term'], ['/trash', 'trash', 'سطل زباله', 'trash'], ['/databases', 'databases', 'دیتابیس', 'db'], ['/email', 'email', 'ایمیل', 'mail'], ['/cron', 'cron', 'کرون‌جاب', 'clock'], ['/logs', 'logs', 'لاگ‌ها', 'list'], ['/backups', 'backups', 'بکاپ', 'archive']];
if ($isAdmin && !hosting_on()) {   // v1.6: server without hosting: no account, plan, URL, terminal or account-backup pages
    $items = array_values(array_filter($items, fn($x) => !in_array($x[1], ['urls', 'terminal', 'new', 'plans', 'backups'], true)));
}
if ($isAdmin && empty($bare) && !empty($me) && servers()['configured']) {   // v1.6: the server page exists only with /etc/onwebs-panel/server.json
    array_splice($items, 2, 0, [['/server', 'server', 'سرور', 'server']]);
    if (sites_enabled()) array_splice($items, 3, 0, [['/sites', 'sites', 'سایت‌ها', 'globe']]);   // v1.6 part C: "sites" in server.json
}
if (!$isAdmin && empty($bare) && !empty($me['account'])) {   // client: no terminal entry unless the owner opened it for this account
    try { $ok_ = plan_allows(account_info($me['account']), 'terminal'); } catch (Throwable) { $ok_ = false; }
    if (!$ok_) $items = array_values(array_filter($items, fn($x) => $x[1] !== 'terminal'));
}
$sw = null; $cur = null;
if ($isAdmin && empty($bare) && hosting_on()) {   // workspace switcher (whole server ↔ one account), list cached for a minute
    $c_ = $_SESSION['acct_nav'] ?? null;
    if (!$c_ || $c_[0] < time() - 60) {
        try { $c_ = [time(), array_map(fn($a) => [$a['label'] ?? '', count($a['domains']), $a['domains'][0]['name'] ?? '', !empty($a['suspended'])], helper('acct.list'))]; } catch (Throwable) { $c_ = [time(), []]; }
        $_SESSION['acct_nav'] = $c_;
    }
    $sw = $c_[1];
    if (preg_match('#^/account/([a-z][a-z0-9]{2,15})(/|$)#', parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '', $m_) && isset($sw[$m_[1]])) $cur = $m_[1];
    if ($cur) {
        $pre_ = '/account/' . $cur;
        $items = [['/', 'home', 'خلاصه‌ی اکانت', 'grid'], ['/usage', 'usage', 'مصرف و بازدید', 'chart'], ['/urls', 'urls', 'URL Manager', 'globe'], ['/files', 'files', 'مدیریت فایل', 'folder'], ['/apps', 'apps', 'اپ Node.js', 'node'], ['/cache', 'cache', 'کش', 'bolt'], ['/terminal', 'terminal', 'ترمینال', 'term'], ['/trash', 'trash', 'سطل زباله', 'trash'], ['/databases', 'databases', 'دیتابیس', 'db'], ['/email', 'email', 'ایمیل', 'mail'], ['/cron', 'cron', 'کرون‌جاب', 'clock'], ['/logs', 'logs', 'لاگ‌ها', 'list'], ['/backups', 'backups', 'بکاپ', 'archive']];
        $items = array_map(fn($x) => [$pre_ . ($x[0] === '/' ? '' : $x[0]), $x[1], $x[2], $x[3]], $items);
        $tab_ = preg_replace('#^/account/[a-z0-9]+/?#', '', parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH));
        $nav = $tab_ === '' ? 'home' : explode('/', $tab_)[0];
    }
}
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
  <?php if ($sw !== null): ?>
  <details class="switcher">
    <summary><span class="avatar <?= $cur ? '' : 't-srv' ?>"><?= $cur ? h(mb_strtoupper(mb_substr($sw[$cur][2] ?: $cur, 0, 1))) : '<i class="ic ic-grid"></i>' ?></span>
      <span class="sw-name"><strong><?= $cur ? h($sw[$cur][0] ?: $cur) : 'کل سرور' ?></strong><small><?= $cur ? h($cur) . ' · ' . fa($sw[$cur][1]) . ' دامنه' : fa(count($sw)) . ' اکانت' ?></small></span><span class="sw-caret">▾</span></summary>
    <div class="sw-menu">
      <input type="search" class="sw-search" placeholder="جستجوی اکانت یا دامنه…" data-filter=".sw-menu a.sw-item">
      <a class="sw-item <?= $cur ? '' : 'on' ?>" href="/"><span class="avatar t-srv"><i class="ic ic-grid"></i></span><span><strong>کل سرور</strong><small>داشبورد مدیر، گزارش‌ها، پکیج‌ها</small></span></a>
      <?php foreach ($sw as $u_ => [$l_, $n_, $d_, $s_]): ?>
        <a class="sw-item <?= $cur === $u_ ? 'on' : '' ?>" href="/account/<?= h($u_) ?>" data-k="<?= h(mb_strtolower($u_ . ' ' . $l_ . ' ' . $d_)) ?>"><span class="avatar <?= $s_ ? 't-gray' : '' ?>"><?= h(mb_strtoupper(mb_substr($d_ ?: $u_, 0, 1))) ?></span>
          <span><strong><?= h($l_ ?: $u_) ?></strong><small class="ltr"><?= h($d_) ?><?= $n_ > 1 ? ' +' . fa($n_ - 1) : '' ?></small></span></a>
      <?php endforeach; ?>
    </div>
  </details>
  <?php endif; ?>
  <div class="role-chip"><?= $cur ? 'پنل مشتری · دید مدیر' : ($isAdmin ? 'مدیریت سرور' : 'پنل میزبانی') ?></div>
  <nav>
    <?php foreach ($items as [$href, $key, $label, $ic]): ?>
      <a href="<?= $href ?>" class="<?= $nav === $key ? 'on' : '' ?>"><i class="ic ic-<?= $ic ?>"></i><?= $label ?></a>
    <?php endforeach; ?>
  </nav>
  <?php if ($cur): ?><a class="sw-back" href="/">→ بازگشت به مدیریت سرور</a><?php endif; ?>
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

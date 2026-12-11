<?php $acs = $t['accounts']; $liveN = array_sum(array_map(fn($a) => $a['live']['c'] + $a['live']['o'], $acs)); $onN = count(array_filter($acs, fn($a) => $a['terminal'])); ?>
<section class="hero">
  <div class="hero-top"><div><div class="hero-kicker">ترمینال · فقط مدیر</div><h2>ترمینال روی هر اکانت، با کاربر خود همان اکانت</h2>
    <p>ترمینال هیچ‌وقت root نیست؛ هر بار کد دومرحله‌ای تازه می‌خواهد، بعد از ۱۵ دقیقه بی‌کاری بسته می‌شود و کل جلسه ثبت می‌شود. مشتری‌ها ترمینال ندارند مگر اینجا برایشان باز کنید.</p></div></div>
  <div class="hero-kpis">
    <div class="kpi"><span>اکانت‌ها</span><b><?= fa(count($acs)) ?></b><small>هر کدام با کاربر لینوکسی جدا</small></div>
    <div class="kpi"><span>ترمینال باز برای مشتری</span><b><?= fa($onN) ?></b><small>پیش‌فرض: بسته</small></div>
    <div class="kpi"><span>ترمینال‌های باز الان</span><b><?= fa($liveN) ?></b><small>مدیر و مشتری</small></div>
  </div>
</section>

<div class="card">
  <h2>اکانت‌ها</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>اکانت</th><th>باز کردن ترمینال (مدیر)</th><th>دسترسی مشتری</th><th>باز الان</th></tr></thead>
    <tbody><?php foreach ($acs as $a): ?>
      <tr class="<?= $a['suspended'] ? 'dim' : '' ?>">
        <td><a href="/account/<?= h($a['user']) ?>"><strong><?= h($a['label']) ?></strong></a><div class="muted small ltr"><?= h($a['user']) ?> · <?= h($a['domain']) ?></div></td>
        <td><?php if ($a['suspended']): ?><span class="badge bad">تعلیق</span><?php else: ?><a class="btn small primary" href="/account/<?= h($a['user']) ?>/terminal">ترمینال <span class="ltr"><?= h($a['user']) ?>@</span></a><?php endif; ?></td>
        <td><?php if ($a['system']): ?><span class="muted small">اکانت سیستمی — فقط مدیر</span>
          <?php else: ?><form method="post" action="/terminal" class="row inline"><?= csrf_field() ?><input type="hidden" name="acct" value="<?= h($a['user']) ?>">
            <?php if ($a['terminal']): ?><span class="badge good">باز</span><button name="enabled" value="0" class="btn small danger" data-confirm="دسترسی ترمینال مشتری <?= h($a['user']) ?> بسته شود؟ ترمینال‌های باز او هم همین الان بسته می‌شوند.">بستن</button>
            <?php else: ?><span class="badge">بسته</span><button name="enabled" value="1" class="btn small" data-confirm="مشتری <?= h($a['user']) ?> بتواند ترمینال باز کند؟ فقط با کاربر خودش، با کد دومرحله‌ای و با ثبت کامل جلسه.">باز کردن برای مشتری</button><?php endif; ?></form><?php endif; ?></td>
        <td><?= $a['live']['o'] + $a['live']['c'] ? fa($a['live']['o'] + $a['live']['c']) . ($a['live']['c'] ? ' <span class="muted small">(' . fa($a['live']['c']) . ' مشتری)</span>' : '') : '<span class="muted">—</span>' ?></td>
      </tr>
    <?php endforeach; ?></tbody>
  </table></div>
</div>

<div class="card">
  <h2>جلسه‌های ثبت‌شده‌ی اخیر</h2>
  <?php if (!$t['recent']): ?><p class="muted">هنوز جلسه‌ای ثبت نشده.</p><?php else: ?>
  <div class="table-wrap"><table><thead><tr><th>جلسه</th><th>زمان</th><th>حجم ضبط</th></tr></thead><tbody>
    <?php foreach ($t['recent'] as $r): ?><tr><td class="ltr small"><?= h($r['file']) ?></td><td><?= jdate($r['mtime']) ?></td><td><?= size_fa($r['size']) ?></td></tr><?php endforeach; ?>
  </tbody></table></div>
  <p class="muted small">متن کامل هر جلسه روی سرور در <span class="ltr">/var/log/onwebs-panel/term/</span> (فقط root) نگه داشته می‌شود.</p><?php endif; ?>
</div>

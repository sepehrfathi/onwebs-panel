// OnWebs Panel — tiny progressive enhancements (no inline scripts; CSP script-src 'self').
document.addEventListener('click', function (e) {
  var t = e.target.closest('[data-confirm]');
  if (t && !confirm(t.getAttribute('data-confirm'))) { e.preventDefault(); e.stopPropagation(); return; }
  var m = e.target.closest('[data-toggle]');
  if (m) { document.getElementById(m.getAttribute('data-toggle')).classList.toggle('open'); }
  var c = e.target.closest('.copy');
  if (c && navigator.clipboard) { navigator.clipboard.writeText(c.textContent.trim()); c.classList.add('copied'); }
}, true);
document.addEventListener('submit', function (e) {
  var b = e.submitter;
  if (b && b.hasAttribute('data-busy')) {
    if (b.name) { var h = document.createElement('input'); h.type = 'hidden'; h.name = b.name; h.value = b.value; e.target.appendChild(h); }
    setTimeout(function () { b.disabled = true; b.textContent = b.getAttribute('data-busy'); }, 0);
  }
});
document.addEventListener('change', function (e) {
  var a = e.target.closest('[data-all]');
  if (a) document.querySelectorAll('input[name="' + a.getAttribute('data-all') + '"]').forEach(function (x) { x.checked = a.checked; });
  var f = e.target.closest('[data-fill]');
  if (f && f.value) document.getElementById(f.getAttribute('data-fill')).value = f.value;
  var s = e.target.closest('[data-show]');
  if (s) document.getElementById(s.getAttribute('data-show')).hidden = s.value !== 'client';
});
document.addEventListener('change', function (e) {
  var s = e.target.closest('[data-autosubmit]');
  if (s && s.form) s.form.submit();
});
// live filter (account switcher search)
document.addEventListener('input', function (e) {
  var f = e.target.closest('[data-filter]');
  if (!f) return;
  var q = f.value.trim().toLowerCase();
  document.querySelectorAll(f.getAttribute('data-filter')).forEach(function (a) {
    var k = a.getAttribute('data-k');
    if (k !== null) a.hidden = q !== '' && k.indexOf(q) < 0;
  });
});
// close open dropdowns (switcher, card actions) when clicking elsewhere
document.addEventListener('click', function (e) {
  document.querySelectorAll('details.switcher[open], details.acts-menu[open]').forEach(function (d) {
    if (!d.contains(e.target)) d.removeAttribute('open');
  });
});
document.addEventListener('toggle', function (e) {
  if (e.target.matches && e.target.matches('details.switcher') && e.target.open) {
    var s = e.target.querySelector('.sw-search'); if (s) s.focus();
  }
}, true);

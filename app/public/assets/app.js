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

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
// ---------- passkeys (WebAuthn): forms with class pk-form, data-passkey="get" | "create" ----------
(function () {
  function dec(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; var b = atob(s), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a.buffer; }
  function enc(buf) { var a = new Uint8Array(buf), s = ''; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function say(form, text) { var m = form.querySelector('.pk-msg'); if (m) { m.textContent = text; m.hidden = !text; } }
  async function post(url, fd) {
    var r = await fetch(url, { method: 'POST', body: fd, credentials: 'same-origin', headers: { 'Accept': 'application/json' } });
    try { return await r.json(); } catch (e) { return { error: 'پاسخ سرور نامعتبر بود؛ صفحه را دوباره باز کنید.' }; }
  }
  async function run(form) {
    var btn = form.querySelector('.pk-btn');
    if (!window.PublicKeyCredential || !navigator.credentials) { say(form, 'این مرورگر Passkey را پشتیبانی نمی‌کند.'); return; }
    var create = form.getAttribute('data-passkey') === 'create';
    say(form, ''); if (btn) btn.disabled = true;
    try {
      var fd = new FormData(form); fd.set('a', 'options');
      var o = await post(form.action, fd);
      if (o.error) { say(form, o.error); return; }
      var out = new FormData(); out.set('_csrf', fd.get('_csrf'));
      if (create) {
        o.challenge = dec(o.challenge); o.user.id = dec(o.user.id);
        o.excludeCredentials = (o.excludeCredentials || []).map(function (c) { return { type: c.type, id: dec(c.id) }; });
        var c = await navigator.credentials.create({ publicKey: o });
        out.set('a', 'register');
        out.set('clientDataJSON', enc(c.response.clientDataJSON));
        out.set('attestationObject', enc(c.response.attestationObject));
      } else {
        o.challenge = dec(o.challenge);
        o.allowCredentials = (o.allowCredentials || []).map(function (c) { return { type: c.type, id: dec(c.id) }; });
        var g = await navigator.credentials.get({ publicKey: o });
        out.set('a', 'verify');
        out.set('id', enc(g.rawId));
        out.set('clientDataJSON', enc(g.response.clientDataJSON));
        out.set('authenticatorData', enc(g.response.authenticatorData));
        out.set('signature', enc(g.response.signature));
        if (g.response.userHandle) out.set('userHandle', enc(g.response.userHandle));
      }
      var j = await post(form.action, out);
      if (j.redirect) { location.href = j.redirect; return; }
      say(form, j.error || 'انجام نشد.');
    } catch (e) {
      say(form, e && e.name === 'NotAllowedError' ? 'لغو شد یا زمانش تمام شد.' : e && e.name === 'InvalidStateError' ? 'این Passkey قبلاً روی همین دستگاه ثبت شده است.' : 'انجام نشد: ' + (e && e.message || e));
    } finally { if (btn) btn.disabled = false; }
  }
  document.addEventListener('submit', function (e) {
    var f = e.target.closest && e.target.closest('form.pk-form');
    if (!f) return;
    e.preventDefault();
    if (f.reportValidity && !f.reportValidity()) return;
    run(f);
  });
})();

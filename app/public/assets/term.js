// OnWebs Panel — web terminal client (xterm.js + WebSocket to /term/ws). The one-time ticket is sent as the first message.
(function () {
  var box = document.getElementById('term');
  if (!box || !window.Terminal) return;
  var term = new window.Terminal({ cursorBlink: true, fontSize: 14, fontFamily: 'ui-monospace, Menlo, Consolas, monospace', scrollback: 5000,
    theme: { background: '#0f1a2e', foreground: '#d6e0f5' } });
  var fit = new window.FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(box);
  fit.fit();
  var ws = new WebSocket('wss://' + location.host + '/term/ws');
  ws.binaryType = 'arraybuffer';
  var enc = new TextEncoder();
  ws.onopen = function () {
    ws.send(JSON.stringify({ ticket: box.getAttribute('data-ticket'), cols: term.cols, rows: term.rows }));
    box.removeAttribute('data-ticket');
    term.focus();
  };
  ws.onmessage = function (e) { term.write(typeof e.data === 'string' ? e.data : new Uint8Array(e.data)); };
  ws.onclose = function () { term.write('\r\n\x1b[90m[اتصال بسته شد — برای ترمینال جدید صفحه را دوباره باز کنید]\x1b[0m\r\n'); };
  term.onData(function (d) { if (ws.readyState === 1) ws.send(enc.encode(d)); });
  term.onResize(function (s) { if (ws.readyState === 1) ws.send(JSON.stringify({ t: 'r', c: s.cols, r: s.rows })); });
  window.addEventListener('resize', function () { fit.fit(); });
})();

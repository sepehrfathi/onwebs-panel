// OnWebs (ویرا وب آریا): apps written for cPanel/Passenger call server.listen() with no port.
// Outside Passenger that would pick a random port, so bind those calls to $PORT on 127.0.0.1.
"use strict";
const net = require("net");
const port = parseInt(process.env.PORT, 10);
if (port) {
  const orig = net.Server.prototype.listen;
  net.Server.prototype.listen = function (...a) {
    if (a.length === 0 || a[0] === undefined || a[0] === null || typeof a[0] === "function") {
      const cb = a.find((x) => typeof x === "function");
      return orig.call(this, port, "127.0.0.1", ...(cb ? [cb] : []));
    }
    return orig.apply(this, a);
  };
}

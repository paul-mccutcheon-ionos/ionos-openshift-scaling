'use strict';
// Part of the shared IONOS core used by the OpenShift and the Kubernetes scaling apps. Keep it free of
// OpenShift-specific logic: anything that only makes sense on OpenShift belongs in the app, not here.
// Express helpers: Server-Sent-Events streams and keep-alives that stop front proxies from cutting slow responses.
// app.use(sseKeepalive()); app.use('/api', slowJsonKeepalive());  makeSseHelpers(res, { run, onEvent, onFinish })

// Every Server-Sent-Events response gets a ': keepalive' comment every 15 s. Steps that stay silent for minutes (decompressing and converting an
// image, dnf, ISO generation) otherwise let a proxy close the connection and the browser reports 'network error' while the work continues.
function sseKeepalive() {
  return (req, res, next) => {
    const orig = res.setHeader.bind(res);
    res.setHeader = function (name, value) {
      const r = orig(name, value);
      if (String(name).toLowerCase() === 'content-type' && /text[/]event-stream/.test(String(value)) && !res._sseKeepalive) {
        res._sseKeepalive = setInterval(() => { try { if (!res.writableEnded && !res.destroyed) res.write(': keepalive' + String.fromCharCode(10, 10)); } catch (_) {} }, 15000);
        const stop = () => clearInterval(res._sseKeepalive);
        res.on('close', stop); res.on('finish', stop);
      }
      return r;
    };
    next();
  };
}

// Plain JSON requests that can take more than a minute (control-plane readiness against a slow cluster API) were cut off by the front
// proxy in front of nginx (HAProxy, ~60 s idle timeout): the browser got its "<html><body>504" page and reported "Unexpected token '<'".
// After 25 s without an answer, send the headers and a space every 20 s (leading whitespace is valid JSON); the JSON follows when ready.
// A late error keeps HTTP 200 (the status is already sent) and is marked with _lateStatus so the page still treats it as an error.
// Applies to every JSON POST under /api (Get Token runs `oc login` on the management host, which can also exceed 60 s); SSE
// endpoints send their headers at once, so the timer never fires for them.
function slowJsonKeepalive() {
  return (req, res, next) => {
    if (req.method !== 'POST') return next();
    let ka = null;
    const start = setTimeout(() => {
      if (res.headersSent || res.writableEnded) return;
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no' });
      res.write(' ');
      ka = setInterval(() => { try { if (!res.writableEnded && !res.destroyed) res.write(' '); } catch (_) {} }, 20000);
    }, 25000);
    const stop = () => { clearTimeout(start); if (ka) clearInterval(ka); };
    res.on('close', stop); res.on('finish', stop);
    const origJson = res.json.bind(res), origStatus = res.status.bind(res);
    let wantStatus = 200;
    res.status = code => { wantStatus = code; if (!res.headersSent) origStatus(code); return res; };
    res.json = body => {
      if (!res.headersSent) { stop(); return origJson(body); }
      stop();
      const out = wantStatus >= 400 && body && typeof body === 'object' ? { ...body, _lateStatus: wantStatus } : body;
      res.end(JSON.stringify(out));
      return res;
    };
    const origSend = res.send.bind(res);
    res.send = body => {
      if (!res.headersSent) { stop(); return origSend(body); }
      if (body && typeof body === 'object' && !Buffer.isBuffer(body)) return res.json(body);
      stop(); res.end(typeof body === 'string' && !/^\s*[[{"]/.test(body) ? JSON.stringify({ error: body, _lateStatus: wantStatus >= 400 ? wantStatus : undefined }) : body);
      return res;
    };
    next();
  };
}

// SSE helper factory. hooks (optional): { run, onEvent(run, obj), onFinish(run, status, message) } let the app keep a
// journal of a long-running phase, so a reloaded page can re-attach to it.
// SSE helper factory
function makeSseHelpers(res, hooks = {}) {
  res.setHeader('Content-Type',  'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection',    'keep-alive');
  res.flushHeaders();
  // A proxy in front of the app drops a stream that stays silent for a minute or so (dnf, downloads and ISO generation print
  // nothing for that long), which the wizard shows as an error while the work carries on. A comment line every 15 s prevents it.
  const keepAlive = setInterval(() => { try { res.write(': keepalive\n\n'); } catch (_) {} }, 15000);
  res.on('close', () => clearInterval(keepAlive));
  res.on('finish', () => clearInterval(keepAlive));
  // The phase keeps running when the browser goes away (reload, PC restart); its events go to the live run, which a resumed page re-attaches to.
  const run  = hooks.run;
  const emit = obj             => {
    if (run && hooks.onEvent) hooks.onEvent(run, obj);
    try { if (!res.writableEnded && !res.destroyed) res.write(`data: ${JSON.stringify(obj)}\n\n`); } catch (_) {}
  };
  const end  = ()              => { try { if (!res.writableEnded) res.end(); } catch (_) {} };
  const step = (label, status) => emit({ type: 'step', label, status });
  const log  = text            => emit({ type: 'log',  text });
  const done = (msg, data)     => { emit({ type: 'done',  message: msg, ...(data ? { data } : {}) }); end(); if (run && hooks.onFinish) hooks.onFinish(run, 'done'); };
  const fail = msg             => { emit({ type: 'error', message: msg }); end(); if (run && hooks.onFinish) hooks.onFinish(run, 'error', msg); };
  return { emit, step, log, done, fail };
}

module.exports = {
  sseKeepalive,
  slowJsonKeepalive,
  makeSseHelpers,
};

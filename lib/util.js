'use strict';
// Part of the shared IONOS core used by the OpenShift and the Kubernetes scaling apps. Keep it free of
// OpenShift-specific logic: anything that only makes sense on OpenShift belongs in the app, not here.
// Small formatting and request helpers.

function requireFields(res, body, fields) {
  for (const f of fields) {
    if (!body[f] && body[f] !== 0) {
      res.status(400).json({ error: `Field '${f}' is required.` });
      return false;
    }
  }
  return true;
}

function durMinutes(s) {
  if (!s) return null;
  let m = 0, x; const re = /(\d+(?:\.\d+)?)(h|m|s)/g;
  while ((x = re.exec(s))) m += x[2] === 'h' ? +x[1] * 60 : x[2] === 'm' ? +x[1] : +x[1] / 60;
  return m;
}

const pemNorm = s => (s || '').replace(/\s+/g, '');

const shortHash = s => require('crypto').createHash('sha256').update(pemNorm(s)).digest('hex').slice(0, 12);

function decodeDataUrl(src) {
  const m = /^data:([^,]*),([\s\S]*)$/.exec(src || '');
  if (!m) return null;
  return /;base64/.test(m[1]) ? Buffer.from(m[2], 'base64').toString('utf8') : decodeURIComponent(m[2]);
}

function encodeDataUrl(pem, oldSrc) {
  const m = /^(data:[^,]*,)/.exec(oldSrc || '');
  const prefix = m && /;base64/.test(m[1]) ? m[1] : 'data:text/plain;charset=utf-8;base64,';
  return prefix + Buffer.from(pem).toString('base64');
}

const sleepMs = ms => new Promise(r => setTimeout(r, ms));

function fmtBytes(b) {
  if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GiB';
  if (b >= 1048576)    return (b / 1048576).toFixed(1)    + ' MiB';
  if (b >= 1024)       return (b / 1024).toFixed(0)       + ' KiB';
  return b + ' B';
}

function fmtSeconds(s) {
  if (!isFinite(s) || s < 0) return '';
  if (s < 60)   return Math.round(s) + 's';
  if (s < 3600) return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

module.exports = {
  requireFields,
  durMinutes,
  pemNorm,
  shortHash,
  decodeDataUrl,
  encodeDataUrl,
  fmtBytes,
  fmtSeconds,
  sleepMs,
};

'use strict';
// Part of the shared IONOS core used by the OpenShift and the Kubernetes scaling apps. Keep it free of
// OpenShift-specific logic: anything that only makes sense on OpenShift belongs in the app, not here.
// Kubernetes API helpers (plain REST with a bearer token), node/pod predicates and a retry wrapper for API flaps.

const fetch = require('node-fetch');
const https = require('https');

// Cluster API servers usually present a self-signed or private-CA certificate; used only for calls to the cluster API URL.
const INSECURE_AGENT = new https.Agent({ rejectUnauthorized: false });

// Name used in error messages ('OpenShift API returned HTTP 404 ...'); each app sets its own.
let apiLabel = 'Kubernetes API';
function setApiLabel(label) { apiLabel = String(label || 'Kubernetes API'); }

async function kubeGet(apiUrl, urlPath, token) {
  const res = await fetch(`${apiUrl}${urlPath}`, {
    headers: { 'Authorization': `Bearer ${token}`, 'Accept': 'application/json' },
    agent: INSECURE_AGENT
  });
  if (!res.ok) {
    let detail = '';
    try {
      const body = await res.json();
      detail = body.message || body.reason || JSON.stringify(body);
    } catch (_) {
      detail = await res.text().catch(() => '');
    }
    const err = new Error(`${apiLabel} returned HTTP ${res.status}${detail ? ': ' + detail : ''} (${urlPath})`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

async function kubePatch(apiUrl, urlPath, token, body) {
  const res = await fetch(`${apiUrl}${urlPath}`, {
    method: 'PATCH',
    headers: {
      'Authorization': `Bearer ${token}`,
      'Content-Type': 'application/merge-patch+json',
      'Accept': 'application/json'
    },
    body: JSON.stringify(body),
    agent: INSECURE_AGENT
  });
  if (!res.ok) {
    const text = await res.text();
    const err  = new Error(`${apiLabel} PATCH ${urlPath} returned ${res.status}: ${text}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

async function kubePut(apiUrl, urlPath, token, body) {
  const res = await fetch(`${apiUrl}${urlPath}`, {
    method: 'PUT',
    headers: {
      'Authorization': `Bearer ${token}`,
      'Content-Type': 'application/json',
      'Accept': 'application/json'
    },
    body: JSON.stringify(body),
    agent: INSECURE_AGENT
  });
  if (!res.ok) {
    const text = await res.text();
    const err  = new Error(`${apiLabel} PUT ${urlPath} returned ${res.status}: ${text}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

async function kubeDelete(apiUrl, urlPath, token) {
  const res = await fetch(`${apiUrl}${urlPath}`, {
    method: 'DELETE',
    headers: { 'Authorization': `Bearer ${token}`, 'Accept': 'application/json' },
    agent: INSECURE_AGENT
  });
  if (!res.ok) {
    const text = await res.text();
    const err  = new Error(`${apiLabel} DELETE ${urlPath} returned ${res.status}: ${text}`);
    err.status = res.status;
    throw err;
  }
  // 200/202/204 — parse JSON only if there is a body
  const ct = res.headers.get('content-type') || '';
  return ct.includes('json') ? res.json() : {};
}

// Create-or-replace one object. `base` is the collection path (no host).
async function kubeApply(apiUrl, token, base, name, body) {
  let existing = null;
  try { existing = await kubeGet(apiUrl, `${base}/${encodeURIComponent(name)}`, token); }
  catch (e) { if (e.status !== 404) throw e; }
  if (existing) {
    body.metadata.resourceVersion = existing.metadata.resourceVersion;
    return kubePut(apiUrl, `${base}/${encodeURIComponent(name)}`, token, body);
  }
  const r = await fetch(`${apiUrl}${base}`, {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json', 'Accept': 'application/json' },
    body: JSON.stringify(body), agent: INSECURE_AGENT
  });
  if (!r.ok) throw new Error(`POST ${base} returned ${r.status}: ${await r.text()}`);
  return r.json();
}

async function removeNodeTaints(apiUrl, token, nodeName, keys) {
  const node = await kubeGet(apiUrl, `/api/v1/nodes/${encodeURIComponent(nodeName)}`, token);
  const have = node.spec?.taints || [];
  const keep = have.filter(t => !keys.includes(t.key));
  if (keep.length === have.length) return false;
  await kubePatch(apiUrl, `/api/v1/nodes/${encodeURIComponent(nodeName)}`, token, { spec: { taints: keep.length ? keep : null } });
  return true;
}

const isMasterNode = n => 'node-role.kubernetes.io/master' in (n.metadata?.labels || {}) || 'node-role.kubernetes.io/control-plane' in (n.metadata?.labels || {});

const isNodeReady  = n => (n.status?.conditions || []).some(c => c.type === 'Ready' && c.status === 'True');

const nodeIpOf     = n => (n.status?.addresses || []).find(a => a.type === 'InternalIP')?.address;

const podReady     = p => p.status?.phase === 'Running' && (p.status?.containerStatuses || []).length > 0 && (p.status.containerStatuses || []).every(c => c.ready);

// The API server answers 429 "storage is (re)initializing", 5xx or times out for a while whenever etcd restarts or rolls a new
// revision, which happens after every control-plane membership change. A long-running add/retire must ride that out, not abort.
async function retryTransient(fn, { tries = 14, delayMs = 15000, alsoRetry = null } = {}) {
  for (let i = 0; ; i++) {
    try { return await fn(); }
    catch (e) {
      const transient = [429, 500, 502, 503, 504].includes(e.status) || (alsoRetry && alsoRetry.test(e.message || '')) ||
        /HTTP 429|HTTP 50[0234]|storage is \(re\)initializing|ECONNRESET|ETIMEDOUT|ECONNREFUSED|EAI_AGAIN|ECONNABORTED|EPIPE|socket hang up|socket disconnected|TLS connection|timed? ?out|TLS handshake|unexpected EOF|Unable to connect to the server|connection refused|leader/i.test(e.message || '');
      if (!transient || i >= tries - 1) throw e;
      await new Promise(r => setTimeout(r, delayMs));
    }
  }
}

const kubePostJson = async (apiUrl, urlPath, token, body) => {
  const res = await fetch(`${apiUrl}${urlPath}`, { method: 'POST', headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json', 'Accept': 'application/json' }, body: JSON.stringify(body), agent: INSECURE_AGENT });
  if (!res.ok) { const e = new Error(`${apiLabel} POST ${urlPath} returned ${res.status}: ${(await res.text()).slice(0, 200)}`); e.status = res.status; throw e; }
  return res.json().catch(() => ({}));
};

module.exports = {
  INSECURE_AGENT,
  setApiLabel,
  kubeGet,
  kubePatch,
  kubePut,
  kubeDelete,
  kubeApply,
  kubePostJson,
  removeNodeTaints,
  isMasterNode,
  isNodeReady,
  nodeIpOf,
  podReady,
  retryTransient,
};

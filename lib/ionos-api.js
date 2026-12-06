'use strict';
// Part of the shared IONOS core used by the OpenShift and the Kubernetes scaling apps. Keep it free of
// OpenShift-specific logic: anything that only makes sense on OpenShift belongs in the app, not here.
// IONOS Cloud API v6 helpers: REST calls, request/state polling, locations and CPU families, naming helpers.

const fetch = require('node-fetch');

const CLOUD_API = 'https://api.ionos.com/cloudapi/v6';

// IONOS block-storage performance classes. Current API values are ESSENTIAL / BALANCED /
// PERFORMANCE (formerly HDD / SSD Standard / SSD Premium; legacy names are deprecated for new
// volumes). Accepts either naming and returns the current API value.
function volClass(v, dflt = 'BALANCED') {
  const k = String(v || '').trim().toUpperCase().replace(/_/g, ' ');
  if (k === 'PERFORMANCE' || k === 'SSD PREMIUM') return 'PERFORMANCE';
  if (k === 'BALANCED' || k === 'SSD STANDARD' || k === 'SSD') return 'BALANCED';
  if (k === 'ESSENTIAL' || k === 'HDD') return 'ESSENTIAL';
  return dflt;
}

async function ionosGet(urlPath, ionosToken) {
  const res = await fetch(`${CLOUD_API}${urlPath}`, {
    headers: { 'Authorization': `Bearer ${ionosToken}`, 'Accept': 'application/json' }
  });
  if (!res.ok) {
    const text = await res.text();
    const err  = new Error(`IONOS Cloud API ${urlPath} returned ${res.status}: ${text}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

async function ionosPost(urlPath, ionosToken, body) {
  const res = await fetch(`${CLOUD_API}${urlPath}`, {
    method:  'POST',
    headers: {
      'Authorization': `Bearer ${ionosToken}`,
      'Content-Type': 'application/json',
      'Accept': 'application/json'
    },
    body: JSON.stringify(body)
  });
  if (!res.ok) {
    const text = await res.text();
    const err  = new Error(`IONOS Cloud API POST ${urlPath} returned ${res.status}: ${text}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

async function ionosPatch(urlPath, ionosToken, body) {
  const res = await fetch(`${CLOUD_API}${urlPath}`, {
    method:  'PATCH',
    headers: {
      'Authorization': `Bearer ${ionosToken}`,
      'Content-Type': 'application/json',
      'Accept': 'application/json'
    },
    body: JSON.stringify(body)
  });
  if (!res.ok) {
    const text = await res.text();
    const err  = new Error(`IONOS Cloud API PATCH ${urlPath} returned ${res.status}: ${text}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

// PATCH that waits for IONOS's asynchronous request to finish and throws if it FAILED. A 202 only means "accepted":
// e.g. making a legacy-BIOS volume the boot device of a Sierra Forest server is accepted and then fails in the
// request, with the reason in the request status (and nothing changes).
async function ionosPatchChecked(urlPath, ionosToken, body, timeoutMs = 180000) {
  const res = await fetch(`${CLOUD_API}${urlPath}`, {
    method: 'PATCH',
    headers: { 'Authorization': `Bearer ${ionosToken}`, 'Content-Type': 'application/json', 'Accept': 'application/json' },
    body: JSON.stringify(body)
  });
  if (!res.ok) throw new Error(`IONOS Cloud API PATCH ${urlPath} returned ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const loc = res.headers.get('location');
  if (!loc) return;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    await new Promise(r => setTimeout(r, 3000));
    const st = await (await fetch(loc, { headers: { 'Authorization': `Bearer ${ionosToken}`, 'Accept': 'application/json' } })).json().catch(() => ({}));
    const s = st.metadata?.status;
    if (s === 'DONE') return;
    if (s === 'FAILED') throw new Error(`IONOS request failed for PATCH ${urlPath}: ${st.metadata?.message || 'no message'}`);
  }
  throw new Error(`Timed out waiting for IONOS to apply PATCH ${urlPath}`);
}

// Detach a volume or similar sub-resource without deleting the resource itself.
async function ionosDetach(urlPath, ionosToken) {
  const res = await fetch(`${CLOUD_API}${urlPath}`, {
    method:  'DELETE',
    headers: { 'Authorization': `Bearer ${ionosToken}`, 'Accept': 'application/json' }
  });
  if (!res.ok) {
    const text = await res.text();
    const err  = new Error(`IONOS Cloud API DELETE ${urlPath} returned ${res.status}: ${text}`);
    err.status = res.status;
    throw err;
  }
}

// Server lifecycle actions: start / stop / reboot (POST with no body, returns 202).
async function ionosAction(urlPath, ionosToken) {
  const res = await fetch(`${CLOUD_API}${urlPath}`, {
    method:  'POST',
    headers: { 'Authorization': `Bearer ${ionosToken}`, 'Accept': 'application/json' }
  });
  if (!res.ok) {
    const text = await res.text();
    const err  = new Error(`IONOS Cloud API POST ${urlPath} returned ${res.status}: ${text}`);
    err.status = res.status;
    throw err;
  }
}

// Poll a resource until its metadata.state is one of the accepted states (or FAILED / timeout).
async function ionosWaitState(urlPath, ionosToken, acceptStates = ['AVAILABLE'], timeoutMs = 180000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    await new Promise(r => setTimeout(r, 4000));
    let data;
    try {
      data = await ionosGet(urlPath, ionosToken);
    } catch (e) {
      // A rejected token never recovers by waiting: fail now with the real reason instead of timing out minutes later.
      if (e.status === 401 || e.status === 403) {
        const err = new Error(`IONOS rejected the API token (HTTP ${e.status}) while waiting for ${urlPath}. The token has expired or been revoked: create a new token, put it in the wizard and retry (the steps already done are reused).`);
        err.status = e.status;
        throw err;
      }
      continue;   // transient error (network, 5xx, 404 right after create): keep polling
    }
    const state = data?.metadata?.state;
    if (acceptStates.includes(state)) return data;
    if (state === 'FAILED') {
      const err = new Error(`Resource ${urlPath} entered FAILED state`);
      err.status = 500;
      throw err;
    }
  }
  const err = new Error(`Timed out after ${timeoutMs / 1000}s waiting for ${urlPath} to become ${acceptStates.join(' or ')}`);
  err.status = 504;
  throw err;
}

// Convenience wrapper — most resources settle to AVAILABLE
function ionosWaitAvailable(urlPath, ionosToken, timeoutMs = 180000) {
  return ionosWaitState(urlPath, ionosToken, ['AVAILABLE'], timeoutMs);
}

// Wait for a server to finish stopping — IONOS sets stopped servers to INACTIVE
function ionosWaitStopped(urlPath, ionosToken, timeoutMs = 120000) {
  return ionosWaitState(urlPath, ionosToken, ['INACTIVE', 'AVAILABLE'], timeoutMs);
}

// Instance type text for a MachineSet's providerSpec (the console's MachineSets "Instance type" column reads
// providerSpec.value.instanceType). Same naming as the provider's machine.openshift.io/instance-type label, so the
// MachineSets and Machines pages agree: dcore-8c-16g, vcpu-4c-8g, cube-basic-m, gpu-h200-s.
function ionosInstanceType(serverType, cores, ramMB, templateName) {
  const slug = t => String(t || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  const size = `${cores}c-${Math.floor((Number(ramMB) + 512) / 1024)}g`;
  let tpl = slug(templateName);
  switch (String(serverType).toUpperCase()) {
    case 'CUBE': tpl = tpl.replace(/-cube/g, '').replace(/cube-/g, ''); return 'cube-' + (tpl || size);
    case 'GPU':  return 'gpu-' + (tpl || size);
    case 'VCPU': return 'vcpu-' + size;
    default:     return 'dcore-' + size;
  }
}

// IONOS counts all SSD-class volumes and DAS (Cube) storage together against one contract limit (ssdLimitPerContract),
// across EVERY datacenter in the contract. The DCD shows them as separate bars, which hides how close the sum is.
async function ionosStorageHeadroom(token) {
  const c = await ionosGet('/contracts', token);
  const rl = c.items?.[0]?.properties?.resourceLimits;
  if (!rl || !rl.ssdLimitPerContract) return null;
  const usedMiB = (rl.ssdVolumeProvisioned || 0) + (rl.dasVolumeProvisioned || 0);
  return { limitGiB: Math.round(rl.ssdLimitPerContract / 1024), usedGiB: Math.round(usedMiB / 1024), freeGiB: Math.round((rl.ssdLimitPerContract - usedMiB) / 1024) };
}

// A server-create request that IONOS accepted (202) but then FAILED asynchronously leaves no server behind, yet the
// provider keeps polling the id it was given. Look the failure up so the wait can stop with the real reason.
async function ionosFailedServerCreate(token, dc, sinceMs) {
  const d = await ionosGet('/requests?depth=2&limit=100&filter.method=POST', token);   // newest first; filter by time here (IONOS's createdAfter filter format is picky)
  const hit = (d.items || [])
    .filter(q => (q.properties?.url || '').includes(`/datacenters/${dc}/servers?`) && Date.parse(q.metadata?.createdDate) >= sinceMs - 60000 &&
                 q.metadata?.requestStatus?.metadata?.status === 'FAILED')
    .sort((a, b) => b.metadata.createdDate.localeCompare(a.metadata.createdDate))[0];
  return hit ? (hit.metadata.requestStatus.metadata.message || 'the request FAILED').replace(/^\[[^\]]+\]\s*/, '') : null;
}

// A Cube template is one of the "Basic" / "Memory" Cube sizes — not a GPU (H200) template.
function isCubeTemplate(t) {
  const p = t?.properties || {};
  return /cube/i.test(p.name || '') && !/gpu/i.test(p.category || '');
}

// GET that tolerates IONOS read-after-write lag (a just-created server can briefly 404 or
// have no NIC IP yet): retries until the resource exists and `ready(result)` is true.
async function ionosGetRetry(path, token, ready = () => true, tries = 18, delayMs = 5000) {
  let lastErr;
  for (let i = 0; i < tries; i++) {
    try { const r = await ionosGet(path, token); if (ready(r)) return r; lastErr = new Error('resource not ready yet'); }
    catch (e) { lastErr = e; if (!/404|not ready/i.test(e.message || '')) throw e; }
    await new Promise(r => setTimeout(r, delayMs));
  }
  throw lastErr;
}

// Public IP blocks are reserved in the shared Frankfurt pool (de/fra) for all three sites;
// the API rejects de/fra/1 and de/fra/2 ("Please use location de/fra instead").
function ipBlockLocation(loc) { return /^de\/fra\/\d+$/.test(loc || '') ? 'de/fra' : loc; }

// IONOS FTP hostname from VDC location: de/fra/2 → ftp-fra-2.ionos.com
function ftpHostForLoc(loc) {
  const p    = (loc || 'de/fra').split('/');
  const city = p[1] || p[0] || 'fra';
  const zone = p[2] || '';
  return zone ? `ftp-${city}-${zone}.ionos.com` : `ftp-${city}.ionos.com`;
}

// IONOS FTP hostname from VDC location: de/fra/2 → ftp-fra-2.ionos.com
function ftpHostForLoc(loc) {
  const p    = (loc || 'de/fra').split('/');
  const city = p[1] || p[0] || 'fra';
  const zone = p[2] || '';
  return zone ? `ftp-${city}-${zone}.ionos.com` : `ftp-${city}.ionos.com`;
}

// topology.kubernetes.io/zone value for a node in a given IONOS location.
// Accepts either slash form (de/fra, de/fra/1, de/fra/2) or the Machine API
// dash form already used for cross-site Frankfurt diversity (de-fra,
// de-fra-1, de-fra-2) — the physical DC sites reachable via PCC must map to
// distinct zones so topology-spread-aware workloads (and OPCT) see them as
// separate failure domains, not one merged zone.
function ionosZoneFromLocation(loc) {
  if (!loc) return 'de-fra';
  if (!loc.includes('/')) return loc; // already dash form, e.g. de-fra-2
  const known = { 'de/fra': 'de-fra', 'de/fra/1': 'de-fra-1', 'de/fra/2': 'de-fra-2' };
  return known[loc] || loc.replace(/\//g, '-');
}

// Hardcoded fallbacks by exact IONOS location, used only when the live
// /locations/{...} lookup below fails. Frankfurt's 3 sites are physically
// distinct DCs with independent hardware — de/fra/1 and de/fra/2 are NOT
// variants of de/fra, so this must be keyed by the full location string,
// never a "/N" suffix stripped down to a shared base. Confirmed against the
// live IONOS Locations API on 2026-08-21:
//   de/fra   (frankfurt)      → INTEL_XEON, AMD_EPYC
//   de/fra/1 (frankfurt-west) → INTEL_SIERRAFOREST, AMD_TURIN   (no AMD_EPYC!)
//   de/fra/2 (frankfurt-east) → AMD_EPYC, INTEL_SIERRAFOREST, AMD_TURIN
const CPU_FAMILY_DEFAULTS = {
  'de/fra':   [{ family: 'INTEL_XEON' }, { family: 'AMD_EPYC' }],
  'de/fra/1': [{ family: 'INTEL_SIERRAFOREST' }, { family: 'AMD_TURIN' }],
  'de/fra/2': [{ family: 'AMD_EPYC' }, { family: 'INTEL_SIERRAFOREST' }, { family: 'AMD_TURIN' }],
  'de/txl':   [{ family: 'AMD_EPYC' }, { family: 'INTEL_XEON' }],
  'gb/lhr':   [{ family: 'AMD_EPYC' }, { family: 'INTEL_XEON' }],
  'gb/bhx':   [{ family: 'AMD_EPYC' }, { family: 'INTEL_ICELAKE' }],
  'us/las':   [{ family: 'AMD_EPYC' }, { family: 'INTEL_XEON' }],
  'us/ewr':   [{ family: 'AMD_EPYC' }, { family: 'INTEL_XEON' }],
  'es/vit':   [{ family: 'AMD_EPYC' }, { family: 'INTEL_XEON' }],
  'fr/par':   [{ family: 'AMD_EPYC' }, { family: 'INTEL_XEON' }],
};

// Shared by /api/new-cluster/cpu-families and the create-infra fallback below.
// IONOS's Locations API takes the location's exact id as-is, e.g.
// /locations/de/fra/1 — do NOT strip any "/N" suffix before calling it, that
// silently queries a *different*, unrelated site (see comment above).
// The location API lists every CPU family the site ever supported, including legacy ones the DCD no longer offers (de/fra/2
// still lists AMD_EPYC and INTEL_ICELAKE next to Sierra Forest and Turin; ordering EPYC there fails with VDC-5-601 "not enough
// physical resources"). There is no orderability flag in the API, so: where a modern family exists at the location, mark the
// legacy ones and sort them last, so callers default to a family that can really be ordered.
const LEGACY_CPU_FAMILIES = ['AMD_EPYC', 'AMD_OPTERON', 'INTEL_XEON', 'INTEL_SKYLAKE', 'INTEL_ICELAKE'];

const MODERN_CPU_FAMILIES = ['INTEL_SIERRAFOREST', 'AMD_TURIN'];

// The Locations API also lists families a site does not actually offer (gb/bhx lists AMD_TURIN, but Worcester only has
// AMD EPYC Milan and Intel Ice Lake). Where a site's real hardware is known, only those families are offered.
const ORDERABLE_CPU_FAMILIES = { 'gb/bhx': ['AMD_EPYC', 'INTEL_ICELAKE'] };

function orderableCpuFamilies(location, names) {
  const only = ORDERABLE_CPU_FAMILIES[location];
  if (!only) return names;
  const f = names.filter(n => only.includes(n));
  return f.length ? f : names;
}

function rankCpuFamilies(names) {
  const hasModern = names.some(n => MODERN_CPU_FAMILIES.includes(n));
  const legacy = new Set(hasModern ? names.filter(n => LEGACY_CPU_FAMILIES.includes(n)) : []);
  const order = [...names].sort((a, b) => (legacy.has(a) - legacy.has(b)) || (names.indexOf(a) - names.indexOf(b)));
  return { order, legacy };
}

async function resolveCpuFamiliesForLocation(location, token) {
  try {
    const data  = await ionosGet(`/locations/${location}`, token);
    const archs = data?.properties?.cpuArchitecture || [];
    if (archs.length > 0) {
      const { order, legacy } = rankCpuFamilies(orderableCpuFamilies(location, archs.map(a => a.cpuFamily)));
      return {
        families: order.map(name => { const a = archs.find(x => x.cpuFamily === name);
          return {
            family:    a.cpuFamily,
            maxCores:  a.maxCores,
            maxRamGB:  Math.round((a.maxRam || 0) / 1024),
            vendor:    a.vendor || '',
            legacy:    legacy.has(a.cpuFamily),
          }; })
      };
    }
  } catch (_) { /* fall through to defaults */ }
  return {
    families: CPU_FAMILY_DEFAULTS[location] || [{ family: 'AMD_EPYC' }, { family: 'INTEL_XEON' }, { family: 'AMD_TURIN' }],
    fallback: true,
  };
}

module.exports = {
  CLOUD_API,
  volClass,
  ionosGet,
  ionosPost,
  ionosPatch,
  ionosPatchChecked,
  ionosDetach,
  ionosAction,
  ionosWaitState,
  ionosWaitAvailable,
  ionosWaitStopped,
  ionosInstanceType,
  ionosStorageHeadroom,
  ionosFailedServerCreate,
  isCubeTemplate,
  ionosGetRetry,
  ipBlockLocation,
  ftpHostForLoc,
  ionosZoneFromLocation,
  CPU_FAMILY_DEFAULTS,
  LEGACY_CPU_FAMILIES,
  MODERN_CPU_FAMILIES,
  ORDERABLE_CPU_FAMILIES,
  orderableCpuFamilies,
  rankCpuFamilies,
  resolveCpuFamiliesForLocation,
};

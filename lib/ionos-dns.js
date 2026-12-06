'use strict';
// Part of the shared IONOS core used by the OpenShift and the Kubernetes scaling apps. Keep it free of
// OpenShift-specific logic: anything that only makes sense on OpenShift belongs in the app, not here.
// IONOS DNS: consumer DNS (api.hosting.ionos.com, API key) and IONOS Cloud DNS (dns.de-fra.ionos.com, API token).
// records: [{ name, type, content, ttl }] - fully qualified for consumer DNS, relative to the zone for Cloud DNS.

const fetch = require('node-fetch');

const CONSUMER_DNS_API = 'https://api.hosting.ionos.com/dns/v1';

const CLOUD_DNS_API    = 'https://dns.de-fra.ionos.com';

async function consumerDns(cfg, method, p, body) {
  const r = await fetch(CONSUMER_DNS_API + p, {
    method,
    headers: { 'X-API-Key': `${cfg.keyPrefix}.${cfg.keySecret}`, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`IONOS DNS API ${method} ${p} returned ${r.status}: ${text.slice(0, 300)}`);
  try { return JSON.parse(text); } catch { return text; }
}

// records: [{ name: <fully qualified>, type, content, ttl }]
async function ensureConsumerRecords(cfg, records, log) {
  const zones = await consumerDns(cfg, 'GET', '/zones');
  const zone = (Array.isArray(zones) ? zones : []).find(z => z.name === cfg.domain);
  if (!zone) throw new Error(`DNS zone "${cfg.domain}" was not found in the IONOS DNS account (found: ${(zones || []).map(z => z.name).join(', ') || 'none'}).`);
  const full = await consumerDns(cfg, 'GET', `/zones/${zone.id}`);
  const existing = full.records || [];
  for (const rec of records) {
    const ex = existing.find(e => e.name === rec.name && e.type === rec.type);
    if (ex && ex.content === rec.content) { log(`  (exists) ${rec.type} ${rec.name} -> ${rec.content}\n`); continue; }
    if (ex) {
      await consumerDns(cfg, 'PUT', `/zones/${zone.id}/records/${ex.id}`, { name: rec.name, type: rec.type, content: rec.content, ttl: rec.ttl || 3600, disabled: false });
      log(`  (updated) ${rec.type} ${rec.name} -> ${rec.content}\n`);
    } else {
      await consumerDns(cfg, 'POST', `/zones/${zone.id}/records`, [{ name: rec.name, type: rec.type, content: rec.content, ttl: rec.ttl || 3600, disabled: false }]);
      log(`  (new)    ${rec.type} ${rec.name} -> ${rec.content}\n`);
    }
  }
  return { zoneName: cfg.domain, nameservers: [] };
}

async function cloudDnsApi(token, method, p, body) {
  const r = await fetch(CLOUD_DNS_API + p, {
    method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`IONOS Cloud DNS API ${method} ${p} returned ${r.status}: ${text.slice(0, 300)}`);
  try { return JSON.parse(text); } catch { return text; }
}

// All Cloud DNS zones of the contract the token belongs to (paged). `delegated` says whether the public NS records of
// the zone already point at the IONOS name servers (true/false), or null when that could not be determined.
async function listCloudDnsZones(token) {
  const out = [];
  for (let offset = 0; offset < 2000; offset += 100) {
    const page = await cloudDnsApi(token, 'GET', `/zones?limit=100&offset=${offset}`);
    const items = page.items || [];
    for (const z of items) {
      out.push({
        id: z.id, name: z.properties?.zoneName, enabled: z.properties?.enabled !== false,
        description: z.properties?.description || '', state: z.metadata?.state || '',
        nameservers: z.metadata?.nameservers || [],
      });
    }
    if (items.length < 100) break;
  }
  await Promise.all(out.map(async z => {
    z.delegated = null;
    if (!z.name || !z.nameservers.length) return;
    try {
      const have = (await require('dns').promises.resolveNs(z.name)).map(n => n.toLowerCase().replace(/\.$/, ''));
      const want = z.nameservers.map(n => n.toLowerCase().replace(/\.$/, ''));
      z.delegated = want.some(n => have.includes(n));
    } catch (_) { z.delegated = false; }
  }));
  out.sort((a, b) => String(a.name).localeCompare(String(b.name)));
  return out;
}

// Create/refresh the cluster's records inside an EXISTING (delegated) Cloud DNS zone. Record names are relative to the zone.
async function ensureCloudDnsRecords(cfg, zoneName, records, log) {
  const found = await cloudDnsApi(cfg.token, 'GET', `/zones?filter.zoneName=${encodeURIComponent(zoneName)}`);
  const zone = (found.items || []).find(z => z.properties?.zoneName === zoneName) || (found.items || [])[0];
  if (!zone) throw new Error(`Cloud DNS zone "${zoneName}" was not found in this contract. Pick one of the delegated domains from the list.`);
  log(`  Using Cloud DNS zone ${zoneName} (${zone.metadata?.state || 'state unknown'})
`);
  const zoneId = zone.id;
  const recs = await cloudDnsApi(cfg.token, 'GET', `/zones/${zoneId}/records?limit=1000`);
  const existing = recs.items || [];
  for (const rec of records) {
    const ex = existing.find(e => e.properties?.name === rec.name && e.properties?.type === rec.type);
    if (ex && ex.properties.content === rec.content) { log(`  (exists) ${rec.type} ${rec.name} -> ${rec.content}
`); continue; }
    if (ex) {
      await cloudDnsApi(cfg.token, 'PUT', `/zones/${zoneId}/records/${ex.id}`, { properties: { name: rec.name, type: rec.type, content: rec.content, ttl: rec.ttl || 3600, enabled: true } });
      log(`  (updated) ${rec.type} ${rec.name} -> ${rec.content}
`);
    } else {
      await cloudDnsApi(cfg.token, 'POST', `/zones/${zoneId}/records`, { properties: { name: rec.name, type: rec.type, content: rec.content, ttl: rec.ttl || 3600, enabled: true } });
      log(`  (new)    ${rec.type} ${rec.name} -> ${rec.content}
`);
    }
  }
  return { zoneName, nameservers: zone.metadata?.nameservers || [] };
}

module.exports = {
  CONSUMER_DNS_API,
  CLOUD_DNS_API,
  consumerDns,
  ensureConsumerRecords,
  cloudDnsApi,
  listCloudDnsZones,
  ensureCloudDnsRecords,
};

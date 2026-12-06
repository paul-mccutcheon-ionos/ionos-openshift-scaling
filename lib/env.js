'use strict';
// Part of the shared IONOS core used by the OpenShift and the Kubernetes scaling apps. Keep it free of
// OpenShift-specific logic: anything that only makes sense on OpenShift belongs in the app, not here.

const dotenv = require('dotenv');
const fs = require('fs');
const path = require('path');

// Load .env, additionally accepting a PEM/OpenSSH private key pasted as a normal
// multi-line block (KEY=-----BEGIN ... newline ... -----END ...-----), which dotenv
// alone would truncate to the first line. Quoted and \n-escaped forms still work.
function loadEnv(dir, override = false) {
  dotenv.config({ override, quiet: true });
  let text;
  try { text = fs.readFileSync(path.join(dir, '.env'), 'utf8'); } catch { return; }
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!m) continue;
    let j = i, first = m[2].trim();
    // KEY= on its own line with the key block starting on the next line
    if (!first && j + 1 < lines.length && /^["']?-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(lines[j + 1].trim())) first = lines[++j].trim();
    if (!/^["']?-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(first)) continue;
    const parts = [first];
    while (!/-----END [A-Z ]*PRIVATE KEY-----/.test(parts[parts.length - 1]) && j + 1 < lines.length) {
      j++;
      parts.push(lines[j].trim());
    }
    if (!/-----END [A-Z ]*PRIVATE KEY-----/.test(parts[parts.length - 1])) continue;
    if (!override && process.env[m[1]] !== undefined && process.env[m[1]] !== "") { i = j; continue; }
    process.env[m[1]] = parts.join('\n').replace(/^["']|["']$/g, '');
    i = j;
  }
}

module.exports = {
  loadEnv,
};

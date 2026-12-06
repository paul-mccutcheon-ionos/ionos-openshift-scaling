'use strict';
// Part of the shared IONOS core used by the OpenShift and the Kubernetes scaling apps. Keep it free of
// OpenShift-specific logic: anything that only makes sense on OpenShift belongs in the app, not here.
// SSH helpers: every command is sent to `bash -s` on stdin, so no shell escaping is needed.

const { Client: Ssh } = require('ssh2');

function sshConnect(host, username, privateKey, passphrase) {
  return new Promise((resolve, reject) => {
    const conn = new Ssh();
    conn.on('ready', () => resolve(conn));
    conn.on('error', reject);
    const opts = {
      host, port: 22, username, privateKey,
      // Keep the connection alive during long idle periods (worker boot can take 10+ min)
      keepaliveInterval: 30000,
      keepaliveCountMax: 10
    };
    if (passphrase) opts.passphrase = passphrase;
    conn.connect(opts);
  });
}

// Execute a bash script (passed as stdin). Returns { stdout, stderr }.
function sshRunScript(conn, script) {
  return new Promise((resolve, reject) => {
    let stdout = '', stderr = '';
    conn.exec('bash -s', (err, stream) => {
      if (err) return reject(err);
      stream.on('data',        chunk => { stdout += chunk.toString(); });
      stream.stderr.on('data', chunk => { stderr += chunk.toString(); });
      stream.on('close', code => {
        if (code !== 0) {
          const tail = (stderr || stdout).trim().slice(-1200);
          reject(new Error(`Exit ${code}: ${tail}`));
        } else {
          resolve({ stdout, stderr });
        }
      });
      stream.end(script);
    });
  });
}

// Same as above but calls onData(text) for every chunk (real-time output).
// Makes sure a command exists on the management host, installing the package with dnf when it does not (RHEL 9 management VMs).
// Returns true when the command is available afterwards. `pkgs` are tried in order.
async function ensureRemoteCommand(conn, cmd, pkgs, log) {
  const has = async () => (await sshRunScript(conn, `command -v ${cmd} 2>/dev/null || echo MISSING`)).stdout.trim() !== 'MISSING';
  if (await has()) return true;
  for (const pkg of pkgs) {
    if (log) log(`  ${cmd} is not installed on the management host - installing ${pkg} (dnf)...\n`);
    try { await sshRunScript(conn, `dnf install -y ${pkg} 2>&1 | tail -3`); } catch (_) { /* try the next package */ }
    if (await has()) { if (log) log(`  ${cmd} installed.\n`); return true; }
  }
  return false;
}

function sshRunScriptStreaming(conn, script, onData) {
  return new Promise((resolve, reject) => {
    let stdout = '', stderr = '';
    conn.exec('bash -s', (err, stream) => {
      if (err) return reject(err);
      stream.on('data', chunk => {
        const s = chunk.toString();
        stdout += s;
        onData(s);
      });
      stream.stderr.on('data', chunk => {
        const s = chunk.toString();
        stderr += s;
        onData(s);
      });
      stream.on('close', code => {
        if (code !== 0) {
          const tail = (stderr || stdout).trim().slice(-1200);
          reject(new Error(`Exit ${code}: ${tail}`));
        } else {
          resolve({ stdout, stderr });
        }
      });
      stream.end(script);
    });
  });
}

module.exports = {
  sshConnect,
  sshRunScript,
  ensureRemoteCommand,
  sshRunScriptStreaming,
};

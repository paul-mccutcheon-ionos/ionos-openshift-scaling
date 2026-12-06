# Shared IONOS core

Platform-neutral helpers used by two apps:

- **ionos-openshift-scaling** (this repo), the OpenShift install and scaling app
- **ionos-kubernetes-scaling**, the generic Kubernetes app, which carries a copy of this folder in `lib/core/` (see its `scripts/sync-core.js`)

This folder is the master copy. Change it here, release the OpenShift app, then run the sync in the Kubernetes repo.

## Rule

Nothing OpenShift-specific goes in here: no Machine API, MachineConfig, Ignition, RHCOS, `oc`, OPCT or `/opt/ocp-install` paths. If a helper only makes sense on OpenShift, it belongs in the app.

## Modules

| File | What it holds |
|---|---|
| `ionos-api.js` | IONOS Cloud API v6: `ionosGet/Post/Patch/PatchChecked/Detach/Action`, state polling (`ionosWaitState`, `ionosWaitAvailable`, `ionosWaitStopped`, `ionosGetRetry`), contract storage headroom, failed server-create lookup, volume class names (`volClass`), instance-type naming, Cube template check, location helpers (IP block location, FTP host, zone label) and CPU families per location |
| `ionos-dns.js` | IONOS consumer DNS (API key) and IONOS Cloud DNS (token): list zones, create or update records |
| `kube-api.js` | Kubernetes REST with a bearer token (`kubeGet/Patch/Put/Delete/PostJson/Apply`), `removeNodeTaints`, node and pod predicates, `retryTransient` for API flaps during etcd restarts. `setApiLabel()` sets the name used in error messages |
| `ssh.js` | `sshConnect`, `sshRunScript`, `sshRunScriptStreaming` (scripts go to `bash -s` on stdin), `ensureRemoteCommand` (dnf) |
| `http.js` | Express middleware: `sseKeepalive()` and `slowJsonKeepalive()` (keep the front proxy from cutting slow responses), and `makeSseHelpers(res, hooks)` for progress streams |
| `env.js` | `loadEnv(dir, override)`: dotenv plus multi-line private keys |
| `util.js` | `requireFields`, `durMinutes`, `fmtBytes`, `fmtSeconds`, `sleepMs`, PEM and data-URL helpers |

Dependencies: `node-fetch` 2, `ssh2`, `dotenv` (already in the app's package.json).

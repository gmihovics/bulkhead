# Architecture

```mermaid
flowchart LR
    subgraph host["Host"]
        direction TB
        cli["bulkhead CLI"]
        daemon["bulkhead daemon<br/><i>stateless control plane</i>"]
        subgraph sup["bulkhead supervise NAME: one detached process per VM"]
            direction TB
            vmm["VMM<br/><i>vz in-process, or cloud-hypervisor child</i>"]
            cfg["Boot config server"]
            proxy["Egress proxy<br/><i>allowlist, dial-time IP check,<br/>credential injection</i>"]
        end
        cli -->|"HTTP on unix socket"| daemon
        daemon -->|"status, stop, reload"| sup
        cli -->|"exec (direct)"| sup
    end

    subgraph guest["Guest VM: own kernel, no NIC, no resolver"]
        direction TB
        agent["bulkhead-agent<br/><i>PID 1: mounts, reaper<br/>serve: exec sessions</i>"]
        bridge["Proxy bridge<br/><i>0.0.0.0:3128</i>"]
        procs["Agent processes"]
        docker["dockerd and containers"]
        disk[("/dev/vda: ext4 rootfs<br/>workspace: virtio-fs")]
        procs -->|"HTTP_PROXY"| bridge
        docker -->|"HTTP_PROXY"| bridge
        agent --- procs
        procs --- disk
    end

    internet(("Internet"))

    vmm <==>|"vsock 1024: exec"| agent
    agent -.->|"vsock 1081: boot config"| cfg
    bridge ==>|"vsock 1080: egress"| proxy
    proxy ==>|"allowlisted"| internet
```

## Process model

The daemon is a stateless control plane. Each running sandbox has its own
**supervisor** (`bulkhead supervise NAME`, spawned detached in its own session)
that owns the VMM, the egress proxy, the boot-config server and the vsock
link to the agent. The daemon finds running sandboxes by asking each
supervisor over `$BULKHEAD_HOME/run/<hash>.sock` (hashed because macOS limits
socket paths to 104 bytes), so:

- **The daemon can crash, restart or be upgraded with sandboxes running.**
  Guests, attached exec sessions and egress enforcement carry on; a new
  daemon adopts them.
- **One daemon per state directory**, likewise by a `flock` on `daemon.pid`;
  a second one refuses to start instead of replacing the socket.
  `bulkhead daemon start` runs `daemon run` detached (`setsid`), logging to
  `daemon.log`; `daemon stop` uses `POST /v1/daemon/stop`, which lets
  in-flight requests finish. `POST /v1/daemon/restart` starts the binary on
  disk with the same arguments and environment, waits for it to report over
  a pipe that it has initialized, and only then exits; the successor waits
  for the lock and takes the socket. A successor that fails or does not
  report within 30 s is killed and the old daemon keeps running.
- **Login services.** `daemon install` writes a launchd agent or systemd user
  unit running `daemon run` with `BULKHEAD_SERVICE` set and only `PATH` and
  `BULKHEAD_HOME` besides, never the caller's environment. It is restarted
  on a non-zero exit only, so `daemon stop` sticks; supervisors are left
  alone when it stops (`AbandonProcessGroup`, `KillMode=process`). Under a
  service, restart starts the successor only to check that it initializes,
  then exits non-zero so the service manager runs the new binary and keeps
  managing it.
- **One supervisor per sandbox** is guaranteed by an exclusive `flock` on
  `sandboxes/<name>/supervisor.lock`, released by the kernel if the
  supervisor dies, so a crashed sandbox can always be started again.
- **The VM's life is the supervisor's.** vz VMs live in its process; the
  cloud-hypervisor child has `Pdeathsig`. SIGTERM powers the guest off cleanly.
- **Supervisors outlive upgrades.** Each reports `version.SupervisorProtocol`
  in `GET /status`; the daemon flags one with another protocol (or none, from
  before it existed) as outdated in `ls`, `daemon status` and the web UI,
  and stops sending it updates it could not decode. It keeps running with
  what it holds until restarted. The protocol is bumped only when the
  daemon–supervisor API changes incompatibly.
- **Config changes go through files.** The daemon saves `sandbox.json` and
  asks the supervisor to `reload`; files stay the single source of truth.

Daemon API (HTTP on the user-only `bulkhead.sock`, JSON unless noted):
sandboxes (`/v1/sandboxes`, start, stop, policy, credentials), images
(`GET /v1/images`), secrets (write-only values), credentials, and the
daemon itself (`GET /v1/daemon`, `POST /v1/daemon/stop`). Logs are read
through it too, bounded by `?lines=` (default 200, at most 10000):
`GET /v1/daemon/logs` and `GET /v1/sandboxes/{name}/logs/{supervisor|console}`
as text, and `GET /v1/sandboxes/{name}/egress` as parsed egress decisions.
Clients such as the web UI need nothing but the socket.

**Web UI.** `bulkhead-web` is a separate, stateless program: it serves the
embedded React app and relays an allowlist of these routes from `/api/v1/...`
to the socket. Because any website can make a browser send requests to a
local port, it listens on loopback only and checks every request: the
`Host` header must name it on loopback (defeating DNS rebinding), API calls
need a per-start bearer token (handed over in the URL fragment, never a
cookie, so cross-site requests cannot carry it), and any `Origin` must be
its own. Responses carry a strict CSP and `frame-ancestors 'none'`. Not
relayed: exec as such. Secret store setup and unlock method changes are
relayed with the daemon's rules (changes prove the current recovery key;
key file paths must be absolute and are created if missing, and new
passphrases need 12 characters, all checked by the daemon). New recovery
keys come from `POST /api/secrets/recovery-key`, generated by the same code
as the CLI's and kept nowhere; the page shows one once and only sends it
with init or a rotation after its last group is typed back. It can restart
and stop the daemon but not start it. The terminal (`GET /api/v1/sandboxes/{name}/terminal`) is a
WebSocket bridged to the daemon's exec stream as a login shell with a TTY:
binary messages carry the terminal's bytes, text messages resize (in) and
exit or error (out). Browsers cannot set headers on WebSockets, so the token
comes as a subprotocol (`bulkhead.token.…`, never echoed back), and an
`Origin` matching the server is required. A daemon older than the UI answers
unknown routes with plain-text 404s, which the relay explains as "restart
the daemon".

Supervisor control API: `GET /status`, `POST /stop`, `POST /reload`, and
`POST /exec` (upgrade to an exec session). **The local CLI execs by
connecting to the supervisor socket directly**, so attached sessions, like
`bulkhead run claude`, survive daemon restarts and `bulkhead exec` works with no daemon
running. The supervisor completes the spec (default user, credential
placeholders, image command). The daemon's `/v1/sandboxes/{name}/exec` only
relays bytes, for API clients that cannot reach the socket. Every hop
propagates half-close (`netutil.Splice`), which keeps exit codes from being
lost.

**Shares.** The daemon keeps shares in `shares.json` with only the SHA-256 of
each token, and answers `POST /v1/shares/check` with the share a token opens
(revoked, expired and unknown tokens look the same). `bulkhead-web
--share-addr` serves a separate, share-only handler under `/s/`: the UI,
plus `/s/api/share`, `/s/api/egress`, `/s/api/logs/console` and the terminal
WebSocket, all for the share's one sandbox; nothing else is routed. Every
request is checked against the daemon, and open terminals every 5 s, so a
revoke takes effect at once. The handler answers only the configured host
names (it sits behind a tunnel or overlay network); a browser's `Origin`
must name that host, and a request without `Origin` is accepted, since
only non-browser clients such as `bulkhead connect` omit it. Tokens come as
a bearer header or, for WebSockets, the subprotocol `bulkhead.share.…`.
Terminal WebSockets negotiate `bulkhead.v2` or `bulkhead.v1`: v2 clients
also get `notice` messages (a share terminal is told 10 minutes and 1
minute before access ends), which v1 clients would take for the end of the
session, so they are not sent them. The import bridge offers the owner what
the browser offered.
The page at `/s/` is the same app, which runs in share mode there: it reads
the token from `#share=` into session storage and only ever calls `/s/api`.
The local UI creates and revokes shares through relayed `/v1/shares`
routes (never `/v1/shares/check`), and learns where the share listener is
reached from `GET /api/web/config`.

**Imported shares.** A received link can be saved: the daemon keeps it in
`imports.json` (0600; tokens in the clear, as they must be presented to the
owner's listener). Imports are added only after bulkhead-web or the CLI
checked the link with the owner's listener, which supplies the sandbox
name, label and expiry; expired entries are dropped. The browser lists them
through the relayed `GET /v1/imports` (no tokens) and reaches them through
bulkhead-web (`/api/remote/{id}/…`, including a WebSocket-to-WebSocket
terminal bridge), which fetches the token from the daemon
(`GET /v1/imports/{id}`, never relayed) and talks to the owner's listener.
A 403 from the owner marks the import revoked; it stays, disabled, until
it expires or is removed.

## Isolation model

- **Kernel boundary.** Each sandbox is a VM with its own kernel. A guest root
  escalation stays inside the VM.
- **No network device.** The guest has only loopback. Its sole egress path is
  the agent's TCP bridge → vsock → the host proxy. Nothing can bypass the
  proxy by ignoring `HTTP_PROXY`; there is simply no route.
- **Egress policy on the host.** The proxy enforces a per-sandbox hostname
  allowlist and then re-checks the *resolved* IP at dial time, refusing
  loopback, RFC 1918, link-local (169.254.169.254 metadata), CGNAT and other
  special ranges unless `--allow-private`. DNS is resolved only on the host.
- **Credentials stay on the host, and are granted per sandbox.** Sandboxes
  receive no credentials unless granted by name. For a granted credential's
  host, the proxy terminates TLS with the sandbox's own CA (certificate
  trusted in the guest for credential hosts only, key only in the
  supervisor's memory) and sets the header from the value the daemon
  delivered, looked up per request so revocation is immediate. The guest
  sees only a placeholder value. All other TLS is tunnelled untouched.

### Known gaps in the egress model

- **Domain fronting, partly mitigated.** Tunnels on port 443 must open with
  a TLS ClientHello whose server name matches the CONNECT host (or has none,
  as for IP connections); anything else, including no hello within 10 s, is
  closed. Requests inside intercepted sessions must carry a matching `Host`
  header (else 421). Remaining: a fronted `Host` header inside tunnelled TLS
  is invisible without interception, and other ports are not inspected,
  since server-first protocols such as SSH would stall waiting for the
  client. Encrypted Client Hello would fail the check (its outer name is the
  provider's), which is the safe direction.
- **CA scope.** Each sandbox has its own proxy CA. Its key is generated when
  the supervisor starts and only lives in that process's memory. Its
  certificate carries critical name constraints: the hosts of every defined
  credential (any name type without one gets a subtree matching nothing), so
  a guest trusts it for no other name, and the proxy refuses to issue leaves
  outside it. Adding or removing a credential reissues the certificate with
  the same key; the supervisor pushes it to the guest (`OpTrust`), whose
  agent rewrites the trust store. Programs that cache trust at startup
  (Node's `NODE_EXTRA_CA_CERTS`) see a newly added host after a restart.
  The CA earlier versions shared lost its key; guests are told to drop its
  certificate.
- **Workspace is the only shared filesystem.** One host directory, mounted at
  the same absolute path so tool output paths match the host.

## Secrets

- **Storage.** `secrets.db` (SQLite) holds each value encrypted with
  AES-256-GCM under a random data key, with the secret's name and hosts as
  associated data, so ciphertexts cannot be swapped between rows and the
  hosts cannot be edited in the file. The data key is stored
  only wrapped by unlock methods: a random key in the macOS Keychain
  (this-device-only), a key file (HKDF), a passphrase (Argon2id), or a
  recovery key (160 random bits + checksum, HKDF).
- **Method changes need the recovery key.** The API is write-only for
  values, but adding an unlock method would let anything that can reach the
  daemon decrypt a copy of the store offline. So adding, replacing or
  removing a method must present the current recovery key (verified by
  unwrapping, without changing lock state). Stores created without one keep
  their init methods. The recovery key is generated client-side, shown once
  (or written to a file or stdout the caller names), and only passes through
  the daemon to be wrapped; it is never logged or stored in the clear.
- **Secrets are bound to hosts.** A credential says where a secret goes, so
  whoever can define credentials could otherwise point one at a host they
  control and collect the secret without ever reading it. Each secret
  records the hosts it may be sent to, chosen by whoever enters its value;
  adding one requires entering the value again (removing one does not: it can
  only narrow where the secret goes, and the last host cannot be removed). The daemon resolves a
  secret only for a credential whose host is among them, and delivers each
  value with that host; the supervisor, which reads `config.json` itself,
  injects it only there, so editing the file behind a running sandbox
  cannot redirect it either. Secrets stored before this existed are bound
  once, at the first unlock, to the hosts of the credentials using them
  then. Env-var credentials have no such binding: `config.json` is trusted
  for them, and the API can delete them but not create or change them.
- **Credential definitions.** `POST/PUT/DELETE /v1/credentials` edit only
  the `credentials` of `config.json`, keeping every other field, refusing a
  result that would not load (reserved headers such as `Host` or
  `Transfer-Encoding` included), and writing atomically. Deleting one that
  is granted needs `force`, which revokes it from those sandboxes first.
- **Resolution.** Only the daemon unlocks the store and reads the
  environment. It resolves the values of a sandbox's granted credentials
  (formatted into header values) and nothing else.
- **Delivery.** A new supervisor gets those values on an inherited pipe and
  starts with an allowlisted environment (`PATH`, `HOME`, locale, temp dir).
  Later changes (grant, revoke, rotate, delete, unlock) are pushed over its
  control socket (`PUT /secrets`). While the store is locked, store-backed
  values are marked keep, so running sandboxes are not stripped of them.
- **Never out.** The API accepts values but has no way to return one.

## Components

| Path | Role |
| --- | --- |
| `cmd/bulkhead` | CLI, `bulkhead daemon run/start/stop/status/logs`, and the hidden `supervise` |
| `cmd/bulkhead-agent` | Static Linux guest init + agent |
| `cmd/bulkhead-web`, `internal/web` | Web UI server and relay; `web/` holds the React source |
| `internal/daemon` | Control plane: create/remove, policy and credential edits, exec brokering, HTTP API |
| `internal/supervisor` | Per-sandbox process: VM, egress proxy, boot config, control socket |
| `internal/creds` | Credential grants → proxy headers and guest placeholders |
| `internal/vmm` | Backend interface: block root, virtio-fs, vsock |
| `internal/vmm/cloudhv` | Linux/KVM via Cloud Hypervisor + virtiofsd |
| `internal/vmm/vz` | macOS via Virtualization.framework |
| `internal/proxy` | Egress proxy, policy, MITM CA |
| `internal/image` | OCI → ext4 (`mkfs.ext4 -d tarball`, no root needed) |
| `internal/proto` | Wire protocol: length-prefixed JSON + typed frames |
| `internal/store` | On-disk state under `$BULKHEAD_HOME` |

### Why Cloud Hypervisor rather than Firecracker on Linux

Firecracker has no virtio-fs, so the workspace would need a sync layer or a
network filesystem through the guest. Cloud Hypervisor gives virtio-fs, vsock
(same hybrid-vsock model as Firecracker) and fast boot, and stays a small
rust-vmm VMM. Firecracker remains a reasonable future backend for
workspace-less sandboxes because it snapshots well.

### Exec protocol

`POST /v1/sandboxes/{name}/exec` with `Upgrade: bulkhead-exec`. After `101`, the
client sends a length-prefixed `ExecSpec`, then both sides exchange frames
`[type u8][len u32][payload]`: stdin, stdout, stderr, resize, close-stdin,
exit, error. The daemon forwards the spec to the guest and splices bytes; it
does not parse frames. If the client disconnects, the agent kills the
process group.

### Guest boot sequence

0. The daemon packs its current `bulkhead-agent` into an initramfs (cached by
   hash) and boots the kernel with it. Images never contain the agent, so a
   rebuilt agent reaches every sandbox on its next start, with no image
   rebuild and no daemon restart.
1. Stage 0, `/init` in the initramfs: mounts `/dev/vda`, copies itself to a
   tmpfs at `/run/bulkhead/agent` inside it, moves `/dev`, switches root and
   re-execs as `bulkhead-agent init`, still PID 1. A failure here powers the VM
   off, and the reason is in `console.log`.
2. `init`: mounts proc/sys/devpts/cgroup2 (skipping what stage 0 carried
   over), brings up `lo`, spawns `bulkhead-agent serve`, reaps orphans forever.
3. `serve` dials host vsock 1081 for `GuestConfig` (hostname, env, CA, workspace).
4. Mounts the virtio-fs workspace, installs the CA, writes `/etc/profile.d/bulkhead.sh`.
5. Starts the proxy bridge and `dockerd` (proxy env for pulls; docker CLI
   config points containers at `172.17.0.1:3128`).
6. Listens on vsock 1024. The daemon's first successful ping marks it running.

## Known limitations and next steps

Roughly in priority order for running this on cloud hosts:

1. **Linux backend unvalidated.** The vz backend runs the full e2e suite on
   macOS; Cloud Hypervisor has only been compiled. Validate on a KVM host.
   Watch `Pdeathsig`, which Linux ties to the spawning thread rather than
   the process.
2. **Jailer.** Run the VMM and virtiofsd under a dedicated uid, in their own
   mount/pid namespaces with seccomp, as Firecracker's jailer does.
3. **Resource limits.** Disk quotas (resize per sandbox), cgroup limits for VMM
   processes, CPU pinning.
4. **Snapshots / fast start.** Cloud Hypervisor snapshot/restore of a booted
   template to bring start time from ~1s to ~100ms; Docker data on a separate
   persistent disk so the rootfs can reset.
5. **Policy UX.** Live `bulkhead policy` edits, revocation and denial review are
   done. Remaining: interactive approve-on-deny prompts, and cutting
   in-flight plain-HTTP responses on revoke (only CONNECT streams are cut).
6. **Secrets.** The encrypted store, per-sandbox grants and least-privilege
   delivery are done. Remaining: Linux Secret Service and cloud KMS unlock
   methods, and the name-constrained CA above.
7. **Remote control plane.** TLS + authn on the API so the CLI can drive a
   fleet of hosts; scheduling sandboxes across them.
8. **Port forwarding** for dev servers (host listener → vsock → guest port).

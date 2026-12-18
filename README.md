# Bulkhead

[![CI](https://github.com/gmihovics/bulkhead/actions/workflows/ci.yml/badge.svg)](https://github.com/gmihovics/bulkhead/actions/workflows/ci.yml)

**MicroVM sandboxes for coding agents: their own kernel, no network card, and a host-side proxy that holds your API keys.**

Bulkhead runs each coding agent in a lightweight VM with its own kernel and a
private Docker engine, with your project mounted in. The VM has no network
card: all traffic leaves through a proxy on the host that enforces a
per-sandbox allowlist and adds API credentials to requests, so the agent can
use your keys without ever seeing them. Sandboxes keep running across daemon
restarts. It runs on Apple's Virtualization.framework on macOS and Cloud
Hypervisor on Linux.

```console
$ cd ~/code/myapp
$ bulkhead run claude --user agent
creating sandbox claude-myapp
granted credentials: anthropic
                                    ← Claude Code starts inside the sandbox
```

> **Status: early.** The macOS backend passes the full end-to-end suite
> (boot, isolation, egress policy, credential injection, Docker in the VM,
> crash recovery). The Linux backend (Cloud Hypervisor on KVM) compiles but
> has not yet booted a guest. Claude Code has been run end to end in a
> sandbox, including an agentic file edit, through OpenCode Go's Anthropic
> API (see the [example](#credentials)); a direct Anthropic key has not.
> See [Known limitations](#known-limitations).

## Why

Coding agents work best when they can run anything: install packages, start
containers, use `sudo`. The usual compromise is a container sharing your
kernel, with network rules a process inside can work around, and API keys
sitting in its environment. Bulkhead takes a different approach:

- **A VM boundary, not a namespace.** Each sandbox has its own Linux kernel.
  Root inside the sandbox is root in the sandbox, nowhere else.
- **One way out.** The guest has only a loopback interface. Its only path to
  the network is a proxy on the host, reached over vsock, so there is no
  route around the policy. DNS is resolved on the host too.
- **Secrets stay on the host.** For hosts you grant a credential for, the
  proxy adds the real header to each request. Inside the sandbox the agent
  only ever sees a placeholder.
- **A real development box.** A private Docker engine, `sudo`, your repo
  mounted at the same path as on the host, and a disk that persists across
  restarts.

## How it works

```mermaid
flowchart LR
    subgraph host["Host"]
        direction TB
        cli["bulkhead CLI"]
        daemon["bulkhead daemon<br/><i>control plane</i>"]
        subgraph sup["Supervisor, one per sandbox"]
            direction TB
            vmm["VM<br/><i>vz / Cloud Hypervisor</i>"]
            proxy["Egress proxy<br/><i>allowlist, credential injection</i>"]
        end
        cli -->|"create, start, policy"| daemon
        daemon -->|control| sup
        cli -->|"exec (direct)"| sup
    end

    subgraph guest["Guest VM: own kernel, no network card"]
        direction TB
        agent["bulkhead-agent, PID 1<br/><i>exec sessions, proxy bridge</i>"]
        work["Your agent and dockerd"]
        storage[("Persistent disk<br/>/your/repo via virtio-fs")]
        agent <-->|"exec, all traffic"| work
        work --- storage
    end

    internet(("Internet"))

    vmm <==>|"vsock<br/>only link in or out"| agent
    proxy ==>|"allowlisted HTTPS"| internet
```

- **Supervisor per sandbox.** Each running sandbox is owned by its own
  detached process holding the VM, the egress proxy and the agent link. The
  daemon is a thin control plane: kill or upgrade it, and sandboxes,
  attached sessions and policy enforcement carry on.
- **Agent from the host, every boot.** The in-guest agent is not baked into
  images; the host passes it in an initramfs on each start, so images are
  plain OCI images and guests always run the current agent.
- **Images are ordinary container images,** flattened into an ext4 disk.
  Each sandbox gets a copy-on-write clone.

Design details, the threat model and its known gaps are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Requirements

| | macOS | Linux |
| --- | --- | --- |
| Hardware | Apple silicon | x86_64 or arm64 with `/dev/kvm` |
| Hypervisor | built in (Virtualization.framework) | [`cloud-hypervisor`](https://www.cloudhypervisor.org/) and `virtiofsd` on `PATH` |
| Build | Go 1.26+, Xcode command line tools; an Apple Development certificate is optional (see below) | Go 1.26+ |
| Web UI build (optional) | Node.js 24+ | Node.js 24+ |
| Images | Docker (also used to write the ext4 disk) | `e2fsprogs` ≥ 1.47.1 with libarchive, or Docker |
| Kernel build | Docker | Docker |

## Quick start

**1. Build.**

```sh
make            # bin/bulkhead, plus bin/bulkhead-agent-linux-{amd64,arm64}
```

On macOS the binary is ad-hoc signed with the virtualization entitlement.
The commands below assume `bin/` is on your `PATH`.

**2. Build the guest kernel** (Linux 6.12 LTS, about 10 minutes, once):

```sh
kernel/build.sh     # installs to ~/.bulkhead/kernel/vmlinux
```

**3. Build an image.** The Claude Code template includes Node, Docker, git
and an `agent` user:

```sh
docker build -t bulkhead/claude templates/claude
bulkhead image build claude docker://bulkhead/claude
```

Any OCI image works: `bulkhead image build deb debian:bookworm-slim`.

**4. Configure** `~/.bulkhead/config.json`:

```json
{
  "defaultAllow": [
    "statsig.anthropic.com", "sentry.io",
    "registry.npmjs.org", "github.com", "*.githubusercontent.com",
    "registry-1.docker.io", "auth.docker.io", "production.cloudfront.docker.com",
    "docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com"
  ],
  "credentials": [
    {
      "name": "anthropic",
      "host": "api.anthropic.com",
      "header": "x-api-key",
      "secret": "anthropic",
      "guestEnv": { "ANTHROPIC_API_KEY": "sk-ant-proxy-managed" }
    }
  ]
}
```

**5. Start the daemon and store your key.** The key goes into Bulkhead's
encrypted secret store (on macOS it is unlocked by your Keychain; you are
prompted for the value, which is not echoed):

```sh
bulkhead daemon start               # runs in the background
bulkhead secret set anthropic
```

**6. Run an agent** in your project:

```sh
cd ~/code/myapp
bulkhead run claude --user agent
```

`run` creates a sandbox named `claude-myapp` with the current directory
mounted, grants the credentials the image declares, boots it and starts the
image's command. Run it again in the same directory to reattach.

## Usage

### Sandboxes

```sh
bulkhead create box --image claude -w ~/code/myapp --user agent --cpus 4 --memory 8192
bulkhead start box
bulkhead exec box                      # login shell
bulkhead exec box -- make test         # one command; its exit code is returned
bulkhead exec box -e DEBUG=1 --workdir /tmp --exec-user root -- id
bulkhead ls
bulkhead stop box                      # clean guest shutdown; the disk persists
bulkhead rm box                        # deletes the sandbox and its disk (-f if running)
```

Workspaces are mounted at the same absolute path inside the sandbox, so
paths in tool output match your host. Each sandbox has its own Docker engine
(`--no-docker` to skip it); containers it runs are subject to the same
egress policy.

### Egress policy

Sandboxes can only reach allowlisted hosts: `defaultAllow` from the config,
plus `--allow` at creation. When something is blocked, the agent is told the
exact command to allow it, and you can review and change the policy while
the sandbox runs:

```console
$ bulkhead policy denied box
HOST            DENIED  LAST
pypi.org        2       2026-12-15 13:34:35
api.github.com  1       2026-12-15 13:08:48

To allow them:
  bulkhead policy allow box pypi.org api.github.com

$ bulkhead policy allow box pypi.org          # applies immediately
```

```sh
bulkhead policy show box
bulkhead policy revoke box pypi.org           # also cuts open connections to it
bulkhead policy set box --allow-all           # any public host
bulkhead policy log box -f --denied           # live decision log
```

Entries are hostnames (`api.example.com`), `*.example.com` for subdomains,
or IP addresses; URLs and ports are rejected. Changes persist across
restarts. Even for allowed hosts, connections to loopback, private, link-local
and cloud metadata addresses (`169.254.169.254`) are refused unless
`--allow-private`.
HTTPS tunnels on port 443 must also name the allowed host in their TLS
handshake, so a guest cannot use an allowed host to reach another site on
the same CDN.

### Credentials

Credentials are defined in `config.json`. Each takes its value from the
encrypted secret store (`"secret"`) or from the daemon's environment
(`"valueEnv"`). Secret-backed ones can be managed from the CLI or the web UI.
A secret is only sent to its own hosts, so a credential cannot redirect it.
Env-backed ones carry no such binding, so they are edited only in
`config.json`:

```sh
bulkhead credential add github --host api.github.com --format "Bearer %s"   # secret: github
bulkhead secret set github                   # its hosts default to the credential's
bulkhead credential edit github --guest-env GH_TOKEN=placeholder            # live
bulkhead credential rm github [--force]      # --force revokes it from sandboxes first
```

Sandboxes get **no credentials unless granted**:

```sh
bulkhead credential ls                       # configured, and whether the daemon has each secret
bulkhead create box --image claude --credential anthropic
bulkhead credential grant box github         # live; also allows api.github.com if needed
bulkhead credential revoke box github        # live; stops injection, the host stays allowed
bulkhead credential ls box
```

If a credential shows as unavailable, `credential ls` says why, for example
a secret that may not be sent to the credential's host.

`bulkhead run IMAGE` grants what the image declares in a label, like the
Claude template's `LABEL dev.bulkhead.credentials="anthropic"`.

| Field | Meaning |
| --- | --- |
| `name` | What sandboxes are granted by |
| `host` | Exact host to inject into (wildcards are refused for secrets); a secret is only sent there if the secret allows the host |
| `header` | Header to set, replacing any value the guest sent |
| `secret` | Name of a secret in the encrypted store (`bulkhead secret set NAME`) |
| `valueEnv` | Or: daemon environment variable holding the value |
| `format` | Optional, e.g. `"Bearer %s"` |
| `guestEnv` | Variables set in the sandbox: a placeholder so tools think a key exists, plus any non-secret settings the agent needs |

**Example: Claude Code through OpenCode Go.** Any agent works as long as its
key travels in an HTTPS header. [OpenCode Go](https://opencode.ai/docs/console/go/)
serves the Anthropic API, so the Claude template can use a Go key instead of
an Anthropic one. `guestEnv` carries the endpoint and models alongside the
placeholder token:

```json
{
  "name": "opencode-go",
  "host": "opencode.ai",
  "header": "Authorization",
  "format": "Bearer %s",
  "secret": "opencode-go",
  "guestEnv": {
    "ANTHROPIC_AUTH_TOKEN": "oc_sk_proxy-managed",
    "ANTHROPIC_BASE_URL": "https://opencode.ai/inference/go/anthropic",
    "ANTHROPIC_MODEL": "glm-5.3",
    "ANTHROPIC_DEFAULT_OPUS_MODEL": "glm-5.3",
    "ANTHROPIC_DEFAULT_SONNET_MODEL": "kimi-k3.1-pro",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL": "hy4-flash"
  }
}
```

```sh
bulkhead secret set opencode-go          # prompts for the key, without echo
bulkhead run claude --user agent --credential opencode-go
```

An explicit `--credential` replaces the one the image declares. Claude Code
warns that it does not know these models' context windows; the warning is
harmless.

### Secrets

Secret values live in `~/.bulkhead/secrets.db`, encrypted with AES-256-GCM.
Each secret is **sent only to the hosts it was stored with**, whatever a
credential says: a credential pointed at another host, by mistake or by
something that can edit `config.json` or reach the daemon, gets nothing.
Adding a host takes the value again; removing one does not, since that can
only narrow where it goes:

```sh
bulkhead secret set opencode-go                       # new: hosts of the credentials naming it
bulkhead secret set opencode-go --host opencode.ai    # explicit; replaces the hosts
bulkhead secret hosts opencode-go                     # list
bulkhead secret hosts opencode-go --add a.example,b.example   # asks for the value
bulkhead secret hosts opencode-go --remove b.example          # no value needed
```

The data key that encrypts them is itself stored only encrypted by one or
more **unlock methods**:

| Method | For | Unlocks |
| --- | --- | --- |
| `--keychain` | macOS desktops (the default there) | automatically, with your login |
| `--key-file PATH` | headless hosts; a service manager supplies the file | automatically at daemon start (`BULKHEAD_KEY_FILE` overrides the recorded path) |
| `--passphrase` | hosts you unlock by hand | `bulkhead secret unlock` |

`secret init` also creates a **recovery key**: 160 random bits, shown once,
and confirmed by typing back its last group before anything is saved. Keep
it in a password manager. It opens the store if the everyday method is lost
(a reset keychain, a lost key file) or on a new machine, and it is
**required to change unlock methods**. Anything that can reach the daemon
could otherwise add a method it knows and decrypt a copy of `secrets.db`
elsewhere. With `--no-recovery-key`, the methods chosen at init are fixed.

```sh
bulkhead secret init                           # macOS: Keychain + recovery key
bulkhead secret set NAME                       # prompt; or pipe it in, or --from-env VAR
bulkhead secret ls                             # names, last update, which credentials use them
bulkhead secret rm NAME
bulkhead secret lock | unlock [--recovery-key]
bulkhead secret add-method --keychain          # these three prompt for the recovery key
bulkhead secret remove-method passphrase
bulkhead secret rotate-recovery-key
```

Moving to a new machine: copy `~/.bulkhead/secrets.db` (and `config.json`),
then `bulkhead secret unlock --recovery-key` and `bulkhead secret add-method
--keychain` there.

The recovery key is never logged or stored where it could be shown again.
Without a terminal (scripts, provisioning), `secret init` refuses unless you
say where the key goes: `--recovery-key-out FILE` (a new 0600 file to move
into a vault) or `--recovery-key-out -` (stdout, to pipe into one), or
`--no-recovery-key`.

Values can be written but never read back through the CLI or API. Changes
apply to running sandboxes immediately: a rotated value is used by the next
request, and a deleted one stops being injected. While the store is locked,
running sandboxes keep the values they already hold.

Only the sandboxes granted a credential ever receive its value, and only in
their host-side supervisor, which gets it over a private pipe and starts
with a scrubbed environment; the daemon's environment is never passed on.

**How HTTPS is handled.** Traffic to hosts without a granted credential is
tunnelled end to end: the proxy sees only the hostname, and the guest sees the
real certificate. For a host with one, the proxy terminates TLS using a
certificate from a host-held CA (trusted inside sandboxes; the key never
leaves the host), sets the header, and opens a fresh, verified TLS
connection upstream. Credentials are never added to plain HTTP.

### Behind a TLS-inspecting gateway

If your network re-signs TLS (Netskope, Zscaler, …), sandboxes will reject
those certificates. Export the gateway's CA certificates and list them; every
sandbox trusts them from its next boot:

```sh
mkdir -p ~/.bulkhead/trusted-cas
security find-certificate -a -c <vendor-name> -p /Library/Keychains/System.keychain \
  > ~/.bulkhead/trusted-cas/gateway.pem      # macOS; on Linux, copy the PEM
```

```json
{ "guestTrustedCAs": ["trusted-cas/gateway.pem"] }
```

Only CA certificates are accepted. A missing or invalid file fails
`bulkhead start` rather than booting a sandbox with a partial trust store.

### The daemon

```sh
bulkhead daemon start          # in the background; does nothing if running
bulkhead daemon status         # pid, uptime, sandboxes, secret store, credentials
bulkhead daemon logs [-f]      # ~/.bulkhead/daemon.log
bulkhead daemon restart        # after an upgrade: the binary on disk takes over
bulkhead daemon install        # start at login (launchd / systemd user unit); uninstall to undo
bulkhead daemon stop
bulkhead daemon run [--debug]  # in the foreground, logging to stderr
```

`daemon restart` starts the new daemon first and only stops the old one
once the new one has initialized, so a broken build leaves the old daemon
running.

`daemon install` runs the daemon as a login service: the service manager
restarts it after a crash, but not after `daemon stop`; `daemon start` and
`daemon restart` go through it. A service does not inherit your shell, so
`valueEnv` credentials are unavailable to it; keep those values in the
secret store, which unlocks at login with the Keychain or a key file. The
systemd unit has not been validated on Linux yet.

`daemon start` passes on the environment of the shell it runs in, which
`valueEnv` credentials read. Only one daemon runs per state directory.

The daemon can be stopped, restarted or upgraded at any time. Running
sandboxes, their policy enforcement and attached `run`/`exec` sessions are
unaffected; `exec` connects to the sandbox's supervisor directly and works
even with no daemon running. `bulkhead stop` is what stops a sandbox.

### Web UI

`bulkhead-web` is a separate program that serves a browser UI for the
daemon: status, sandboxes (create, start, stop, remove), egress policy with
the live allow/deny log, credentials (add, edit, delete) and grants, secrets
(add, replace, delete, lock, unlock), logs, a terminal into a running
sandbox, shares, and restarting or stopping the daemon. It talks only to the daemon's socket, so it cannot start a stopped
daemon.

```sh
make web                       # builds the UI (needs Node.js) and bin/bulkhead-web
bin/bulkhead-web [--open]      # prints http://127.0.0.1:7400/#token=...
```

Open the printed address. It works until `bulkhead-web` stops, and a new one
is printed every start. It listens on loopback only and refuses other
addresses. API calls need the token (as a bearer header, never a cookie),
and requests for other host names or from other origins are refused, so
websites cannot reach it through your browser. Secret values can be written
but never read back. The Secrets page also sets up the store and manages
its unlock methods: a new recovery key is generated by bulkhead-web, shown
once and confirmed by typing its last group before anything is saved, and
changing methods asks for the current recovery key, as in the CLI.
Starting the daemon stays in the CLI. The
terminal is a WebSocket; since any site can open one to a local port, it
requires this page's own `Origin` as well as the token.

### Sharing a sandbox

A share lets someone else see one sandbox (its status, egress and console
logs) and open a terminal in it, and nothing more: no other sandbox, no
secrets, credentials, policy or daemon control. Shares expire (8 hours by
default, at most 7 days) and can be revoked; revoking closes their open
terminals within seconds. Someone in a shared terminal is told 10 minutes
and 1 minute before access ends. Only a hash of each token is stored.

```sh
bin/bulkhead-web --share-addr 127.0.0.1:7401 --share-host mac.tailnet.ts.net
bulkhead share create box --label alice --expires 2h --url https://mac.tailnet.ts.net
bulkhead share ls
bulkhead share revoke ID
```

`share create` prints a link, once. Open it in a browser (a page with the
sandbox's status, egress and console logs, and a terminal), or from a
terminal on any machine with `bulkhead connect LINK` (`--status` for a
summary); that needs no daemon of its own. The web UI creates, lists and
revokes shares too: the Sharing section of a sandbox, and the Shares page.

Received a link? Import it to keep it with your own sandboxes until it
expires: **Import share** on the web UI's Sandboxes page, or

```sh
bulkhead share import 'https://their-host/s/#share=…'
bulkhead share imports            # also listed under bulkhead ls
bulkhead connect ID               # a terminal in it
bulkhead share forget ID
```

Imported sandboxes show as shared, with when access ends. If the owner
revokes one, you find out the next time you open it; it then shows as
revoked until it expires or you remove it. The links are kept in
`~/.bulkhead/imports.json` (owner-only); your browser never holds them,
since bulkhead-web talks to the owner's machine for it. The share listener is meant to be reached
through a tunnel or overlay network (Tailscale, Headscale, Cloudflare
Tunnel, NetBird) that forwards to it; `--share-host` names the host it is
reached by.

### Files

State lives in `~/.bulkhead` (`/var/lib/bulkhead` for a root daemon on
Linux; override with `BULKHEAD_HOME`):

| Path | Contents |
| --- | --- |
| `config.json` | Credentials, default allowlist, trusted CAs |
| `secrets.db` | Encrypted secret store |
| `shares.json` | Shares: sandbox, expiry, and a hash of each token |
| `imports.json` | Sandboxes shared with you: their links (tokens), expiry, revoked or not |
| `daemon.log` | Log of the daemon started by `daemon start` (rotated to `daemon.log.1` at 10 MiB) |
| `daemon.pid` | Lock held by the running daemon, with its pid |
| `kernel/vmlinux` | Guest kernel |
| `images/<name>/` | Image disk and metadata |
| `sandboxes/<name>/rootfs.ext4` | The sandbox's persistent disk |
| `sandboxes/<name>/console.log` | Guest kernel and agent output |
| `sandboxes/<name>/proxy.log` | Every egress decision, as JSON lines |
| `sandboxes/<name>/supervisor.log` | Supervisor output |
| `ca/legacy-ca.pem` | The CA versions before 0.3 shared between sandboxes; its key is deleted, and guests are told to stop trusting it |

## Known limitations

- **Linux is unvalidated.** The Cloud Hypervisor backend has not booted a
  guest yet; macOS is the tested platform.
- **Env-var credentials follow the daemon's environment.** If the daemon is
  restarted without a variable, running sandboxes stop receiving that value;
  the secret store avoids this.
- **No keyring or cloud KMS unlock yet.** Linux hosts use a key file or a
  passphrase; the Secret Service keyring and cloud KMS are planned.
- **Domain fronting is only partly blocked.** On port 443 the proxy refuses
  tunnels whose TLS server name differs from the CONNECT host, and on
  credentialed hosts it refuses requests whose `Host` header does. It cannot
  see a fronted `Host` header inside tunnelled TLS, and other ports are not
  inspected (server-first protocols such as SSH would stall).
- **Node keeps the proxy CA it started with.** Each sandbox's proxy CA is
  valid only for the hosts of defined credentials, and is reissued when a
  credential is added. The guest's trust store is updated at once, but a
  Node process already running only trusts the new CA for the added host
  after a restart.
- **No resource quotas yet** beyond CPU and memory. Disk size is set per
  image at build time (`bulkhead image build --size`, default 16 GiB, sparse)
  and cannot be grown per sandbox.
- **Local only.** The daemon's API is a user-only unix socket; there is no
  remote control plane.

The full roadmap is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#known-limitations-and-next-steps).

## Development

Work happens on short-lived branches merged into `main`; see
[CONTRIBUTING.md](CONTRIBUTING.md) for branching, releases and what must pass
before a merge.

```sh
make test     # unit tests (race detector)
make vet      # vet for the host, for Linux, and the e2e suite
make e2e      # boots real sandboxes; ~45 s once the test image is cached
make web-test # web UI type-check and unit tests (needs Node.js)
```

On macOS, `make` signs `bin/bulkhead` with the virtualization entitlement.
With an Apple Development certificate in your keychain (any free Apple
account can make one in Xcode), it signs with that, so every build keeps
the same identity and the Keychain stops asking again after each rebuild.
Without one it signs ad hoc, and the first unlock after each rebuild shows
a Keychain prompt. Choose explicitly with `make CODESIGN_IDENTITY=...`
(`-` for ad hoc).

The UI lives in `web/` (React, TypeScript, Vite, Mantine). `npm run dev` in
`web/` serves it with live reload, relaying `/api` to a running
`bulkhead-web` (`BULKHEAD_WEB`, default `http://127.0.0.1:7400`).

`make e2e` drives the real CLI, daemon and supervisors: boot, exec streams
and exit codes, terminals, workspace sharing, the absence of any network
device, allow/deny/metadata egress, live policy and credential changes
(including cutting open connections), Docker inside the VM, stop/start
persistence, and daemon and supervisor crashes. It uses its own state in
`~/.bulkhead-e2e` and reuses the kernel and `guestTrustedCAs` from
`~/.bulkhead`; see `test/e2e/harness_test.go` for overrides. When a test
fails it prints the guest's console.

| Path | Role |
| --- | --- |
| `cmd/bulkhead` | CLI, daemon and supervisor entry points |
| `cmd/bulkhead-agent` | In-guest init and agent (static Linux binary) |
| `cmd/bulkhead-web`, `internal/web` | Web UI server: loopback only, token, relays an allowlist of daemon routes |
| `web/` | Web UI source (React); built into `internal/web/dist` and embedded |
| `internal/daemon` | Control plane and HTTP API |
| `internal/supervisor` | Per-sandbox process: VM, proxy, exec |
| `internal/proxy` | Egress proxy, policy, credential injection, CA |
| `internal/vmm` | Hypervisor backends: `vz` (macOS), `cloudhv` (Linux) |
| `internal/image` | OCI image → ext4 disk |
| `kernel/` | Guest kernel config and build script |
| `templates/` | Ready-made sandbox images |

## License

Bulkhead is licensed under the [Apache License 2.0](LICENSE). You are
welcome to fork it, continue the work, and build on it, including
commercially. Forks and derivative works must keep the copyright and
license notices, carry forward the [NOTICE](NOTICE) file, and mark files
they have changed. The web UI bundles third-party packages under MIT and
other permissive licenses; their notices are generated at build time and
served at `/third-party-licenses.txt`.

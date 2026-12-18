// Package daemon is the sandbox control plane. It creates and removes
// sandboxes, edits their stored policy and credentials, and brokers exec.
//
// Running sandboxes are not owned by the daemon: each has its own detached
// supervisor process (package supervisor). The daemon holds no state about
// them beyond in-flight starts; it asks each supervisor over its control
// socket. Restarting or crashing the daemon therefore leaves sandboxes, and
// their egress policy enforcement, running.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/image"
	"github.com/gmihovics/bulkhead/internal/netutil"
	"github.com/gmihovics/bulkhead/internal/proto"
	"github.com/gmihovics/bulkhead/internal/proxy"
	"github.com/gmihovics/bulkhead/internal/secrets"
	"github.com/gmihovics/bulkhead/internal/store"
	"github.com/gmihovics/bulkhead/internal/supervisor"
	"github.com/gmihovics/bulkhead/internal/version"
)

var (
	ErrExists     = errors.New("already exists")
	ErrInUse      = errors.New("is in use")
	ErrNotRunning = errors.New("not running")
	ErrRunning    = errors.New("is running")
)

const (
	defaultCPUs   = 2
	defaultMemMiB = 4096
	probeTimeout  = 2 * time.Second
	// shutdownTimeout bounds how long a stopping daemon waits for requests.
	shutdownTimeout = 30 * time.Second
	stopTimeout     = 60 * time.Second
	// Boot reads the initramfs within seconds; older archives are unused.
	initramfsMaxAge = time.Hour
)

type Daemon struct {
	store     *store.Store
	log       *slog.Logger
	agentPath string // linux bulkhead-agent for the guest architecture
	exe       string // this binary, run as `bulkhead supervise`
	secrets   *secrets.Store
	startedAt time.Time
	takeover  bool // started by Restart: wait for the old daemon's lock

	restartBySupervisor bool // guarded by mu: Serve returns ErrRestartBySupervisor

	// shutdown stops Serve; set while it runs.
	shutdownMu sync.Mutex
	shutdown   context.CancelFunc

	// mu serializes read-modify-write of stored sandboxes.
	mu sync.Mutex

	startMu  sync.Mutex
	starting map[string]bool
}

// New creates a daemon. agentPath is the linux bulkhead-agent binary booted in
// every guest; supervisors re-read it at each start, so rebuilding it takes
// effect without restarting anything.
func New(s *store.Store, log *slog.Logger, agentPath string) (*Daemon, error) {
	// Each sandbox now has its own CA, scoped to credential hosts, whose
	// key never touches disk. Retire the key earlier versions shared.
	if err := proxy.RetireGlobalCA(s.CADir()); err != nil {
		return nil, fmt.Errorf("retire the shared proxy CA: %w", err)
	}
	if _, err := os.Stat(agentPath); err != nil {
		return nil, fmt.Errorf("guest agent: %w (run `make agent`)", err)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return nil, err
	}
	pruneInitramfs(s.InitramfsDir(), log)
	secretStore, err := secrets.Open(s.SecretsPath())
	if err != nil {
		return nil, fmt.Errorf("open secret store: %w", err)
	}
	autoUnlock(secretStore, log)
	d := &Daemon{
		secrets:   secretStore,
		store:     s,
		log:       log,
		agentPath: agentPath,
		exe:       exe,
		starting:  map[string]bool{},
	}
	if !secretStore.Locked() {
		d.bindLegacySecrets()
	}
	return d, nil
}

func pruneInitramfs(dir string, log *slog.Logger) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > initramfsMaxAge {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				log.Warn("prune initramfs", "file", e.Name(), "err", err)
			}
		}
	}
}

func (d *Daemon) supervisor(name string) *supervisor.Client {
	return supervisor.NewClient(d.store.SupervisorSocket(name))
}

func (d *Daemon) state(ctx context.Context, name string) api.State {
	st, _ := d.probe(ctx, name)
	return st
}

// probe asks a sandbox's supervisor how it is, and describes the
// supervisor when one runs.
func (d *Daemon) probe(ctx context.Context, name string) (api.State, *api.SupervisorInfo) {
	d.startMu.Lock()
	starting := d.starting[name]
	d.startMu.Unlock()
	if starting {
		return api.StateStarting, nil
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	st, err := d.supervisor(name).Status(ctx)
	if err != nil {
		if !errors.Is(err, supervisor.ErrNotRunning) {
			d.log.Warn("supervisor status", "name", name, "err", err)
		}
		return api.StateStopped, nil
	}
	info := &api.SupervisorInfo{PID: st.PID, Build: st.Build, Protocol: st.Protocol,
		Outdated: st.Protocol != version.SupervisorProtocol}
	switch st.State {
	case supervisor.StateRunning:
		return api.StateRunning, info
	case supervisor.StateStopping:
		return api.StateStopping, info
	default:
		return api.StateStarting, info
	}
}

func (d *Daemon) List(ctx context.Context) ([]api.SandboxStatus, error) {
	sbs, err := d.store.ListSandboxes()
	if err != nil {
		return nil, err
	}
	out := make([]api.SandboxStatus, len(sbs))
	var wg sync.WaitGroup
	for i, sb := range sbs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			state, sup := d.probe(ctx, sb.Name)
			out[i] = api.SandboxStatus{Sandbox: sb, State: state, Supervisor: sup}
		}()
	}
	wg.Wait()
	return out, nil
}

func (d *Daemon) Get(ctx context.Context, name string) (api.SandboxStatus, error) {
	sb, err := d.store.GetSandbox(name)
	if err != nil {
		return api.SandboxStatus{}, err
	}
	state, sup := d.probe(ctx, name)
	return api.SandboxStatus{Sandbox: sb, State: state, Supervisor: sup}, nil
}

func (d *Daemon) Create(ctx context.Context, req api.CreateRequest) (store.Sandbox, error) {
	if err := store.ValidName(req.Name); err != nil {
		return store.Sandbox{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if _, err := d.store.GetSandbox(req.Name); err == nil {
		return store.Sandbox{}, fmt.Errorf("sandbox %q %w", req.Name, ErrExists)
	}
	img, err := d.store.GetImage(req.Image)
	if err != nil {
		return store.Sandbox{}, err
	}
	if req.Workspace != "" {
		if !filepath.IsAbs(req.Workspace) {
			return store.Sandbox{}, fmt.Errorf("%w: workspace must be an absolute path, got %q", ErrInvalid, req.Workspace)
		}
		if st, err := os.Stat(req.Workspace); err != nil || !st.IsDir() {
			return store.Sandbox{}, fmt.Errorf("%w: workspace %q is not a directory", ErrInvalid, req.Workspace)
		}
	}
	cfg, err := d.store.LoadConfig()
	if err != nil {
		return store.Sandbox{}, fmt.Errorf("load config: %w", err)
	}

	policy := req.Policy
	policy.Allow = append(append([]string{}, cfg.DefaultAllow...), policy.Allow...)
	if policy, err = policy.Normalize(); err != nil {
		return store.Sandbox{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	sb := store.Sandbox{
		Name:      req.Name,
		Image:     img.Name,
		Workspace: req.Workspace,
		CPUs:      orDefault(req.CPUs, defaultCPUs),
		MemoryMiB: orDefault(req.MemoryMiB, defaultMemMiB),
		Docker:    req.Docker,
		Policy:    policy,
		User:      req.User,
		CreatedAt: time.Now().UTC(),
	}
	grants := req.Credentials
	if len(grants) == 0 && req.UseImageCredentials {
		grants = img.Credentials
	}
	if _, err := grantCredentials(&sb, cfg, grants, d.resolvable); err != nil {
		return store.Sandbox{}, err
	}
	dir := d.store.SandboxDir(sb.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return store.Sandbox{}, err
	}
	if err := image.CloneFile(ctx, img.RootfsPath(d.store), sb.RootfsPath(d.store)); err != nil {
		os.RemoveAll(dir)
		return store.Sandbox{}, err
	}
	if err := d.store.SaveSandbox(sb); err != nil {
		os.RemoveAll(dir)
		return store.Sandbox{}, err
	}
	d.log.Info("sandbox created", "name", sb.Name, "image", sb.Image)
	return sb, nil
}

// Start launches the sandbox's supervisor and waits until the guest is
// ready. Starting a running sandbox is a no-op.
func (d *Daemon) Start(ctx context.Context, name string) error {
	if _, err := d.store.GetSandbox(name); err != nil {
		return err
	}
	d.startMu.Lock()
	if d.starting[name] {
		d.startMu.Unlock()
		return fmt.Errorf("sandbox %q is already starting", name)
	}
	d.starting[name] = true
	d.startMu.Unlock()
	defer func() {
		d.startMu.Lock()
		delete(d.starting, name)
		d.startMu.Unlock()
	}()

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	_, err := d.supervisor(name).Status(probeCtx)
	cancel()
	if err == nil {
		return nil // a supervisor already owns it
	}

	sb, err := d.store.GetSandbox(name)
	if err != nil {
		return err
	}
	cfg, err := d.store.LoadConfig()
	if err != nil {
		return err
	}
	secretValues := d.sandboxSecrets(sb, cfg).Values
	d.log.Info("starting sandbox", "name", name)
	err = supervisor.Spawn(ctx, supervisor.SpawnOptions{
		Exe:       d.exe,
		Home:      d.store.Root,
		Name:      name,
		AgentPath: d.agentPath,
		// Only this sandbox's granted credentials, over a pipe. The
		// supervisor's environment is scrubbed (see supervisor.Spawn).
		Secrets: secretValues,
		LogPath: d.store.SupervisorLog(name),
	})
	if err != nil {
		return err
	}
	d.log.Info("sandbox running", "name", name)
	return nil
}

func (d *Daemon) Stop(ctx context.Context, name string) error {
	if _, err := d.store.GetSandbox(name); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()
	err := d.supervisor(name).Stop(ctx)
	if errors.Is(err, supervisor.ErrNotRunning) {
		return fmt.Errorf("sandbox %q %w", name, ErrNotRunning)
	}
	if err != nil {
		return err
	}
	d.log.Info("sandbox stopped", "name", name)
	return nil
}

func (d *Daemon) Remove(ctx context.Context, name string, force bool) error {
	if _, err := d.store.GetSandbox(name); err != nil {
		return err
	}
	if d.state(ctx, name) != api.StateStopped {
		if !force {
			return fmt.Errorf("sandbox %q %w; stop it first or pass --force", name, ErrRunning)
		}
		if err := d.Stop(ctx, name); err != nil && !errors.Is(err, ErrNotRunning) {
			return err
		}
	}
	d.log.Info("removing sandbox", "name", name)
	d.mu.Lock()
	err := d.revokeSharesOf(name)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	return d.store.DeleteSandbox(name)
}

// reload pushes stored changes to a running sandbox. A stopped sandbox
// picks them up when it next starts.
func (d *Daemon) reload(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	err := d.supervisor(name).Reload(ctx)
	if err == nil || errors.Is(err, supervisor.ErrNotRunning) {
		return nil
	}
	return fmt.Errorf("saved, but not applied to the running sandbox: %w", err)
}

// Policy returns a sandbox's egress policy.
func (d *Daemon) Policy(name string) (proxy.Policy, error) {
	sb, err := d.store.GetSandbox(name)
	return sb.Policy, err
}

// UpdatePolicy applies change, persists it, and pushes it to the running
// proxy, which closes open streams to any host that is no longer allowed.
func (d *Daemon) UpdatePolicy(ctx context.Context, name string, change api.PolicyChange) (proxy.Policy, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	sb, err := d.store.GetSandbox(name)
	if err != nil {
		return proxy.Policy{}, err
	}
	next, err := applyPolicyChange(sb.Policy, change)
	if err != nil {
		return proxy.Policy{}, err
	}
	sb.Policy = next
	if err := d.store.SaveSandbox(sb); err != nil {
		return proxy.Policy{}, err
	}
	d.log.Info("policy updated", "name", name, "allow", next.Allow, "allowAll", next.AllowAll, "allowPrivate", next.AllowPrivate)
	return next, d.reload(ctx, name)
}

// Exec relays an exec session to the sandbox's supervisor, which completes
// the spec and owns the session. The local CLI connects to the supervisor
// directly; this path serves API clients that cannot (e.g. remote ones).
func (d *Daemon) Exec(ctx context.Context, name string, client net.Conn, useImageCommand bool) {
	defer client.Close()
	stream, err := d.supervisor(name).DialExec(ctx, useImageCommand)
	if errors.Is(err, supervisor.ErrNotRunning) {
		err = fmt.Errorf("sandbox %q %w", name, ErrNotRunning)
	}
	if err != nil {
		fw := proto.NewFrameWriter(client)
		fw.Write(proto.FrameError, []byte(err.Error()))
		fw.Write(proto.FrameExit, proto.EncodeExit(255))
		return
	}
	netutil.Splice(client, stream)
}

func orDefault(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

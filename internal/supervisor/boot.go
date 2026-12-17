package supervisor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/gmihovics/bulkhead/internal/creds"
	"github.com/gmihovics/bulkhead/internal/initramfs"
	"github.com/gmihovics/bulkhead/internal/proto"
	"github.com/gmihovics/bulkhead/internal/proxy"
	"github.com/gmihovics/bulkhead/internal/store"
	"github.com/gmihovics/bulkhead/internal/vmm"
)

const (
	bootTimeout     = 60 * time.Second
	shutdownTimeout = 30 * time.Second
	workspaceTag    = "workspace"
)

// boot starts the VM and the per-sandbox services the guest relies on. On
// success s.vm and s.proxy are set; services stop when s.ctx ends.
func (s *supervisor) boot(ctx context.Context) error {
	st, name := s.o.Store, s.o.Name
	sb, err := st.GetSandbox(name)
	if err != nil {
		return err
	}
	img, err := st.GetImage(sb.Image)
	if err != nil {
		return err
	}
	cfg, err := st.LoadConfig()
	if err != nil {
		return err
	}
	ca, err := proxy.NewScopedCA(credentialHosts(cfg))
	if err != nil {
		return err
	}
	trust, err := guestTrust(st, cfg, ca)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.ca, s.trust, s.trusted = ca, trust, trust.CACerts[0]
	s.mu.Unlock()
	guestCfg, err := guestConfig(sb, img, trust)
	if err != nil {
		return err
	}
	kernel := st.KernelPath()
	if _, err := os.Stat(kernel); err != nil {
		return fmt.Errorf("guest kernel missing at %s (build one with kernel/build.sh): %w", kernel, err)
	}
	initrd, err := initramfs.Build(s.o.AgentPath, st.InitramfsDir())
	if err != nil {
		return err
	}

	dir := st.SandboxDir(name)
	spec := vmm.Spec{
		Name:       name,
		StateDir:   dir,
		Kernel:     kernel,
		Initrd:     initrd,
		Rootfs:     sb.RootfsPath(st),
		CPUs:       sb.CPUs,
		MemoryMiB:  sb.MemoryMiB,
		ConsoleLog: st.ConsoleLog(name),
	}
	if sb.Workspace != "" {
		spec.Shares = []vmm.Share{{Tag: workspaceTag, HostPath: sb.Workspace}}
	}

	backend := defaultBackend()
	s.log.Info("booting", "backend", backend.Name())
	vm, err := backend.Start(ctx, spec)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		vm.Kill()
		return err
	}

	proxyLog, err := os.OpenFile(st.ProxyLogPath(name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fail(err)
	}
	go func() { <-s.ctx.Done(); proxyLog.Close() }()

	proxyL, err := vm.ListenHost(proto.ProxyPort)
	if err != nil {
		return fail(fmt.Errorf("listen proxy vsock: %w", err))
	}
	configL, err := vm.ListenHost(proto.ConfigPort)
	if err != nil {
		proxyL.Close()
		return fail(fmt.Errorf("listen config vsock: %w", err))
	}
	timeL, err := vm.ListenHost(proto.TimePort)
	if err != nil {
		proxyL.Close()
		configL.Close()
		return fail(fmt.Errorf("listen time vsock: %w", err))
	}

	p := proxy.New(sb.Policy, ca, creds.ProxyCredentials(creds.Granted(cfg, sb.Credentials), s.lookup),
		slog.New(slog.NewJSONHandler(proxyLog, nil)).With("sandbox", name))
	p.DenyHint = func(host string) string {
		return fmt.Sprintf("To allow it, run on the host: bulkhead policy allow %s %s", name, host)
	}
	if err := s.attachProxy(p); err != nil {
		proxyL.Close()
		configL.Close()
		timeL.Close()
		return fail(err)
	}
	go func() {
		if err := p.Serve(s.ctx, proxyL); err != nil {
			s.log.Error("proxy stopped", "err", err)
		}
	}()
	go serveConfig(s.ctx, configL, guestCfg)
	go serveTime(s.ctx, timeL)

	if err := waitReady(ctx, vm); err != nil {
		return fail(fmt.Errorf("%w (see %s)", err, spec.ConsoleLog))
	}
	s.mu.Lock()
	s.vm = vm
	// Credentials may have changed while it booted.
	stale := s.trusted != s.trust.CACerts[0]
	s.mu.Unlock()
	if stale {
		s.pushTrust()
	}
	return nil
}

// credentialHosts are the hosts the sandbox's CA may sign for: those of
// every credential defined, so granting one needs no new CA.
func credentialHosts(cfg store.Config) []string {
	hosts := make([]string, 0, len(cfg.Credentials))
	for _, r := range cfg.Credentials {
		hosts = append(hosts, r.Host)
	}
	return hosts
}

// guestTrust is what the guest should trust: the proxy CA, then the
// configured extras, minus the retired shared CA.
func guestTrust(st *store.Store, cfg store.Config, ca *proxy.CA) (proto.Trust, error) {
	extra, err := loadTrustedCAs(st.Root, cfg.GuestTrustedCAs)
	if err != nil {
		return proto.Trust{}, err
	}
	t := proto.Trust{CACerts: append([]string{string(ca.CertPEM())}, extra...)}
	if legacy := proxy.LegacyCACert(st.CADir()); legacy != "" {
		t.Remove = []string{legacy}
	}
	return t, nil
}

// pushTrust gives the running guest the current trust, after the CA was
// reissued for new credential hosts. Programs that read the trust store at
// startup (Node) see it once restarted.
func (s *supervisor) pushTrust() {
	s.mu.Lock()
	vm, trust := s.vm, s.trust
	s.mu.Unlock()
	if vm == nil {
		return // boot hands it over
	}
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	conn, err := vm.DialGuest(ctx, proto.AgentPort)
	if err != nil {
		s.log.Warn("update guest trust", "err", err)
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	var resp proto.Response
	if err := proto.WriteJSON(conn, proto.Request{Op: proto.OpTrust, Trust: &trust}); err == nil {
		err = proto.ReadJSON(conn, &resp)
	}
	if err != nil || !resp.OK {
		s.log.Warn("update guest trust", "err", err, "agent", resp.Error)
		return
	}
	s.mu.Lock()
	s.trusted = trust.CACerts[0]
	s.mu.Unlock()
	s.log.Info("guest trusts the reissued proxy CA")
}

// attachProxy publishes p for reload. The stored sandbox is re-read under
// the lock, so a change saved while the VM was booting is not lost: reload
// takes the same lock.
func (s *supervisor) attachProxy(p *proxy.Proxy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.syncProxy(p); err != nil {
		return err
	}
	s.proxy = p
	return nil
}

// syncProxy brings p in line with the stored sandbox and config.
func (s *supervisor) syncProxy(p *proxy.Proxy) error {
	sb, err := s.o.Store.GetSandbox(s.o.Name)
	if err != nil {
		return err
	}
	cfg, err := s.o.Store.LoadConfig()
	if err != nil {
		return err
	}
	if !sb.Policy.Equal(p.Policy()) {
		p.SetPolicy(sb.Policy)
	}
	p.SetCredentials(creds.ProxyCredentials(creds.Granted(cfg, sb.Credentials), s.lookup))
	// Credentials defined or removed: reissue the CA for their hosts and
	// hand it to the guest. Callers hold s.mu, so push asynchronously.
	if s.ca != nil {
		changed, err := s.ca.Rescope(credentialHosts(cfg))
		if err != nil {
			return err
		}
		if changed {
			trust, err := guestTrust(s.o.Store, cfg, s.ca)
			if err != nil {
				return err
			}
			s.trust = trust
			s.log.Info("proxy CA reissued for the credential hosts", "hosts", credentialHosts(cfg))
			go s.pushTrust()
		}
	}
	return nil
}

func guestConfig(sb store.Sandbox, img store.Image, trust proto.Trust) (proto.GuestConfig, error) {
	env := append([]string{}, img.Env...)
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		env = append(env, k+"="+proto.GuestProxyURL)
	}
	env = append(env,
		"NO_PROXY=localhost,127.0.0.1,::1",
		"no_proxy=localhost,127.0.0.1,::1",
		"NODE_EXTRA_CA_CERTS=/etc/bulkhead/ca.pem",
		"BULKHEAD_SANDBOX="+sb.Name,
	)
	// Credential placeholders are added per exec by the daemon, so grants
	// and revocations apply without a reboot.
	gc := proto.GuestConfig{
		Hostname:      sb.Name,
		CACerts:       trust.CACerts,
		RemoveCACerts: trust.Remove,
		Env:           env,
		WorkDir:       img.WorkDir,
		StartDocker:   sb.Docker,
	}
	if sb.Workspace != "" {
		gc.WorkspaceTag = workspaceTag
		gc.WorkspacePath = sb.Workspace
		gc.WorkDir = sb.Workspace
	}
	return gc, nil
}

func serveConfig(ctx context.Context, l net.Listener, cfg proto.GuestConfig) {
	go func() { <-ctx.Done(); l.Close() }()
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		proto.WriteJSON(conn, cfg)
		conn.Close()
	}
}

// serveTime answers each connection with the host's current time.
func serveTime(ctx context.Context, l net.Listener) {
	go func() { <-ctx.Done(); l.Close() }()
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		proto.WriteJSON(conn, proto.TimeInfo{UnixNano: time.Now().UnixNano()})
		conn.Close()
	}
}

func waitReady(ctx context.Context, vm vmm.VM) error {
	ctx, cancel := context.WithTimeout(ctx, bootTimeout)
	defer cancel()
	for {
		if err := ping(ctx, vm); err == nil {
			return nil
		}
		select {
		case <-vm.Done():
			if err := vm.Err(); err != nil {
				return err
			}
			return errors.New("VM exited during boot")
		case <-ctx.Done():
			return fmt.Errorf("guest agent did not become ready: %w", ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func ping(ctx context.Context, vm vmm.VM) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := vm.DialGuest(ctx, proto.AgentPort)
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if err := proto.WriteJSON(conn, proto.Request{Op: proto.OpPing}); err != nil {
		return err
	}
	var resp proto.Response
	if err := proto.ReadJSON(conn, &resp); err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

// shutdown asks the guest to power off and kills the VM if it does not.
func (s *supervisor) shutdown(ctx context.Context, vm vmm.VM) error {
	if conn, err := vm.DialGuest(ctx, proto.AgentPort); err == nil {
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		proto.WriteJSON(conn, proto.Request{Op: proto.OpShutdown})
		var resp proto.Response
		proto.ReadJSON(conn, &resp)
		conn.Close()
	}
	select {
	case <-vm.Done():
		return nil
	case <-time.After(shutdownTimeout):
		s.log.Warn("guest did not power off; killing VM")
	case <-ctx.Done():
	}
	if err := vm.Kill(); err != nil {
		return err
	}
	select {
	case <-vm.Done():
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("VM did not exit after kill")
	}
}

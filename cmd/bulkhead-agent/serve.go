//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"

	"github.com/gmihovics/bulkhead/internal/netutil"
	"github.com/gmihovics/bulkhead/internal/proto"
)

const (
	defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	caGuestPath = "/etc/bulkhead/ca.pem"
	// Default docker0 gateway; containers reach the agent's proxy bridge here.
	dockerGatewayProxy = "http://172.17.0.1:3128"
)

type agent struct {
	cfg         proto.GuestConfig
	env         []string // base environment for every exec
	dockerd     *exec.Cmd
	dockerdDone chan struct{}
}

func runServe() {
	cfg, err := fetchConfig(30 * time.Second)
	if err != nil {
		logf("fetch config: %v", err)
		os.Exit(1)
	}
	a := &agent{cfg: cfg, env: buildEnv(cfg.Env)}
	for _, kv := range a.env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			os.Setenv("PATH", v) // so exec.LookPath resolves image binaries
		}
	}
	a.applyConfig()

	go a.proxyBridge()
	go syncClock()
	if cfg.StartDocker {
		a.startDockerd()
	}

	l, err := vsock.Listen(proto.AgentPort, nil)
	if err != nil {
		logf("listen vsock: %v", err)
		os.Exit(1)
	}
	logf("ready")
	for {
		conn, err := l.Accept()
		if err != nil {
			logf("accept: %v", err)
			continue
		}
		go a.handleConn(conn)
	}
}

func fetchConfig(timeout time.Duration) (proto.GuestConfig, error) {
	var cfg proto.GuestConfig
	deadline := time.Now().Add(timeout)
	for {
		conn, err := vsock.Dial(vsock.Host, proto.ConfigPort, nil)
		if err == nil {
			err = proto.ReadJSON(conn, &cfg)
			conn.Close()
			if err == nil {
				return cfg, nil
			}
		}
		if time.Now().After(deadline) {
			return cfg, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func buildEnv(imageEnv []string) []string {
	env := []string{"PATH=" + defaultPath, "HOME=/root", "LANG=C.UTF-8"}
	return mergeEnv(env, imageEnv)
}

// mergeEnv layers overrides onto base; later keys win.
func mergeEnv(base, overrides []string) []string {
	idx := map[string]int{}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range append(append([]string{}, base...), overrides...) {
		k, _, _ := strings.Cut(kv, "=")
		if i, ok := idx[k]; ok {
			out[i] = kv
			continue
		}
		idx[k] = len(out)
		out = append(out, kv)
	}
	return out
}

func (a *agent) applyConfig() {
	cfg := a.cfg
	if cfg.Hostname != "" {
		if err := unix.Sethostname([]byte(cfg.Hostname)); err != nil {
			logf("sethostname: %v", err)
		}
		os.WriteFile("/etc/hostname", []byte(cfg.Hostname+"\n"), 0o644)
		hosts := fmt.Sprintf("127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\t%s\n", cfg.Hostname)
		os.WriteFile("/etc/hosts", []byte(hosts), 0o644)
	}
	// There is no NIC and no resolver: every name is resolved by the host proxy.
	os.WriteFile("/etc/resolv.conf", nil, 0o644)

	if cfg.WorkspaceTag != "" && cfg.WorkspacePath != "" {
		if err := os.MkdirAll(cfg.WorkspacePath, 0o755); err != nil {
			logf("mkdir workspace: %v", err)
		}
		if err := unix.Mount(cfg.WorkspaceTag, cfg.WorkspacePath, "virtiofs", 0, ""); err != nil {
			logf("mount workspace %s: %v", cfg.WorkspacePath, err)
		}
	}
	if len(cfg.CACerts) > 0 || len(cfg.RemoveCACerts) > 0 {
		a.installCAs(cfg.CACerts, cfg.RemoveCACerts)
	}
	a.writeProfile()
}

const localCADir = "/usr/local/share/ca-certificates"

// installCAs makes certs the extra CAs the guest trusts, and stops it
// trusting those in remove. It runs at every boot and whenever the proxy CA
// is reissued, so it converges: certificates from an earlier call go.
func (a *agent) installCAs(certs, remove []string) {
	all := strings.Join(certs, "")
	if err := os.MkdirAll(filepath.Dir(caGuestPath), 0o755); err != nil {
		logf("install CAs: %v", err)
		return
	}
	// NODE_EXTRA_CA_CERTS points here; Node ignores the system bundle. Node
	// reads it at startup, so running Node processes keep what they read.
	writeAtomic(caGuestPath, []byte(all))

	if _, err := exec.LookPath("update-ca-certificates"); err == nil {
		os.MkdirAll(localCADir, 0o755)
		stale, _ := filepath.Glob(filepath.Join(localCADir, "bulkhead*.crt"))
		for _, f := range stale {
			os.Remove(f)
		}
		// One certificate per file: update-ca-certificates expects that.
		for i, c := range certs {
			os.WriteFile(filepath.Join(localCADir, fmt.Sprintf("bulkhead-%d.crt", i)), []byte(c), 0o644)
		}
		// --fresh rebuilds the bundle from its sources, dropping anything an
		// older agent appended.
		cmd := exec.Command("update-ca-certificates", "--fresh")
		cmd.Env = a.env
		if out, err := cmd.CombinedOutput(); err != nil {
			logf("update-ca-certificates: %v: %s", err, out)
		}
		logf("trusting %d extra CA certificate(s)", len(certs))
		return
	}
	// No tooling: keep our certificates in a marked block of the system
	// bundle, replaced on every call.
	for _, bundle := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		existing, err := os.ReadFile(bundle)
		if err != nil {
			continue
		}
		// Some distributions link the bundle elsewhere: keep the link.
		if real, err := filepath.EvalSymlinks(bundle); err == nil {
			bundle = real
		}
		writeAtomic(bundle, []byte(rewriteBundle(string(existing), certs, remove)))
		logf("trusting %d extra CA certificate(s)", len(certs))
		return
	}
	logf("no CA bundle found; only NODE_EXTRA_CA_CERTS consumers will trust the extra CAs")
}

const (
	bundleBegin = "# BEGIN bulkhead: managed by bulkhead-agent\n"
	bundleEnd   = "# END bulkhead\n"
)

// rewriteBundle returns bundle with its bulkhead block replaced by certs
// and every certificate in remove taken out (older agents appended
// certificates without a block).
func rewriteBundle(bundle string, certs, remove []string) string {
	if i := strings.Index(bundle, bundleBegin); i >= 0 {
		if j := strings.Index(bundle[i:], bundleEnd); j >= 0 {
			bundle = bundle[:i] + bundle[i+j+len(bundleEnd):]
		}
	}
	for _, r := range append(append([]string{}, remove...), certs...) {
		if r = strings.TrimSpace(r); r != "" {
			bundle = strings.ReplaceAll(bundle, "\n"+r+"\n", "\n")
			bundle = strings.ReplaceAll(bundle, r, "")
		}
	}
	bundle = strings.TrimRight(bundle, "\n") + "\n"
	if len(certs) == 0 {
		return bundle
	}
	var b strings.Builder
	b.WriteString(bundle)
	b.WriteString(bundleBegin)
	for _, c := range certs {
		b.WriteString(strings.TrimSpace(c) + "\n")
	}
	b.WriteString(bundleEnd)
	return b.String()
}

// writeAtomic replaces path so readers never see a partial file.
func writeAtomic(path string, data []byte) {
	tmp := path + ".bulkhead-tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		logf("write %s: %v", path, err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		logf("write %s: %v", path, err)
	}
}

func (a *agent) writeProfile() {
	var sb strings.Builder
	sb.WriteString("# Generated by bulkhead-agent at boot.\n")
	for _, kv := range a.env {
		k, v, _ := strings.Cut(kv, "=")
		if k == "HOME" || k == "PATH" {
			continue // let login shells and su manage these
		}
		fmt.Fprintf(&sb, "export %s=%s\n", k, shellQuote(v))
	}
	os.MkdirAll("/etc/profile.d", 0o755)
	os.WriteFile("/etc/profile.d/bulkhead.sh", []byte(sb.String()), 0o644)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// proxyBridge exposes the host egress proxy inside the guest over TCP.
func (a *agent) proxyBridge() {
	l, err := net.Listen("tcp", proto.GuestProxyListen)
	if err != nil {
		logf("proxy bridge: %v", err)
		return
	}
	for {
		c, err := l.Accept()
		if err != nil {
			logf("proxy bridge accept: %v", err)
			continue
		}
		go func() {
			up, err := vsock.Dial(vsock.Host, proto.ProxyPort, nil)
			if err != nil {
				logf("proxy bridge dial host: %v", err)
				c.Close()
				return
			}
			netutil.Splice(c, up)
		}()
	}
}

func (a *agent) startDockerd() {
	path, err := exec.LookPath("dockerd")
	if err != nil {
		logf("docker requested but dockerd is not in the image")
		return
	}
	// The docker CLI injects these proxies into containers it runs.
	dockerCfg, _ := json.Marshal(map[string]any{"proxies": map[string]any{"default": map[string]string{
		"httpProxy": dockerGatewayProxy, "httpsProxy": dockerGatewayProxy, "noProxy": "localhost,127.0.0.1",
	}}})
	os.MkdirAll("/root/.docker", 0o700)
	os.WriteFile("/root/.docker/config.json", dockerCfg, 0o600)

	logFile, err := os.OpenFile("/var/log/dockerd.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		logf("dockerd log: %v", err)
		return
	}
	cmd := exec.Command(path)
	cmd.Env = a.env // includes HTTP(S)_PROXY for image pulls
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		logf("start dockerd: %v", err)
		logFile.Close()
		return
	}
	a.dockerd = cmd
	a.dockerdDone = make(chan struct{})
	go func() {
		err := cmd.Wait()
		logFile.Close()
		close(a.dockerdDone)
		logf("dockerd exited: %v", err)
	}()
}

func (a *agent) handleConn(conn net.Conn) {
	defer conn.Close()
	var req proto.Request
	if err := proto.ReadJSON(conn, &req); err != nil {
		logf("read request: %v", err)
		return
	}
	switch req.Op {
	case proto.OpPing:
		proto.WriteJSON(conn, proto.Response{OK: true})
	case proto.OpShutdown:
		proto.WriteJSON(conn, proto.Response{OK: true})
		a.shutdown()
	case proto.OpTrust:
		if req.Trust == nil {
			proto.WriteJSON(conn, proto.Response{Error: "missing trust"})
			return
		}
		a.installCAs(req.Trust.CACerts, req.Trust.Remove)
		proto.WriteJSON(conn, proto.Response{OK: true})
	case proto.OpExec:
		if req.Exec == nil {
			proto.WriteJSON(conn, proto.Response{Error: "missing exec spec"})
			return
		}
		a.handleExec(conn, req.Exec)
	default:
		proto.WriteJSON(conn, proto.Response{Error: "unknown op " + string(req.Op)})
	}
}

func (a *agent) shutdown() {
	logf("shutting down")
	if a.dockerd != nil {
		a.dockerd.Process.Signal(syscall.SIGTERM)
		select {
		case <-a.dockerdDone:
		case <-time.After(10 * time.Second):
			logf("dockerd did not stop within 10s")
		}
	}
	unix.Sync()
	if a.cfg.WorkspacePath != "" {
		unix.Unmount(a.cfg.WorkspacePath, 0)
	}
	unix.Sync()
	if err := unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF); err != nil {
		logf("power off: %v", err)
	}
}

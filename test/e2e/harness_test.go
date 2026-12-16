//go:build e2e

// Package e2e boots real sandboxes through the bulkhead CLI and daemon.
//
// Run with `make e2e`. It needs a built kernel (kernel/build.sh), Docker for
// building the test image, and network access. State lives in
// $BULKHEAD_E2E_HOME (default ~/.bulkhead-e2e), separate from ~/.bulkhead; the
// test image is cached there between runs.
//
// Environment:
//
//	BULKHEAD_E2E_BIN          bulkhead binary (default: bin/bulkhead in the repo)
//	BULKHEAD_E2E_HOME         state directory (default: ~/.bulkhead-e2e)
//	BULKHEAD_E2E_KERNEL       guest kernel (default: ~/.bulkhead/kernel/vmlinux)
//	BULKHEAD_E2E_TRUSTED_CAS  comma-separated PEM files for guestTrustedCAs
//	                     (default: those in ~/.bulkhead/config.json)
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gmihovics/bulkhead/internal/client"
	"github.com/gmihovics/bulkhead/internal/image"
	"github.com/gmihovics/bulkhead/internal/store"
)

// testSecret is injected by the host proxy; it must never appear in a guest.
const testSecret = "e2e-secret-only-on-host"

// unrelatedEnv is set on the daemon only to check it is not passed on.
const unrelatedEnv = "BULKHEAD_E2E_UNRELATED"

func secretsKeyFile() string { return filepath.Join(home, "e2e-secrets.key") }

var (
	cliBin    string
	home      string
	imageName string
	testStore *store.Store
	daemon    *daemonProc // replaced by tests that restart it
)

func TestMain(m *testing.M) {
	if err := setup(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e setup:", err)
		os.Exit(1)
	}
	code := m.Run()
	if err := daemon.stop(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e teardown:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func setup() error {
	repo, err := filepath.Abs("../..")
	if err != nil {
		return err
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cliBin = envOr("BULKHEAD_E2E_BIN", filepath.Join(repo, "bin", "bulkhead"))
	home = envOr("BULKHEAD_E2E_HOME", filepath.Join(userHome, ".bulkhead-e2e"))
	if _, err := os.Stat(cliBin); err != nil {
		return fmt.Errorf("bulkhead binary: %w (run `make`)", err)
	}

	s, err := store.Open(home)
	if err != nil {
		return err
	}
	testStore = s
	// Each run starts with a fresh secret store (and its key file).
	for _, f := range []string{s.SecretsPath(), s.SecretsPath() + "-wal", s.SecretsPath() + "-shm", secretsKeyFile()} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := installKernel(s, userHome); err != nil {
		return err
	}
	if err := writeConfig(s, userHome); err != nil {
		return err
	}
	if imageName, err = ensureImage(s, repo); err != nil {
		return err
	}
	if daemon, err = startDaemon(s); err != nil {
		return err
	}
	return removeLeftovers(s)
}

// removeLeftovers deletes sandboxes from an interrupted run through the
// daemon, which also stops their supervisors. Deleting the directories
// directly would pull the disk out from under a still-running VM.
func removeLeftovers(s *store.Store) error {
	sbs, err := s.ListSandboxes()
	if err != nil {
		return err
	}
	for _, sb := range sbs {
		cmd := exec.Command(cliBin, "rm", "-f", sb.Name)
		cmd.Env = append(os.Environ(), "BULKHEAD_HOME="+s.Root)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("remove leftover sandbox %s: %w\n%s", sb.Name, err, out)
		}
	}
	return nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func installKernel(s *store.Store, userHome string) error {
	src := envOr("BULKHEAD_E2E_KERNEL", filepath.Join(userHome, ".bulkhead", "kernel", "vmlinux"))
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("guest kernel: %w (run kernel/build.sh or set BULKHEAD_E2E_KERNEL)", err)
	}
	os.Remove(s.KernelPath())
	return image.CloneFile(context.Background(), src, s.KernelPath())
}

func writeConfig(s *store.Store, userHome string) error {
	var cas []string
	if v := os.Getenv("BULKHEAD_E2E_TRUSTED_CAS"); v != "" {
		cas = strings.Split(v, ",")
	} else {
		// Reuse the developer's setting so the suite passes behind a
		// TLS-inspecting gateway without extra configuration.
		main := &store.Store{Root: filepath.Join(userHome, ".bulkhead")}
		cfg, err := main.LoadConfig()
		if err != nil {
			return fmt.Errorf("read ~/.bulkhead/config.json: %w", err)
		}
		for _, p := range cfg.GuestTrustedCAs {
			if !filepath.IsAbs(p) {
				p = filepath.Join(main.Root, p)
			}
			cas = append(cas, p)
		}
	}
	cfg := store.Config{
		DefaultAllow: dockerHubHosts,
		Credentials: []store.CredentialRule{{
			Name:     "httpbin",
			Host:     "httpbin.org",
			Header:   "x-api-key",
			ValueEnv: "BULKHEAD_E2E_SECRET",
			GuestEnv: map[string]string{"E2E_API_KEY": "placeholder"},
		}, {
			Name:     "httpbin-store",
			Host:     "httpbin.org",
			Header:   "x-api-key",
			Secret:   "e2e-httpbin",
			GuestEnv: map[string]string{"E2E_STORE_KEY": "placeholder"},
		}},
		GuestTrustedCAs: cas,
	}
	return saveConfig(s, cfg)
}

var dockerHubHosts = []string{
	"registry-1.docker.io", "auth.docker.io", "production.cloudfront.docker.com",
	"docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com",
}

func saveConfig(s *store.Store, cfg store.Config) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.Root, "config.json"), b, 0o600)
}

// ensureImage builds the test image unless one for the current Dockerfile exists.
func ensureImage(s *store.Store, repo string) (string, error) {
	dir := filepath.Join(repo, "test", "e2e", "testdata")
	df, err := os.ReadFile(filepath.Join(dir, "Dockerfile"))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(df)
	tag := hex.EncodeToString(sum[:6])
	name := "e2e-" + tag
	if _, err := s.GetImage(name); err == nil {
		return name, nil
	}
	fmt.Fprintf(os.Stderr, "building test image %s (cached for later runs)\n", name)
	ref := "bulkhead-e2e:" + tag
	if out, err := exec.Command("docker", "build", "-t", ref, dir).CombinedOutput(); err != nil {
		return "", fmt.Errorf("docker build: %w\n%s", err, out)
	}
	cmd := exec.Command(cliBin, "image", "build", name, "docker://"+ref, "--size", "4")
	cmd.Env = append(os.Environ(), "BULKHEAD_HOME="+s.Root)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("bulkhead image build: %w\n%s", err, out)
	}
	return name, nil
}

type daemonProc struct {
	cmd  *exec.Cmd
	log  string
	done chan error
}

func startDaemon(s *store.Store) (*daemonProc, error) {
	logPath := filepath.Join(s.Root, "daemon.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(cliBin, "daemon", "run", "--debug")
	cmd.Env = append(os.Environ(), "BULKHEAD_HOME="+s.Root, "BULKHEAD_E2E_SECRET="+testSecret,
		unrelatedEnv+"=must-not-reach-supervisors")
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		logf.Close()
		return nil, err
	}
	d := &daemonProc{cmd: cmd, log: logPath, done: make(chan error, 1)}
	go func() { d.done <- cmd.Wait(); logf.Close() }()

	c := client.New(s.SocketPath())
	deadline := time.Now().Add(15 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := c.List(ctx)
		cancel()
		if err == nil {
			return d, nil
		}
		select {
		case err := <-d.done:
			return nil, fmt.Errorf("daemon exited during startup: %v (see %s)", err, logPath)
		default:
		}
		if time.Now().After(deadline) {
			d.cmd.Process.Kill()
			return nil, fmt.Errorf("daemon not ready: %w (see %s)", err, logPath)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// crash kills the daemon without letting it clean up, like a crash or OOM.
func (d *daemonProc) crash() error {
	if err := d.cmd.Process.Kill(); err != nil {
		return err
	}
	select {
	case <-d.done:
		return nil
	case <-time.After(10 * time.Second):
		return errors.New("killed daemon did not exit")
	}
}

func (d *daemonProc) stop() error {
	d.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-d.done:
		if err != nil {
			return fmt.Errorf("daemon exited uncleanly: %w (see %s)", err, d.log)
		}
		return nil
	case <-time.After(60 * time.Second):
		d.cmd.Process.Kill()
		return fmt.Errorf("daemon did not stop within 60s (see %s)", d.log)
	}
}

type result struct {
	stdout, stderr string
	code           int
}

func (r result) String() string {
	return fmt.Sprintf("exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
}

// bulkhead runs the CLI against the e2e home with stdin as given.
func cli(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, cliBin, args...)
	cmd.Env = append(os.Environ(), "BULKHEAD_HOME="+home)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	r := result{stdout: stdout.String(), stderr: stderr.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		r.code = ee.ExitCode()
	default:
		t.Fatalf("bulkhead %s: %v", strings.Join(args, " "), err)
	}
	return r
}

// mustCLIIn runs the CLI with stdin and fails the test on a non-zero exit.
func mustCLIIn(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	r := cli(t, stdin, args...)
	if r.code != 0 {
		t.Fatalf("bulkhead %s: %s", strings.Join(args, " "), r)
	}
	return r.stdout
}

// mustCLI runs the CLI and fails the test on a non-zero exit.
func mustCLI(t *testing.T, args ...string) string {
	t.Helper()
	r := cli(t, "", args...)
	if r.code != 0 {
		t.Fatalf("bulkhead %s: %s", strings.Join(args, " "), r)
	}
	return r.stdout
}

// sandbox creates and boots a sandbox that is removed when the test ends.
func sandbox(t *testing.T, workspace string, extra ...string) string {
	t.Helper()
	b := make([]byte, 3)
	rand.Read(b)
	name := "e2e-" + hex.EncodeToString(b)
	args := append([]string{"create", name, "--image", imageName}, extra...)
	if workspace != "" {
		args = append(args, "--workspace", workspace)
	}
	mustCLI(t, args...)
	t.Cleanup(func() {
		if t.Failed() {
			console, _ := os.ReadFile(filepath.Join(home, "sandboxes", name, "console.log"))
			var agentLines []string
			for _, l := range strings.Split(string(console), "\n") {
				if !strings.HasPrefix(l, "[") { // skip kernel messages
					agentLines = append(agentLines, l)
				}
			}
			t.Logf("%s console (agent lines):\n%s", name, tail(strings.Join(agentLines, "\n"), 40))
		}
		r := cli(t, "", "rm", "-f", name)
		if r.code != 0 && !strings.Contains(r.stderr, "not found") {
			t.Errorf("cleanup of %s: %s", name, r)
		}
	})
	start := time.Now()
	if r := cli(t, "", "start", name); r.code != 0 {
		console, _ := os.ReadFile(filepath.Join(home, "sandboxes", name, "console.log"))
		t.Fatalf("start %s: %s\nconsole tail:\n%s", name, r, tail(string(console), 30))
	}
	t.Logf("%s booted in %s", name, time.Since(start).Round(time.Millisecond))
	return name
}

// sh runs a shell script in the sandbox as root without a TTY.
func sh(t *testing.T, name, script string) result {
	t.Helper()
	return cli(t, "", "exec", name, "--", "sh", "-c", script)
}

// mustSh runs a script and returns its trimmed stdout, failing on error.
func mustSh(t *testing.T, name, script string) string {
	t.Helper()
	r := sh(t, name, script)
	if r.code != 0 {
		t.Fatalf("in %s: %q: %s", name, script, r)
	}
	return strings.TrimSpace(r.stdout)
}

// eventually retries f, for checks that depend on third-party services.
func eventually(t *testing.T, attempts int, f func() error) {
	t.Helper()
	var err error
	for i := 0; i < attempts; i++ {
		if err = f(); err == nil {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatal(err)
}

func readConsole(t *testing.T, name string) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(home, "sandboxes", name, "console.log"))
	return string(b)
}

// state returns the STATE column of `bulkhead ls` for name.
func state(t *testing.T, name string) string {
	t.Helper()
	for _, line := range strings.Split(mustCLI(t, "ls"), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == name {
			return f[1]
		}
	}
	t.Fatalf("%s not listed by bulkhead ls", name)
	return ""
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

//go:build e2e

package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/gmihovics/bulkhead/internal/store"
)

func TestSandbox(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "from-host.txt"), []byte("host data\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	name := sandbox(t, ws, "--user", "tester", "--credential", "httpbin",
		"--allow", "example.com", "--allow", "169.254.169.254")

	t.Run("boot", func(t *testing.T) {
		if got := mustSh(t, name, `tr '\0' ' ' < /proc/1/cmdline`); got != "/run/bulkhead/agent init" {
			t.Errorf("PID 1 = %q, want the initramfs-delivered agent", got)
		}
		if got := mustSh(t, name, "stat -f -c %T /run"); got != "tmpfs" {
			t.Errorf("/run is %s; the agent must not live on the sandbox disk", got)
		}
		if got := mustSh(t, name, "hostname"); got != name {
			t.Errorf("hostname = %q, want %q", got, name)
		}
		if got := mustSh(t, name, "echo $E2E_IMAGE_ENV"); got != "from-image" {
			t.Errorf("image ENV not applied: %q", got)
		}
	})

	t.Run("exec", func(t *testing.T) {
		r := sh(t, name, "echo out; echo err >&2; exit 42")
		if r.code != 42 || r.stdout != "out\n" || r.stderr != "err\n" {
			t.Errorf("streams or exit code wrong: %s", r)
		}
		if r := cli(t, "a\nb\nc\n", "exec", name, "--", "wc", "-l"); strings.TrimSpace(r.stdout) != "3" {
			t.Errorf("stdin not forwarded: %s", r)
		}
		if r := cli(t, "", "exec", name, "--", "/does/not/exist"); r.code != 127 || !strings.Contains(r.stderr, "no such file") {
			t.Errorf("missing command: %s", r)
		}
		if r := cli(t, "", "exec", name, "-e", "FOO=bar", "--workdir", "/tmp", "--", "sh", "-c", "echo $FOO; pwd"); r.stdout != "bar\n/tmp\n" {
			t.Errorf("env/workdir: %s", r)
		}
		if r := cli(t, "", "exec", name, "--exec-user", "root", "--", "id", "-un"); strings.TrimSpace(r.stdout) != "root" {
			t.Errorf("--exec-user root: %s", r)
		}
		if got := mustSh(t, name, "id -un"); got != "tester" {
			t.Errorf("default user = %q, want the sandbox's --user", got)
		}
	})

	t.Run("tty", func(t *testing.T) {
		cmd := exec.Command(cliBin, "exec", name, "--", "sh", "-c", "tty; stty size; echo $TERM; exit 7")
		cmd.Env = append(os.Environ(), "BULKHEAD_HOME="+home, "TERM=xterm-e2e")
		ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 33, Cols: 101})
		if err != nil {
			t.Fatal(err)
		}
		defer ptmx.Close()
		var out bytes.Buffer
		copied := make(chan struct{})
		go func() { io.Copy(&out, ptmx); close(copied) }()
		err = cmd.Wait()
		select {
		case <-copied:
		case <-time.After(5 * time.Second):
		}
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 7 {
			t.Errorf("exit = %v, want 7", err)
		}
		got := strings.ReplaceAll(out.String(), "\r", "")
		for _, want := range []string{"/dev/pts/", "33 101", "xterm-e2e"} {
			if !strings.Contains(got, want) {
				t.Errorf("tty output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("workspace", func(t *testing.T) {
		if got := mustSh(t, name, "pwd"); got != ws {
			t.Errorf("default dir = %q, want workspace %q at the same path", got, ws)
		}
		if got := mustSh(t, name, "cat from-host.txt"); got != "host data" {
			t.Errorf("host file in guest = %q", got)
		}
		mustSh(t, name, "echo guest data > from-guest.txt")
		if b, _ := os.ReadFile(filepath.Join(ws, "from-guest.txt")); string(b) != "guest data\n" {
			t.Errorf("guest file on host = %q", b)
		}
	})

	t.Run("no network device", func(t *testing.T) {
		// Virtual interfaces (lo, docker0, veth) are fine; any device-backed
		// one would be a NIC with a path off the VM.
		if got := mustSh(t, name, "ls -d /sys/class/net/*/device 2>/dev/null || true"); got != "" {
			t.Errorf("guest has a network device: %s", got)
		}
		r := sh(t, name, "timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/80'")
		if r.code == 0 || !strings.Contains(r.stderr, "Network is unreachable") {
			t.Errorf("direct connection should be impossible: %s", r)
		}
	})

	t.Run("egress policy", func(t *testing.T) {
		status := func(args string) string {
			return mustSh(t, name, "curl -s -o /dev/null -w '%{http_code}' "+args+" || true")
		}
		if got := status("https://example.com/"); got != "200" {
			t.Errorf("allowed host over https: %s", got)
		}
		if got := status("http://example.com/"); got != "200" {
			t.Errorf("allowed host over http: %s", got)
		}
		if got := status("http://github.com/"); got != "403" {
			t.Errorf("denied host over http: %s, want 403", got)
		}
		r := sh(t, name, "curl -sS https://github.com/")
		if r.code != 56 || !strings.Contains(r.stderr, "403") {
			t.Errorf("denied host over https should fail the CONNECT: %s", r)
		}
		// Allowlisted by name, but the address is cloud metadata: blocked at dial.
		if got := status("--noproxy '' -x http://127.0.0.1:3128 http://169.254.169.254/latest/meta-data/"); got != "502" {
			t.Errorf("metadata address: %s, want 502", got)
		}
		log, _ := os.ReadFile(filepath.Join(home, "sandboxes", name, "proxy.log"))
		if !strings.Contains(string(log), `"egress denied"`) || !strings.Contains(string(log), `"github.com"`) {
			t.Errorf("proxy.log lacks the denial:\n%s", tail(string(log), 10))
		}
	})

	t.Run("domain fronting is refused", func(t *testing.T) {
		sclient := func(serverName string) string {
			return sh(t, name, "echo | timeout 20 openssl s_client -brief -proxy 127.0.0.1:3128 "+
				"-connect example.com:443 -servername "+serverName+" 2>&1").stdout
		}
		if out := sclient("example.com"); !strings.Contains(out, "CONNECTION ESTABLISHED") {
			t.Fatalf("TLS to an allowed host with its own name should work:\n%s", out)
		}
		// CONNECT to an allowed host, but ask the server for another site.
		if out := sclient("github.com"); strings.Contains(out, "CONNECTION ESTABLISHED") {
			t.Errorf("TLS naming a non-allowlisted host through an allowed one must fail:\n%s", out)
		}
		log, _ := os.ReadFile(filepath.Join(home, "sandboxes", name, "proxy.log"))
		if !strings.Contains(string(log), `TLS server name \"github.com\" does not match CONNECT host`) {
			t.Errorf("proxy.log lacks the SNI denial:\n%s", tail(string(log), 10))
		}
	})

	t.Run("credential injection", func(t *testing.T) {
		if env := mustSh(t, name, "env"); strings.Contains(env, testSecret) {
			t.Fatal("the real secret is visible in the guest environment")
		}
		if got := mustSh(t, name, "echo $E2E_API_KEY"); got != "placeholder" {
			t.Errorf("guest placeholder = %q", got)
		}
		eventually(t, 3, func() error {
			r := sh(t, name, "curl -sS --max-time 20 https://httpbin.org/headers")
			if !strings.Contains(r.stdout, testSecret) {
				return fmt.Errorf("upstream did not receive the injected secret: %s", r)
			}
			return nil
		})
		if out := mustCLI(t, "credential", "ls", name); !strings.Contains(out, "httpbin.org") {
			t.Errorf("credential ls %s:\n%s", name, out)
		}
	})

	t.Run("credential revoke and grant are live", func(t *testing.T) {
		mustCLI(t, "credential", "revoke", name, "httpbin")
		if got := mustSh(t, name, "echo ${E2E_API_KEY:-unset}"); got != "unset" {
			t.Errorf("placeholder still set after revoke: %q", got)
		}
		eventually(t, 3, func() error {
			r := sh(t, name, "curl -sS --max-time 20 https://httpbin.org/headers")
			if strings.Contains(r.stdout, testSecret) {
				t.Fatalf("secret still injected after revoke: %s", r)
			}
			if !strings.Contains(r.stdout, `"Host": "httpbin.org"`) {
				return fmt.Errorf("httpbin unreachable after revoke (host must stay allowed): %s", r)
			}
			return nil
		})
		if r := cli(t, "", "credential", "revoke", name, "httpbin"); r.code == 0 {
			t.Errorf("revoking an ungranted credential should fail: %s", r)
		}
		if r := cli(t, "", "credential", "grant", name, "nope"); r.code == 0 || !strings.Contains(r.stderr, "httpbin") {
			t.Errorf("unknown credential should fail and list configured ones: %s", r)
		}

		mustCLI(t, "credential", "grant", name, "httpbin")
		eventually(t, 3, func() error {
			r := sh(t, name, "curl -sS --max-time 20 https://httpbin.org/headers")
			if !strings.Contains(r.stdout, testSecret) {
				return fmt.Errorf("secret not injected after re-grant: %s", r)
			}
			return nil
		})
	})

	t.Run("docker", func(t *testing.T) {
		root := func(script string) result {
			return cli(t, "", "exec", name, "--exec-user", "root", "--", "sh", "-c", script)
		}
		if r := root("docker run --rm hello-world"); !strings.Contains(r.stdout, "Hello from Docker!") {
			t.Fatalf("docker run: %s", r)
		}
		r := root(`docker run --rm busybox sh -c '
			wget -q -O /dev/null http://example.com/ && echo allowed-ok
			wget -q -O /dev/null http://github.com/ 2>&1 | grep -q 403 && echo denied-ok'`)
		if !strings.Contains(r.stdout, "allowed-ok") || !strings.Contains(r.stdout, "denied-ok") {
			t.Errorf("container egress must follow the sandbox policy: %s", r)
		}
	})

	t.Run("live policy changes", func(t *testing.T) {
		r := sh(t, name, "curl -s http://github.com/")
		if want := "bulkhead policy allow " + name + " github.com"; !strings.Contains(r.stdout, want) {
			t.Errorf("denial should tell the agent how to get access (%q): %s", want, r)
		}
		if out := mustCLI(t, "policy", "denied", name); !strings.Contains(out, "github.com") ||
			!strings.Contains(out, "bulkhead policy allow "+name) {
			t.Errorf("policy denied:\n%s", out)
		}

		mustCLI(t, "policy", "allow", name, "GitHub.com")
		if got := mustSh(t, name, "curl -s -o /dev/null -w '%{http_code}' http://github.com/"); got == "403" {
			t.Error("github.com still denied after allow")
		}
		if out := mustCLI(t, "policy", "show", name); !strings.Contains(out, "  github.com\n") {
			t.Errorf("allow not normalized/persisted:\n%s", out)
		}

		if r := cli(t, "", "policy", "allow", name, "https://x.com/"); r.code == 0 || !strings.Contains(r.stderr, "invalid host") {
			t.Errorf("a URL must be rejected, not stored: %s", r)
		}
		if r := cli(t, "", "policy", "revoke", name, "never-added.com"); r.code == 0 {
			t.Errorf("revoking an unlisted host should fail: %s", r)
		}

		// Hold a tunnel open, then revoke its host: the tunnel must be cut.
		type outcome struct {
			r       result
			elapsed time.Duration
		}
		held := make(chan outcome, 1)
		go func() {
			start := time.Now()
			r := cli(t, "", "exec", name, "--", "bash", "-c", `exec 3<>/dev/tcp/127.0.0.1/3128
				printf 'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n' >&3
				head -1 <&3
				timeout 30 cat <&3 >/dev/null; echo "rc=$?"`)
			held <- outcome{r, time.Since(start)}
		}()
		time.Sleep(2 * time.Second) // let the tunnel establish
		revokedAt := time.Now()
		mustCLI(t, "policy", "revoke", name, "example.com")
		select {
		case o := <-held:
			if !strings.Contains(o.r.stdout, "200 Connection Established") || !strings.Contains(o.r.stdout, "rc=0") {
				t.Errorf("tunnel should open, then end with EOF: %s", o.r)
			}
			t.Logf("tunnel closed %s after revoke", time.Since(revokedAt).Round(time.Millisecond))
		case <-time.After(10 * time.Second):
			t.Fatal("open tunnel to a revoked host survived 10s")
		}
		if got := mustSh(t, name, "curl -s -o /dev/null -w '%{http_code}' http://example.com/"); got != "403" {
			t.Errorf("example.com after revoke = %s, want 403", got)
		}
		if out := mustCLI(t, "policy", "log", name, "--denied"); !strings.Contains(out, "revoked") {
			t.Errorf("policy log lacks the revocation:\n%s", out)
		}
		mustCLI(t, "policy", "allow", name, "example.com")
	})

	t.Run("stop and start keep the disk", func(t *testing.T) {
		mustSh(t, name, "echo persisted > ~/marker")
		mustCLI(t, "stop", name)
		if got := state(t, name); got != "stopped" {
			t.Errorf("state after stop = %s", got)
		}
		if r := sh(t, name, "true"); r.code == 0 {
			t.Error("exec should fail on a stopped sandbox")
		}
		mustCLI(t, "start", name)
		if got := mustSh(t, name, "cat ~/marker"); got != "persisted" {
			t.Errorf("marker after restart = %q", got)
		}
		// The allow from "live policy changes" was persisted, not just applied.
		if got := mustSh(t, name, "curl -s -o /dev/null -w '%{http_code}' http://github.com/"); got == "403" {
			t.Error("policy change was lost across restart")
		}
	})
}

// A sandbox gets no credentials unless granted, even for an allowed host
// that a configured credential targets.
func TestCredentialsNotGrantedByDefault(t *testing.T) {
	name := sandbox(t, "", "--allow", "httpbin.org")
	if got := mustSh(t, name, "echo ${E2E_API_KEY:-unset}"); got != "unset" {
		t.Errorf("ungranted sandbox has the placeholder: %q", got)
	}
	eventually(t, 3, func() error {
		r := sh(t, name, "curl -sS --max-time 20 https://httpbin.org/headers")
		if strings.Contains(r.stdout, testSecret) {
			t.Fatalf("secret injected into an ungranted sandbox: %s", r)
		}
		if !strings.Contains(r.stdout, `"Host": "httpbin.org"`) {
			return fmt.Errorf("httpbin unreachable: %s", r)
		}
		return nil
	})
	// Granting also allows the credential's host when it was not allowed.
	other := sandbox(t, "")
	out := mustCLI(t, "credential", "grant", other, "httpbin")
	if !strings.Contains(out, "allowed: httpbin.org") {
		t.Errorf("grant should report the host it allowed:\n%s", out)
	}
	if got := mustSh(t, other, "curl -s -o /dev/null -w '%{http_code}' https://httpbin.org/get"); got != "200" {
		t.Errorf("httpbin after grant = %s", got)
	}
}

// A VM's clock stops while its host sleeps, and the guest has no NTP. Once
// it falls behind, TLS through the proxy fails ("certificate is not yet
// valid"). The agent must pull it back in step with the host.
func TestGuestClockFollowsHost(t *testing.T) {
	name := sandbox(t, "", "--allow", "example.com")
	guestNow := func() int64 {
		v, err := strconv.ParseInt(mustSh(t, name, "date +%s"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	skew := func() int64 { return time.Now().Unix() - guestNow() }

	// Simulate a long host sleep: put the guest two hours behind.
	mustCLI(t, "exec", name, "--exec-user", "root", "--", "sh", "-c", "date -s @$(( $(date +%s) - 7200 )) >/dev/null")
	if s := skew(); s < 7000 {
		t.Fatalf("could not skew the guest clock (skew %ds)", s)
	}

	deadline := time.Now().Add(20 * time.Second)
	for {
		s := skew()
		if s >= -2 && s <= 2 {
			t.Logf("guest clock back in step (skew %ds)", s)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("guest clock still %ds off the host after 20s", s)
		}
		time.Sleep(time.Second)
	}
	if !strings.Contains(readConsole(t, name), "clock stepped by") {
		t.Error("the agent should log the clock step")
	}
	// The symptom this fixes: TLS works again.
	if got := mustSh(t, name, "curl -s -o /dev/null -w '%{http_code}' https://example.com/"); got != "200" {
		t.Errorf("HTTPS after the clock was restored = %s", got)
	}
}

func TestStartFailsWithBadTrustedCA(t *testing.T) {
	s := &store.Store{Root: home}
	orig, err := s.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	bad := orig
	bad.GuestTrustedCAs = append([]string{}, orig.GuestTrustedCAs...)
	bad.GuestTrustedCAs = append(bad.GuestTrustedCAs, filepath.Join(t.TempDir(), "missing.pem"))
	if err := saveConfig(s, bad); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := saveConfig(s, orig); err != nil {
			t.Error(err)
		}
	})

	name := "e2e-badca"
	mustCLI(t, "create", name, "--image", imageName)
	t.Cleanup(func() { cli(t, "", "rm", "-f", name) })
	r := cli(t, "", "start", name)
	if r.code == 0 || !strings.Contains(r.stderr, "guestTrustedCAs") {
		t.Errorf("start should refuse a missing CA file: %s", r)
	}
	if got := state(t, name); got != "stopped" {
		t.Errorf("state after failed start = %s, want stopped", got)
	}
}

func TestRemoveDeletesState(t *testing.T) {
	name := sandbox(t, "")
	mustCLI(t, "rm", "-f", name)
	if _, err := os.Stat(filepath.Join(home, "sandboxes", name)); !os.IsNotExist(err) {
		t.Errorf("sandbox directory still exists: %v", err)
	}
	if r := cli(t, "", "start", name); r.code == 0 {
		t.Error("starting a removed sandbox should fail")
	}
}

//go:build e2e

package e2e

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// injectedKey returns the x-api-key httpbin.org received from the sandbox.
func injectedKey(t *testing.T, name string) string {
	t.Helper()
	var got string
	eventually(t, 3, func() error {
		r := sh(t, name, "curl -sS --max-time 20 https://httpbin.org/headers")
		if !strings.Contains(r.stdout, `"Host": "httpbin.org"`) {
			return fmt.Errorf("httpbin unreachable: %s", r)
		}
		got = ""
		for _, line := range strings.Split(r.stdout, "\n") {
			if strings.Contains(line, `"X-Api-Key"`) {
				got = strings.Trim(strings.TrimSpace(strings.SplitN(line, ":", 2)[1]), `",`)
			}
		}
		return nil
	})
	return got
}

// waitForKey waits until the sandbox's requests carry want (or no key, if "").
func waitForKey(t *testing.T, name, want string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		got := injectedKey(t, name)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("injected key = %q, want %q", got, want)
		}
		time.Sleep(time.Second)
	}
}

func TestSecretStoreCredential(t *testing.T) {
	mustCLI(t, "secret", "init", "--key-file", secretsKeyFile())

	r := cli(t, "store-secret-1\n", "secret", "set", "e2e-httpbin")
	if r.code != 0 || !strings.Contains(r.stdout, "used by credential httpbin-store") {
		t.Fatalf("secret set: %s", r)
	}
	ls := mustCLI(t, "secret", "ls")
	if !strings.Contains(ls, "e2e-httpbin") || strings.Contains(ls, "store-secret-1") {
		t.Fatalf("secret ls must list names and never values:\n%s", ls)
	}

	name := sandbox(t, "", "--credential", "httpbin-store")
	waitForKey(t, name, "store-secret-1")
	if env := mustSh(t, name, "env"); strings.Contains(env, "store-secret") {
		t.Fatal("the secret's value is visible inside the sandbox")
	}

	// Rotation reaches the running sandbox without a restart.
	mustCLIIn(t, "store-secret-2\n", "secret", "set", "e2e-httpbin")
	waitForKey(t, name, "store-secret-2")

	// Locking keeps running sandboxes working with what they hold.
	mustCLI(t, "secret", "lock")
	if got := injectedKey(t, name); got != "store-secret-2" {
		t.Errorf("after lock, injected %q; a running sandbox keeps its values", got)
	}
	if out := mustCLI(t, "credential", "ls"); !strings.Contains(out, "secret e2e-httpbin") {
		t.Errorf("credential ls should show the value's source:\n%s", out)
	}
	if r := cli(t, "x\n", "secret", "set", "another"); r.code == 0 || !strings.Contains(r.stderr, "locked") {
		t.Errorf("writing to a locked store should fail clearly: %s", r)
	}

	// A restarted daemon unlocks on its own from the recorded key file.
	if err := daemon.crash(); err != nil {
		t.Fatal(err)
	}
	var err error
	if daemon, err = startDaemon(testStore); err != nil {
		t.Fatal(err)
	}
	if ls := mustCLI(t, "secret", "ls"); !strings.Contains(ls, "secret store: unlocked") {
		t.Errorf("daemon should unlock from the key file at start:\n%s", ls)
	}
	waitForKey(t, name, "store-secret-2")

	// Deleting the secret stops injection in running sandboxes.
	mustCLI(t, "secret", "rm", "e2e-httpbin")
	waitForKey(t, name, "")
}

// Supervisors run the proxy that faces guest traffic, so they must hold
// nothing they do not need: no inherited secrets, no unrelated environment.
func TestSupervisorEnvironmentIsScrubbed(t *testing.T) {
	plain := sandbox(t, "")
	granted := sandbox(t, "", "--credential", "httpbin")
	for _, name := range []string{plain, granted} {
		pid := supervisorPID(t, name)
		out, err := exec.Command("ps", "-E", "-p", strconv.Itoa(pid), "-o", "command=").Output()
		if err != nil {
			t.Fatalf("ps: %v", err)
		}
		env := string(out)
		if !strings.Contains(env, "BULKHEAD_HOME=") {
			t.Skip("ps -E did not show process environments here")
		}
		for _, leak := range []string{testSecret, unrelatedEnv, "BULKHEAD_E2E_SECRET"} {
			if strings.Contains(env, leak) {
				t.Errorf("supervisor of %s has %s in its environment", name, leak)
			}
		}
	}
	// The granted sandbox still gets its credential, delivered over the pipe.
	waitForKey(t, granted, testSecret)
}

//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gmihovics/bulkhead/internal/secrets"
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
	// Without a terminal, init must be told where the recovery key goes.
	if r := cli(t, "", "secret", "init", "--key-file", secretsKeyFile()); r.code == 0 || !strings.Contains(r.stderr, "--recovery-key-out") {
		t.Fatalf("non-interactive init without a recovery key destination must refuse: %s", r)
	}
	if st := mustCLI(t, "secret", "ls"); !strings.Contains(st, "not set up") {
		t.Fatalf("the refused init must not have created a store:\n%s", st)
	}
	recoveryFile := filepath.Join(t.TempDir(), "recovery")
	mustCLI(t, "secret", "init", "--key-file", secretsKeyFile(), "--recovery-key-out", recoveryFile)
	recovery := readRecoveryKey(t, recoveryFile)

	r := cli(t, "store-secret-1\n", "secret", "set", "e2e-httpbin")
	if r.code != 0 || !strings.Contains(r.stdout, "used by credential httpbin-store") || !strings.Contains(r.stdout, "sent only to httpbin.org") {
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

	checkSecretCannotBeRedirected(t, name)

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

	checkRecoveryKeyGuardsMethods(t, recovery)
}

// A credential decides where a secret goes. Redirecting it, here by
// editing config.json behind a running sandbox, must not send the secret to
// the new host until the secret is set again with that host.
func checkSecretCannotBeRedirected(t *testing.T, name string) {
	t.Helper()
	const echo = "postman-echo.com"
	orig, err := testStore.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	redirected := orig
	redirected.Credentials = slices.Clone(orig.Credentials)
	for i, r := range redirected.Credentials {
		if r.Name == "httpbin-store" {
			redirected.Credentials[i].Host = echo
		}
	}
	if err := saveConfig(testStore, redirected); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := saveConfig(testStore, orig); err != nil {
			t.Error(err)
		}
	})
	// Allowing the host makes the supervisor re-read config.json.
	mustCLI(t, "policy", "allow", name, echo)
	echoKey := func() string {
		r := sh(t, name, "curl -sS --max-time 20 https://"+echo+"/headers")
		if !strings.Contains(r.stdout, `"headers"`) {
			t.Fatalf("%s unreachable: %s", echo, r)
		}
		return r.stdout
	}
	time.Sleep(2 * time.Second) // let the reload land
	if out := echoKey(); strings.Contains(out, "store-secret") {
		t.Fatalf("the secret was sent to %s after the credential was redirected:\n%s", echo, out)
	}
	if out := mustCLI(t, "credential", "ls"); !strings.Contains(out, "may only be sent to httpbin.org") {
		t.Errorf("credential ls should say why it is unavailable:\n%s", out)
	}
	// Knowing the value, anyone may allow the new host.
	mustCLIIn(t, "store-secret-3\n", "secret", "set", "e2e-httpbin", "--host", "httpbin.org", "--host", echo)
	eventually(t, 10, func() error {
		if !strings.Contains(echoKey(), "store-secret-3") {
			time.Sleep(time.Second)
			return fmt.Errorf("not injected on %s after allowing it", echo)
		}
		return nil
	})
	if err := saveConfig(testStore, orig); err != nil {
		t.Fatal(err)
	}
	mustCLIIn(t, "store-secret-2\n", "secret", "set", "e2e-httpbin", "--host", "httpbin.org")
	mustCLI(t, "policy", "revoke", name, echo)
}

// Anything that can reach the daemon could otherwise add an unlock method it
// knows, then decrypt a copy of the store elsewhere. Changes must prove the
// recovery key.
func checkRecoveryKeyGuardsMethods(t *testing.T, recovery string) {
	t.Helper()
	const pass = "a long enough passphrase"
	addPassphrase := func(proof string) result {
		return cli(t, proof+"\n"+pass+"\n"+pass+"\n", "secret", "add-method", "--passphrase")
	}
	if r := addPassphrase(""); r.code == 0 || !strings.Contains(r.stderr, "requires the recovery key") {
		t.Errorf("adding a method without the recovery key must be refused: %s", r)
	}
	wrong, err := secrets.GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	if r := addPassphrase(wrong); r.code == 0 || !strings.Contains(r.stderr, "does not unlock") {
		t.Errorf("adding a method with the wrong recovery key must be refused: %s", r)
	}
	if r := addPassphrase(recovery); r.code != 0 {
		t.Fatalf("adding a method with the recovery key: %s", r)
	}
	mustCLI(t, "secret", "lock")
	mustCLIIn(t, pass+"\n", "secret", "unlock")

	// Rotation: the new key works, the old one no longer authorizes anything.
	r := cli(t, recovery+"\n", "secret", "rotate-recovery-key", "--recovery-key-out", "-")
	rotated := recoveryKeyRE.FindString(r.stdout)
	if r.code != 0 || rotated == "" || rotated == recovery {
		t.Fatalf("rotate: %s", r)
	}
	if strings.Count(r.stdout, "\n") != 1 {
		t.Errorf("with --recovery-key-out -, stdout must hold only the key, for piping:\n%q", r.stdout)
	}
	if r := cli(t, recovery+"\n", "secret", "remove-method", "passphrase"); r.code == 0 {
		t.Errorf("the old recovery key must stop working after rotation: %s", r)
	}
	mustCLIIn(t, rotated+"\n", "secret", "remove-method", "passphrase")

	// And it unlocks the store, as it would on a new machine.
	mustCLI(t, "secret", "lock")
	mustCLIIn(t, strings.ToLower(rotated)+"\n", "secret", "unlock", "--recovery-key")
	if ls := mustCLI(t, "secret", "ls"); !strings.Contains(ls, "secret store: unlocked") {
		t.Errorf("after recovery-key unlock:\n%s", ls)
	}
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

var recoveryKeyRE = regexp.MustCompile(`[A-Z2-7]{4}(-[A-Z2-7]{4}){8}`)

func readRecoveryKey(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("recovery key file mode = %o, want 600", st.Mode().Perm())
	}
	k := recoveryKeyRE.FindString(string(b))
	if k == "" {
		t.Fatalf("no recovery key in %s", path)
	}
	return k
}

// Credentials managed through the CLI (and so the API): live edits reach
// running sandboxes, a credential cannot redirect a secret, and deleting
// one that is in use needs --force.
func TestCredentialManagement(t *testing.T) {
	if strings.Contains(mustCLI(t, "secret", "ls"), "not set up") {
		mustCLI(t, "secret", "init", "--key-file", secretsKeyFile(), "--no-recovery-key")
	}
	t.Cleanup(func() {
		cli(t, "", "credential", "rm", "--force", "e2e-cm")
		cli(t, "", "credential", "rm", "--force", "e2e-evil")
		cli(t, "", "secret", "rm", "e2e-cm-secret")
	})

	out := mustCLI(t, "credential", "add", "e2e-cm", "--host", "httpbin.org", "--header", "x-api-key", "--secret", "e2e-cm-secret")
	if !strings.Contains(out, "not available yet") {
		t.Errorf("a credential whose secret is not set should say so:\n%s", out)
	}
	if out := mustCLIIn(t, "cm-1\n", "secret", "set", "e2e-cm-secret"); !strings.Contains(out, "sent only to httpbin.org") {
		t.Errorf("a new secret should take the hosts of the credential naming it:\n%s", out)
	}
	name := sandbox(t, "", "--credential", "e2e-cm")
	waitForKey(t, name, "cm-1")

	// Edits apply to the running sandbox.
	mustCLI(t, "credential", "edit", "e2e-cm", "--format", "K %s")
	waitForKey(t, name, "K cm-1")

	// Pointing a new credential at another host does not move the secret.
	out = mustCLI(t, "credential", "add", "e2e-evil", "--host", "postman-echo.com", "--header", "x-api-key", "--secret", "e2e-cm-secret")
	if !strings.Contains(out, "may only be sent to httpbin.org") {
		t.Errorf("redirecting credential should be unavailable, with the reason:\n%s", out)
	}
	// Env-backed credentials stay in config.json.
	if r := cli(t, "", "credential", "edit", "httpbin", "--host", "postman-echo.com"); r.code == 0 || !strings.Contains(r.stderr, "config.json") {
		t.Errorf("editing an env credential must be refused: %s", r)
	}

	// Hosts: listing and removing need no value, adding does.
	if out := strings.TrimSpace(mustCLI(t, "secret", "hosts", "e2e-cm-secret")); out != "httpbin.org" {
		t.Errorf("secret hosts = %q", out)
	}
	if r := cli(t, "", "secret", "hosts", "e2e-cm-secret", "--add", "postman-echo.com"); r.code == 0 {
		t.Errorf("adding a host without the value must fail: %s", r)
	}
	if out := mustCLIIn(t, "cm-1\n", "secret", "hosts", "e2e-cm-secret", "--add", "postman-echo.com,example.org"); !strings.Contains(out, "example.org, httpbin.org, postman-echo.com") {
		t.Errorf("after adding two hosts:\n%s", out)
	}
	if out := mustCLI(t, "credential", "ls"); strings.Contains(out, "e2e-evil: ") {
		t.Errorf("e2e-evil should be available once its host is allowed:\n%s", out)
	}
	if out := mustCLI(t, "secret", "hosts", "e2e-cm-secret", "--remove", "postman-echo.com", "--remove", "example.org"); !strings.Contains(out, "sent only to httpbin.org") {
		t.Errorf("after removing:\n%s", out)
	}
	if out := mustCLI(t, "credential", "ls"); !strings.Contains(out, "e2e-evil: secret e2e-cm-secret may only be sent to httpbin.org") {
		t.Errorf("e2e-evil should be unavailable again:\n%s", out)
	}
	if r := cli(t, "", "secret", "hosts", "e2e-cm-secret", "--remove", "httpbin.org"); r.code == 0 || !strings.Contains(r.stderr, "no hosts") {
		t.Errorf("removing the last host must be refused: %s", r)
	}
	waitForKey(t, name, "K cm-1")

	// Deleting one in use needs --force, which revokes it at once.
	if r := cli(t, "", "credential", "rm", "e2e-cm"); r.code == 0 || !strings.Contains(r.stderr, name) {
		t.Errorf("deleting a granted credential must be refused, naming the sandbox: %s", r)
	}
	if out := mustCLI(t, "credential", "rm", "--force", "e2e-cm"); !strings.Contains(out, "revoked from "+name) {
		t.Errorf("forced delete: %s", out)
	}
	waitForKey(t, name, "")
	if out := mustCLI(t, "credential", "ls", name); !strings.Contains(out, "has no credentials") {
		t.Errorf("grants after forced delete:\n%s", out)
	}
}

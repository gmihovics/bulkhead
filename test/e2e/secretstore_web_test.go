//go:build e2e

package e2e

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The secret store set up and changed entirely through the web UI's API,
// against its own daemon and home (a fresh store; key file, no Keychain).
func TestSecretStoreThroughWebUI(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bhss-") // short: unix socket paths
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	env := append(os.Environ(), "BULKHEAD_HOME="+dir)
	run := func(args ...string) string {
		t.Helper()
		c := exec.Command(cliBin, args...)
		c.Env = env
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("bulkhead %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	run("daemon", "start")
	t.Cleanup(func() { run("daemon", "stop") })

	web := exec.Command(filepath.Join(filepath.Dir(cliBin), "bulkhead-web"), "--addr", "127.0.0.1:0")
	web.Env = env
	stdout, _ := web.StdoutPipe()
	if err := web.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { web.Process.Kill(); web.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(strings.TrimSpace(line))
	base, token := "http://"+u.Host, strings.TrimPrefix(u.Fragment, "token=")

	call := func(method, path string, body any) (int, string) {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = strings.NewReader(string(b))
		}
		req, _ := http.NewRequest(method, base+path, r)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	newKey := func() string {
		t.Helper()
		code, body := call("POST", "/api/secrets/recovery-key", nil)
		var k struct{ RecoveryKey string }
		if code != 200 || json.Unmarshal([]byte(body), &k) != nil || !recoveryKeyRE.MatchString(k.RecoveryKey) {
			t.Fatalf("recovery key: %d %s", code, body)
		}
		return k.RecoveryKey
	}
	status := func() string { _, b := call("GET", "/api/v1/secrets", nil); return b }

	// Setup: a key file the daemon creates, and a recovery key.
	keyFile := filepath.Join(dir, "unlock.key")
	recovery := newKey()
	if code, body := call("POST", "/api/v1/secrets/init", map[string]string{"keyFile": "relative.key", "recoveryKey": recovery}); code != 400 {
		t.Errorf("a relative key file path must be refused: %d %s", code, body)
	}
	if code, body := call("POST", "/api/v1/secrets/init", map[string]string{"keyFile": keyFile, "recoveryKey": recovery}); code/100 != 2 {
		t.Fatalf("init: %d %s", code, body)
	}
	if fi, err := os.Stat(keyFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the daemon should create the key file 0600: %v", err)
	}
	if st := status(); !strings.Contains(st, `"initialized":true`) || !strings.Contains(st, "recovery-key") {
		t.Fatalf("status after init: %s", st)
	}

	// Method changes need the current recovery key.
	pass := "a long enough passphrase"
	if code, _ := call("POST", "/api/v1/secrets/methods", map[string]any{"recoveryKey": newKey(), "add": map[string]string{"passphrase": pass}}); code != 403 {
		t.Errorf("adding a method with another recovery key: %d", code)
	}
	if code, body := call("POST", "/api/v1/secrets/methods", map[string]any{"recoveryKey": recovery, "add": map[string]string{"passphrase": "short"}}); code != 400 {
		t.Errorf("a short passphrase must be refused: %d %s", code, body)
	}
	if code, body := call("POST", "/api/v1/secrets/methods", map[string]any{"recoveryKey": recovery, "add": map[string]string{"passphrase": pass}}); code/100 != 2 {
		t.Fatalf("add passphrase: %d %s", code, body)
	}
	call("POST", "/api/v1/secrets/lock", nil)
	if code, body := call("POST", "/api/v1/secrets/unlock", map[string]string{"passphrase": pass}); code != 200 {
		t.Errorf("unlock with the new passphrase: %d %s", code, body)
	}
	if code, body := call("POST", "/api/v1/secrets/methods", map[string]any{"recoveryKey": recovery, "remove": "passphrase"}); code/100 != 2 {
		t.Errorf("remove passphrase: %d %s", code, body)
	}

	// Rotation: the new key works, the old one no longer does.
	rotated := newKey()
	if code, body := call("POST", "/api/v1/secrets/methods", map[string]any{"recoveryKey": recovery, "add": map[string]string{"recoveryKey": rotated}}); code/100 != 2 {
		t.Fatalf("rotate: %d %s", code, body)
	}
	if code, _ := call("POST", "/api/v1/secrets/methods", map[string]any{"recoveryKey": recovery, "remove": "keyfile"}); code != 403 {
		t.Errorf("the old recovery key must stop working: %d", code)
	}
	call("POST", "/api/v1/secrets/lock", nil)
	if code, body := call("POST", "/api/v1/secrets/unlock", map[string]string{"recoveryKey": rotated}); code != 200 {
		t.Errorf("unlock with the rotated recovery key: %d %s", code, body)
	}
	if st := status(); strings.Contains(st, recovery) || strings.Contains(st, rotated) {
		t.Error("a recovery key must never come back from the API")
	}
}

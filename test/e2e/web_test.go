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

// bulkhead-web relays to the real daemon, and refuses what it must.
func TestWebUI(t *testing.T) {
	bin := filepath.Join(filepath.Dir(cliBin), "bulkhead-web")
	if r, err := exec.Command(bin, "--addr", "0.0.0.0:0").CombinedOutput(); err == nil || !strings.Contains(string(r), "only loopback") {
		t.Errorf("listening on all interfaces must be refused: %v %s", err, r)
	}

	cmd := exec.Command(bin, "--addr", "127.0.0.1:0")
	cmd.Env = append(os.Environ(), "BULKHEAD_HOME="+home)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read the printed address: %v", err)
	}
	u, err := url.Parse(strings.TrimSpace(line))
	if err != nil || u.Hostname() != "127.0.0.1" || !strings.HasPrefix(u.Fragment, "token=") {
		t.Fatalf("printed address %q", line)
	}
	base := "http://" + u.Host
	token := strings.TrimPrefix(u.Fragment, "token=")

	call := func(method, path, tok, host string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, base+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if host != "" {
			req.Host = host
		}
		c := &http.Client{Timeout: 10 * time.Second}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	code, body := call("GET", "/api/v1/daemon", token, "")
	var st struct{ PID int }
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil || st.PID != daemon.cmd.Process.Pid {
		t.Errorf("daemon status through the web UI: %d %s (daemon pid %d)", code, body, daemon.cmd.Process.Pid)
	}
	for _, tc := range []struct {
		method, path, token, host string
		want                      int
	}{
		{"GET", "/api/v1/sandboxes", "", "", 401},
		{"GET", "/api/v1/sandboxes", "wrong", "", 401},
		{"GET", "/api/v1/sandboxes", token, "attacker.example:" + u.Port(), 421},
		{"POST", "/api/v1/daemon/stop", token, "", 404},
		{"POST", "/api/v1/secrets/methods", token, "", 404},
		{"DELETE", "/api/v1/sandboxes/..%2Fimages", token, "", 400},
		{"GET", "/api/v1/sandboxes", token, "", 200},
		{"GET", "/api/v1/images", token, "", 200},
	} {
		if code, body := call(tc.method, tc.path, tc.token, tc.host); code != tc.want {
			t.Errorf("%s %s (host %q) = %d, want %d: %s", tc.method, tc.path, tc.host, code, tc.want, body)
		}
	}
	if _, err := os.Stat(testStore.ImageDir(imageName)); err != nil {
		t.Errorf("image directory damaged: %v", err)
	}
	// The daemon is still there after the refused stop.
	if code, _ := call("GET", "/api/v1/daemon", token, ""); code != 200 {
		t.Errorf("daemon gone after a refused stop: %d", code)
	}
	// The page itself, when the UI was built (make web).
	if code, body := call("GET", "/", "", ""); code != 200 && code != 503 {
		t.Errorf("GET / = %d %s", code, body)
	}
}

//go:build e2e

package e2e

import (
	"bufio"
	"context"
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

	"github.com/coder/websocket"
)

// startWeb runs bulkhead-web against the e2e daemon and returns its
// address and token.
func startWeb(t *testing.T) (*url.URL, string) {
	t.Helper()
	cmd := exec.Command(filepath.Join(filepath.Dir(cliBin), "bulkhead-web"), "--addr", "127.0.0.1:0")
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
	return u, strings.TrimPrefix(u.Fragment, "token=")
}

// bulkhead-web relays to the real daemon, and refuses what it must.
func TestWebUI(t *testing.T) {
	bin := filepath.Join(filepath.Dir(cliBin), "bulkhead-web")
	if r, err := exec.Command(bin, "--addr", "0.0.0.0:0").CombinedOutput(); err == nil || !strings.Contains(string(r), "only loopback") {
		t.Errorf("listening on all interfaces must be refused: %v %s", err, r)
	}
	u, token := startWeb(t)
	base := "http://" + u.Host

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
		{"POST", "/api/v1/sandboxes/x/exec", token, "", 404},
		{"POST", "/api/v1/shares/check", token, "", 404}, // only the share listener checks tokens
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

	// The page itself, when the UI was built (make web).
	if code, body := call("GET", "/", "", ""); code != 200 && code != 503 {
		t.Errorf("GET / = %d %s", code, body)
	}
}

// A login shell in a real sandbox, through bulkhead-web's WebSocket.
func TestWebTerminal(t *testing.T) {
	name := sandbox(t, "")
	mustCLI(t, "start", name)
	u, token := startWeb(t)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws://"+u.Host+"/api/v1/sandboxes/"+name+"/terminal?rows=30&cols=100", &websocket.DialOptions{
		HTTPHeader:   http.Header{"Origin": {"http://" + u.Host}},
		Subprotocols: []string{"bulkhead.v1", "bulkhead.token." + token},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	var out strings.Builder
	readUntil := func(want string) {
		t.Helper()
		for !strings.Contains(out.String(), want) {
			typ, b, err := c.Read(ctx)
			if err != nil {
				t.Fatalf("waiting for %q: %v\noutput so far:\n%s", want, err, out.String())
			}
			if typ == websocket.MessageBinary {
				out.Write(b)
			} else {
				out.WriteString("<" + string(b) + ">")
			}
		}
	}
	c.Write(ctx, websocket.MessageBinary, []byte("stty size; echo answer=$((6*7))\n"))
	readUntil("answer=42")
	if !strings.Contains(out.String(), "30 100") {
		t.Errorf("the terminal size should reach the shell:\n%s", out.String())
	}
	c.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","rows":50,"cols":132}`))
	c.Write(ctx, websocket.MessageBinary, []byte("stty size\n"))
	readUntil("50 132")
	c.Write(ctx, websocket.MessageBinary, []byte("exit 5\n"))
	readUntil(`<{"type":"exit","code":5}>`)
}

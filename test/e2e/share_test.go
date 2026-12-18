//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/creack/pty"
)

var shareIDRE = regexp.MustCompile(`share (\S+) for`)

// One sandbox shared: what the holder can and cannot reach, from HTTP, a
// WebSocket and `bulkhead connect`, and revocation cutting a live terminal.
func TestShares(t *testing.T) {
	name := sandbox(t, "")
	mustCLI(t, "start", name)

	// bulkhead-web with a share listener.
	cmd := exec.Command(filepath.Join(filepath.Dir(cliBin), "bulkhead-web"), "--addr", "127.0.0.1:0",
		"--share-addr", "127.0.0.1:0", "--share-host", "share.example.test")
	cmd.Env = append(os.Environ(), "BULKHEAD_HOME="+home)
	stderr, _ := cmd.StderrPipe()
	cmd.Stdout = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	var shareAddr string
	sc := bufio.NewScanner(stderr)
	for sc.Scan() {
		if m := regexp.MustCompile(`serving shares on (\S+) `).FindStringSubmatch(sc.Text()); m != nil {
			shareAddr = m[1]
			break
		}
	}
	if shareAddr == "" {
		t.Fatal("bulkhead-web did not report its share listener")
	}
	go io.Copy(io.Discard, stderr)
	base := "http://" + shareAddr

	r := cli(t, "", "share", "create", name, "--label", "e2e", "--expires", "1h", "--url", base)
	link := strings.TrimSpace(r.stdout)
	m := shareIDRE.FindStringSubmatch(r.stderr)
	if r.code != 0 || !strings.HasPrefix(link, base+"/s/#share=") || m == nil {
		t.Fatalf("share create: %s", r)
	}
	id := m[1]
	token := strings.TrimPrefix(link, base+"/s/#share=")
	if out := mustCLI(t, "share", "ls"); !strings.Contains(out, id) || !strings.Contains(out, "e2e") {
		t.Errorf("share ls:\n%s", out)
	}

	get := func(path, tok, host, origin string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", base+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := (&http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, body := get("/s/api/share", token, "", "")
	var st struct{ Sandbox, State, Label string }
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil || st.Sandbox != name || st.State != "running" || st.Label != "e2e" {
		t.Errorf("share status: %d %s", code, body)
	}
	for _, tc := range []struct {
		path, token, host, origin string
		want                      int
	}{
		{"/s/api/egress?lines=10", token, "", "", 200},
		{"/s/api/logs/console?lines=5", token, "", "", 200},
		{"/s/api/share", token, "share.example.test", "https://share.example.test", 200}, // through a tunnel
		{"/s/api/share", "", "", "", 403},
		{"/s/api/share", "wrong", "", "", 403},
		{"/s/api/share", token, "evil.example", "", 421},
		{"/s/api/share", token, "", "https://evil.example", 403},
		{"/s/api/logs/supervisor", token, "", "", 404}, // host internals stay private
		{"/s/api/secrets", token, "", "", 404},
		{"/api/v1/sandboxes", token, "", "", 302}, // the local UI's API does not exist here
	} {
		if code, body := get(tc.path, tc.token, tc.host, tc.origin); code != tc.want {
			t.Errorf("GET %s (host %q, origin %q) = %d, want %d: %s", tc.path, tc.host, tc.origin, code, tc.want, body)
		}
	}
	// The share page itself (when the UI is built): the app, which then
	// runs in share mode; and the bare host redirects to it.
	if code, body := get("/s/", "", "", ""); code != 200 && code != 503 || code == 200 && !strings.Contains(body, "<div id=\"root\">") {
		t.Errorf("GET /s/ = %d %.200s", code, body)
	}
	if code, _ := get("/", "", "", ""); code != 302 {
		t.Errorf("GET / = %d, want a redirect to /s/", code)
	}
	if out := mustCLI(t, "connect", "--status", link); !strings.Contains(out, name+" (running)") {
		t.Errorf("connect --status:\n%s", out)
	}

	// bulkhead connect in a real pseudo-terminal: run a command, get its exit code.
	c := exec.Command(cliBin, "connect", link)
	c.Env = append(os.Environ(), "BULKHEAD_HOME="+t.TempDir()) // needs no daemon
	ptmx, err := pty.StartWithSize(c, &pty.Winsize{Rows: 33, Cols: 101})
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	var out strings.Builder
	go io.Copy(&out, ptmx)
	time.Sleep(time.Second)
	io.WriteString(ptmx, "stty size; echo answer=$((6*7)); exit 7\r")
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !strings.Contains(out.String(), "answer=42") || !strings.Contains(out.String(), "33 101") {
			t.Errorf("connect output:\n%s", out.String())
		}
		if err == nil || !errors.As(err, &ee) || ee.ExitCode() != 7 {
			t.Errorf("connect exit: %v; want the remote exit code 7", err)
		}
	case <-time.After(60 * time.Second):
		c.Process.Kill()
		t.Fatalf("connect did not finish:\n%s", out.String())
	}

	// A live terminal over the share, without Origin as the CLI does; revoking
	// the share closes it within the recheck interval.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws://"+shareAddr+"/s/api/terminal", &websocket.DialOptions{
		Subprotocols: []string{"bulkhead.v1", "bulkhead.share." + token}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	mustCLI(t, "share", "revoke", id)
	revoked := time.Now()
	var ended string
	for {
		typ, b, err := ws.Read(ctx)
		if err != nil {
			break
		}
		if typ == websocket.MessageText {
			ended = string(b)
		}
	}
	if !strings.Contains(ended, "revoked") || time.Since(revoked) > 15*time.Second {
		t.Errorf("after revoke: message %q after %s", ended, time.Since(revoked))
	}
	if code, _ := get("/s/api/share", token, "", ""); code != 403 {
		t.Errorf("status after revoke: %d", code)
	}
	if r := cli(t, "", "connect", "--status", link); r.code == 0 || !strings.Contains(r.stderr, "not valid") {
		t.Errorf("connect after revoke: %s", r)
	}
}

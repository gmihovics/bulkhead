//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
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

// startWebWithShares runs bulkhead-web with a share listener and returns
// the local UI's address and token, and the share listener's address.
func startWebWithShares(t *testing.T) (local, token, shareAddr string) {
	t.Helper()
	cmd := exec.Command(filepath.Join(filepath.Dir(cliBin), "bulkhead-web"), "--addr", "127.0.0.1:0", "--share-addr", "127.0.0.1:0")
	cmd.Env = append(os.Environ(), "BULKHEAD_HOME="+home)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(strings.TrimSpace(line))
	sc := bufio.NewScanner(stderr)
	for sc.Scan() {
		if m := regexp.MustCompile(`serving shares on (\S+) `).FindStringSubmatch(sc.Text()); m != nil {
			shareAddr = m[1]
			break
		}
	}
	go io.Copy(io.Discard, stderr)
	return "http://" + u.Host, strings.TrimPrefix(u.Fragment, "token="), shareAddr
}

// A share imported into another instance (here the same one, playing both
// sides): listed without its token, opened and used through bulkhead-web,
// and shown as revoked once its owner revokes it.
func TestImportedShares(t *testing.T) {
	name := sandbox(t, "")
	mustCLI(t, "start", name)
	local, token, shareAddr := startWebWithShares(t)
	r := cli(t, "", "share", "create", name, "--label", "import-e2e", "--url", "http://"+shareAddr)
	link := strings.TrimSpace(r.stdout)
	shareID := shareIDRE.FindStringSubmatch(r.stderr)[1]
	t.Cleanup(func() { cli(t, "", "share", "revoke", shareID) })

	call := func(method, path, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, local+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, body := call("POST", "/api/remote/import", `{"link":"http://`+shareAddr+`/s/#share=wrong"}`); code != 400 {
		t.Errorf("importing a bad link: %d %s", code, body)
	}
	code, body := call("POST", "/api/remote/import", `{"link":"`+link+`"}`)
	var imp struct {
		ID, Sandbox, Token string
	}
	if code != 200 || json.Unmarshal([]byte(body), &imp) != nil || imp.Sandbox != name || imp.Token != "" {
		t.Fatalf("import: %d %s", code, body)
	}
	t.Cleanup(func() { cli(t, "", "share", "forget", imp.ID) })
	tok := strings.TrimPrefix(link, "http://"+shareAddr+"/s/#share=")
	if code, body := call("GET", "/api/v1/imports", ""); code != 200 || !strings.Contains(body, imp.ID) || strings.Contains(body, tok) {
		t.Errorf("imports list (must not hold the token): %d %s", code, body)
	}
	if code, _ := call("GET", "/api/v1/imports/"+imp.ID, ""); code != 404 {
		t.Errorf("the route with the token must not be relayed to the browser: %d", code)
	}
	if code, body := call("GET", "/api/remote/"+imp.ID+"/share", ""); code != 200 || !strings.Contains(body, `"label":"import-e2e"`) {
		t.Errorf("remote status: %d %s", code, body)
	}
	if code, _ := call("GET", "/api/remote/"+imp.ID+"/egress?lines=5", ""); code != 200 {
		t.Errorf("remote egress: %d", code)
	}

	// A terminal through the import: local UI -> bulkhead-web -> share listener.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(local, "http")+"/api/remote/"+imp.ID+"/terminal?rows=24&cols=80", &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": {local}}, Subprotocols: []string{"bulkhead.v1", "bulkhead.token." + token}})
	if err != nil {
		t.Fatal(err)
	}
	ws.Write(ctx, websocket.MessageBinary, []byte("echo via=$((40+2)); exit 4\n"))
	var out strings.Builder
	for !strings.Contains(out.String(), `"code":4`) {
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("remote terminal: %v\n%s", err, out.String())
		}
		out.Write(b)
	}
	if !strings.Contains(out.String(), "via=42") {
		t.Errorf("remote terminal output:\n%s", out.String())
	}

	// The CLI sees and uses the same import.
	if out := mustCLI(t, "share", "imports"); !strings.Contains(out, imp.ID) || !strings.Contains(out, "shared") {
		t.Errorf("share imports:\n%s", out)
	}
	if out := mustCLI(t, "connect", "--status", imp.ID); !strings.Contains(out, name+" (running)") {
		t.Errorf("connect --status ID:\n%s", out)
	}
	if out := mustCLI(t, "ls"); !strings.Contains(out, "shared with you") || !strings.Contains(out, imp.ID) {
		t.Errorf("ls should list imports:\n%s", out)
	}

	// The owner revokes: the import is found revoked on the next use and
	// stays listed, disabled.
	mustCLI(t, "share", "revoke", shareID)
	if code, _ := call("GET", "/api/remote/"+imp.ID+"/share", ""); code != 403 {
		t.Errorf("remote status after revoke: %d", code)
	}
	if code, body := call("GET", "/api/v1/imports", ""); !strings.Contains(body, `"revoked":true`) {
		t.Errorf("import should be marked revoked: %d %s", code, body)
	}
	if out := mustCLI(t, "share", "imports"); !strings.Contains(out, "revoked") {
		t.Errorf("share imports after revoke:\n%s", out)
	}
	// Importing from the CLI also checks the link.
	if r := cli(t, "", "share", "import", link); r.code == 0 || !strings.Contains(r.stderr, "not valid") {
		t.Errorf("CLI import of a revoked link: %s", r)
	}
}

// Someone in a shared terminal is told before access ends: with 70 s left,
// the one-minute notice comes about 10 s in, and the session goes on.
func TestShareExpiryNotice(t *testing.T) {
	name := sandbox(t, "")
	mustCLI(t, "start", name)
	_, _, shareAddr := startWebWithShares(t)
	r := cli(t, "", "share", "create", name, "--expires", "70s", "--url", "http://"+shareAddr)
	link := strings.TrimSpace(r.stdout)
	t.Cleanup(func() {
		if m := shareIDRE.FindStringSubmatch(r.stderr); m != nil {
			cli(t, "", "share", "revoke", m[1])
		}
	})

	c := exec.Command(cliBin, "connect", link)
	c.Env = append(os.Environ(), "BULKHEAD_HOME="+t.TempDir())
	ptmx, err := pty.StartWithSize(c, &pty.Winsize{Rows: 24, Cols: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	defer c.Process.Kill()
	var mu sync.Mutex
	var out strings.Builder
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			mu.Lock()
			out.Write(buf[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	text := func() string { mu.Lock(); defer mu.Unlock(); return out.String() }
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(text(), "[bulkhead] access to this sandbox ends in 1 minute") {
		if time.Now().After(deadline) {
			t.Fatalf("no expiry notice:\n%s", text())
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Still connected after the notice.
	io.WriteString(ptmx, "echo after=$((1+1))\r")
	for !strings.Contains(text(), "after=2") {
		if time.Now().After(deadline.Add(10 * time.Second)) {
			t.Fatalf("session did not go on after the notice:\n%s", text())
		}
		time.Sleep(200 * time.Millisecond)
	}
	io.WriteString(ptmx, "exit\r")
}

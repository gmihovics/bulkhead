package web

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

const token = "test-token"

type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *seen) all() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request(nil), s.reqs...)
}

// fakeDaemon answers every request on a unix socket with {"ok":true}.
func fakeDaemon(t *testing.T) (socket string, got *seen) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bhw-") // short: unix socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket = filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	got = &seen{}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.mu.Lock()
		got.reqs = append(got.reqs, r.Clone(r.Context()))
		got.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return socket, got
}

var testAssets = fstest.MapFS{
	"index.html":       {Data: []byte("<!doctype html><title>Bulkhead</title>")},
	"assets/app-1.js":  {Data: []byte("console.log(1)")},
	"assets/app-1.css": {Data: []byte("body{}")},
}

type call struct {
	method, path, host, origin, auth string
}

func do(h http.Handler, c call) *httptest.ResponseRecorder {
	req := httptest.NewRequest(c.method, c.path, nil)
	req.Host = c.host
	if req.Host == "" {
		req.Host = "127.0.0.1:7400"
	}
	if c.origin != "" {
		req.Header.Set("Origin", c.origin)
	}
	switch c.auth {
	case "":
		req.Header.Set("Authorization", "Bearer "+token)
	case "none":
	default:
		req.Header.Set("Authorization", c.auth)
	}
	req.Header.Set("Cookie", "a=b")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRequestChecks(t *testing.T) {
	socket, got := fakeDaemon(t)
	h := newHandler(socket, token, 7400, testAssets)

	for _, tc := range []struct {
		name   string
		c      call
		status int
	}{
		{"allowed route", call{method: "GET", path: "/api/v1/sandboxes"}, 200},
		{"credential create", call{method: "POST", path: "/api/v1/credentials"}, 200},
		{"credential delete", call{method: "DELETE", path: "/api/v1/credentials/x"}, 200},
		{"localhost host", call{method: "GET", path: "/api/v1/sandboxes", host: "localhost:7400"}, 200},
		{"same origin", call{method: "POST", path: "/api/v1/secrets/lock", origin: "http://127.0.0.1:7400"}, 200},
		{"rebinding host", call{method: "GET", path: "/api/v1/sandboxes", host: "evil.example:7400"}, 421},
		{"other port", call{method: "GET", path: "/api/v1/sandboxes", host: "127.0.0.1:7401"}, 421},
		{"rebinding host, page", call{method: "GET", path: "/", host: "evil.example:7400"}, 421},
		{"cross origin", call{method: "POST", path: "/api/v1/secrets/lock", origin: "https://evil.example"}, 403},
		{"no token", call{method: "GET", path: "/api/v1/sandboxes", auth: "none"}, 401},
		{"wrong token", call{method: "GET", path: "/api/v1/sandboxes", auth: "Bearer nope"}, 401},
		{"token without scheme", call{method: "GET", path: "/api/v1/sandboxes", auth: token}, 401},
		{"exec not relayed", call{method: "POST", path: "/api/v1/sandboxes/x/exec"}, 404},
		{"daemon restart", call{method: "POST", path: "/api/v1/daemon/restart"}, 200},
		{"share create", call{method: "POST", path: "/api/v1/shares"}, 200},
		{"share revoke", call{method: "DELETE", path: "/api/v1/shares/abc"}, 200},
		{"share token check not relayed", call{method: "POST", path: "/api/v1/shares/check"}, 404},
		{"secret init", call{method: "POST", path: "/api/v1/secrets/init"}, 200},
		{"method changes", call{method: "POST", path: "/api/v1/secrets/methods"}, 200},
		{"unknown route", call{method: "GET", path: "/api/v2/anything"}, 404},
		{"wrong method", call{method: "DELETE", path: "/api/v1/daemon"}, 404},
	} {
		before := len(got.all())
		rec := do(h, tc.c)
		if rec.Code != tc.status {
			t.Errorf("%s: %s %s = %d, want %d (%s)", tc.name, tc.c.method, tc.c.path, rec.Code, tc.status, rec.Body)
		}
		if relayed := len(got.all()) > before; relayed != (tc.status == 200) {
			t.Errorf("%s: relayed to the daemon = %v", tc.name, relayed)
		}
		if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: security headers missing: %v", tc.name, rec.Header())
		}
	}
}

func TestRelay(t *testing.T) {
	socket, got := fakeDaemon(t)
	h := newHandler(socket, token, 7400, testAssets)

	rec := do(h, call{method: "GET", path: "/api/v1/sandboxes/my-box/logs/console?lines=5", origin: "http://127.0.0.1:7400"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("relay: %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("API responses must not be cached: %q", rec.Header().Get("Cache-Control"))
	}
	r := got.all()[0]
	if r.URL.Path != "/v1/sandboxes/my-box/logs/console" || r.URL.RawQuery != "lines=5" {
		t.Errorf("daemon got %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	for _, hdr := range []string{"Authorization", "Cookie", "Origin", "Referer", "X-Forwarded-For"} {
		if v := r.Header.Get(hdr); v != "" {
			t.Errorf("daemon received %s: %q", hdr, v)
		}
	}

	// Encoded characters reach the daemon still encoded, so it sees the
	// same name the browser sent (and rejects it).
	do(h, call{method: "DELETE", path: "/api/v1/sandboxes/..%2Fvictim"})
	if r := got.all()[1]; r.URL.EscapedPath() != "/v1/sandboxes/..%2Fvictim" {
		t.Errorf("daemon got escaped path %q", r.URL.EscapedPath())
	}
}

func TestOlderDaemon(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bhw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux() // knows no routes: plain-text 404s
	mux.HandleFunc("GET /v1/sandboxes/{name}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"sandbox \"x\": not found"}`))
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	h := newHandler(socket, token, 7400, testAssets)

	rec := do(h, call{method: "GET", path: "/api/v1/images"})
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "older than bulkhead-web") {
		t.Errorf("route the daemon lacks: %d %s", rec.Code, rec.Body)
	}
	// A real "not found" from the daemon passes through unchanged.
	rec = do(h, call{method: "GET", path: "/api/v1/sandboxes/x"})
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `sandbox \"x\": not found`) {
		t.Errorf("daemon not-found error: %d %s", rec.Code, rec.Body)
	}
}

func TestDaemonDown(t *testing.T) {
	h := newHandler(filepath.Join(t.TempDir(), "none.sock"), token, 7400, testAssets)
	rec := do(h, call{method: "GET", path: "/api/v1/daemon"})
	var e struct{ Error string }
	if rec.Code != http.StatusBadGateway || json.Unmarshal(rec.Body.Bytes(), &e) != nil || !strings.Contains(e.Error, "daemon start") {
		t.Errorf("daemon down: %d %s", rec.Code, rec.Body)
	}
}

func TestStatic(t *testing.T) {
	h := newHandler("/nonexistent", token, 7400, testAssets)
	for _, tc := range []struct {
		path, want, cache string
	}{
		{"/", "<title>Bulkhead", "no-cache"},
		{"/sandboxes/foo", "<title>Bulkhead", "no-cache"}, // app route
		{"/assets/app-1.js", "console.log", "immutable"},
	} {
		rec := do(h, call{method: "GET", path: tc.path, auth: "none"})
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("GET %s = %d %q", tc.path, rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Header().Get("Cache-Control"), tc.cache) {
			t.Errorf("GET %s Cache-Control = %q, want %s", tc.path, rec.Header().Get("Cache-Control"), tc.cache)
		}
	}
	if rec := do(h, call{method: "POST", path: "/", auth: "none"}); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST / = %d", rec.Code)
	}

	unbuilt := newHandler("/nonexistent", token, 7400, fstest.MapFS{".gitkeep": {}})
	if rec := do(unbuilt, call{method: "GET", path: "/", auth: "none"}); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "make web") {
		t.Errorf("without a UI build: %d %q", rec.Code, rec.Body)
	}
}

func TestWebConfig(t *testing.T) {
	h := newHandler("/nonexistent", token, 7400, testAssets, "https://mac.tailnet.ts.net", "http://127.0.0.1:7401")
	rec := do(h, call{method: "GET", path: "/api/web/config"})
	var cfg WebConfig
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &cfg) != nil || len(cfg.ShareURLs) != 2 || cfg.ShareURLs[0] != "https://mac.tailnet.ts.net" {
		t.Errorf("config: %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, call{method: "GET", path: "/api/web/config", auth: "none"}); rec.Code != 401 {
		t.Errorf("config without token: %d", rec.Code)
	}
	empty := newHandler("/nonexistent", token, 7400, testAssets)
	if rec := do(empty, call{method: "GET", path: "/api/web/config"}); !strings.Contains(rec.Body.String(), `"shareURLs":[]`) {
		t.Errorf("no share listener: %s", rec.Body)
	}
}

func TestRecoveryKeyEndpoint(t *testing.T) {
	h := newHandler("/nonexistent", token, 7400, testAssets)
	seen := map[string]bool{}
	for range 3 {
		rec := do(h, call{method: "POST", path: "/api/secrets/recovery-key"})
		var got struct{ RecoveryKey string }
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		if !regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){8}$`).MatchString(got.RecoveryKey) {
			t.Errorf("not a recovery key: %q", got.RecoveryKey)
		}
		if seen[got.RecoveryKey] {
			t.Error("recovery keys must be fresh each time")
		}
		seen[got.RecoveryKey] = true
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Error("must not be cached")
		}
	}
	if rec := do(h, call{method: "POST", path: "/api/secrets/recovery-key", auth: "none"}); rec.Code != 401 {
		t.Errorf("without the token: %d", rec.Code)
	}
}

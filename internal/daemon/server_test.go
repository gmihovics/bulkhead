package daemon

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gmihovics/bulkhead/internal/egresslog"
	"github.com/gmihovics/bulkhead/internal/store"
)

func TestLogEndpoints(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{store: st, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := st.SaveSandbox(store.Sandbox{Name: "sb"}); err != nil {
		t.Fatal(err)
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(st.DaemonLog(), "one\ntwo\nthree\n")
	write(st.SupervisorLog("sb"), "s1\ns2\n")
	write(st.ProxyLogPath("sb"), `{"time":"2026-12-16T10:00:00Z","msg":"egress","host":"a.example","mode":"tunnel"}
not json
{"time":"2026-12-16T10:00:01Z","msg":"egress denied","host":"b.example","reason":"not allowed"}
`)
	h := d.Handler()
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}

	for _, tc := range []struct {
		path   string
		status int
		body   string
	}{
		{"/v1/daemon/logs?lines=2", 200, "two\nthree\n"},
		{"/v1/daemon/logs", 200, "one\ntwo\nthree\n"},
		{"/v1/daemon/logs?lines=0", 400, ""},
		{"/v1/daemon/logs?lines=x", 400, ""},
		{"/v1/sandboxes/sb/logs/supervisor?lines=1", 200, "s2\n"},
		{"/v1/sandboxes/sb/logs/console", 200, ""}, // not written yet
		{"/v1/sandboxes/sb/logs/proxy", 400, ""},   // proxy decisions come from /egress
		{"/v1/sandboxes/sb/logs/..%2f..%2fconfig.json", 400, ""},
		{"/v1/sandboxes/nope/logs/supervisor", 404, ""},
	} {
		rec := get(tc.path)
		if rec.Code != tc.status {
			t.Errorf("GET %s = %d, want %d (%s)", tc.path, rec.Code, tc.status, rec.Body)
			continue
		}
		if tc.status == 200 {
			if rec.Body.String() != tc.body {
				t.Errorf("GET %s body = %q, want %q", tc.path, rec.Body, tc.body)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
				t.Errorf("GET %s Content-Type = %q", tc.path, ct)
			}
		}
	}

	rec := get("/v1/sandboxes/sb/egress?lines=2")
	var entries []egresslog.Entry
	if err := json.Unmarshal(rec.Body.Bytes(), &entries); err != nil {
		t.Fatalf("egress: %v (%s)", err, rec.Body)
	}
	if len(entries) != 1 || entries[0].Host != "b.example" || entries[0].Decision != egresslog.Denied {
		t.Errorf("egress?lines=2 = %+v, want only the denial in the last two lines", entries)
	}

	rec = get("/v1/images")
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("images with none = %d %s", rec.Code, rec.Body)
	}
}

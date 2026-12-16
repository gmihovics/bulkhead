package daemon

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gmihovics/bulkhead/internal/store"
)

// Names in URLs are decoded (%2F becomes /), so the store must reject
// names that are not plain sandbox or image names before building paths.
func TestPathTraversalInNames(t *testing.T) {
	root := t.TempDir()
	st, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{store: st, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	// A directory outside sandboxes/ that looks like a sandbox.
	victim := filepath.Join(root, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victim, "sandbox.json"), []byte(`{"name":"victim"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := d.Handler()
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodDelete, "/v1/sandboxes/..%2Fvictim?force=true", nil),
		httptest.NewRequest(http.MethodGet, "/v1/sandboxes/..%2Fvictim", nil),
		httptest.NewRequest(http.MethodGet, "/v1/sandboxes/..%2Fvictim/policy", nil),
		httptest.NewRequest(http.MethodGet, "/v1/sandboxes/..%2Fvictim/logs/supervisor", nil),
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s = %d, want 400 (%s)", req.Method, req.URL, rec.Code, rec.Body)
		}
	}
	if _, err := os.Stat(filepath.Join(victim, "sandbox.json")); err != nil {
		t.Fatalf("a directory outside sandboxes/ was removed: %v", err)
	}
}

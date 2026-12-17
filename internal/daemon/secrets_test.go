package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/secrets"
	"github.com/gmihovics/bulkhead/internal/store"
)

// A running sandbox that cannot take new values (here, a supervisor from an
// older build without PUT /secrets) must not turn a successful unlock or
// secret change into an error: the change is saved, and the sandbox is
// reported as a warning that says how to apply it.
func TestSecretChangesSurviveOutdatedSupervisor(t *testing.T) {
	// Unix socket paths are limited to ~104 bytes on macOS; t.TempDir is long.
	root, err := os.MkdirTemp("/tmp", "bh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	st, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := secrets.Open(st.SecretsPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	d := &Daemon{secrets: ss, store: st, log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	cfg := `{"credentials":[{"name":"tok","host":"example.com","header":"Authorization","secret":"tok"}]}`
	if err := os.WriteFile(filepath.Join(root, "config.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSandbox(store.Sandbox{Name: "old", Credentials: []string{"tok"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSandbox(store.Sandbox{Name: "stopped"}); err != nil {
		t.Fatal(err)
	}
	// "old" answers like a supervisor from an older bulkhead: status
	// without a protocol version, and no route the update could use.
	l, err := net.Listen("unix", st.SupervisorSocket("old"))
	if err != nil {
		t.Fatal(err)
	}
	var pushes atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"state":"running","pid":1}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/secrets" {
			pushes.Add(1)
		}
		http.NotFound(w, r)
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	keyFile := filepath.Join(root, "key")
	if err := secrets.CreateKeyFile(keyFile); err != nil {
		t.Fatal(err)
	}
	if err := d.InitSecrets(api.UnlockMethod{KeyFile: keyFile}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	check := func(op string, res api.SecretsResult, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s failed because of a sandbox: %v", op, err)
		}
		if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "sandbox old") ||
			!strings.Contains(res.Warnings[0], "bulkhead stop old && bulkhead start old") {
			t.Errorf("%s warnings = %q, want one restart hint for sandbox old (stopped sandboxes are not warnings)", op, res.Warnings)
		}
	}
	d.LockSecrets()
	res, err := d.UnlockSecrets(ctx, api.UnlockMethod{KeyFile: keyFile})
	check("unlock", res, err)
	if ss.Locked() {
		t.Error("the store must be unlocked")
	}

	res, err = d.SetSecret(ctx, "tok", []byte("v"), nil)
	check("set", res, err)
	res, err = d.DeleteSecret(ctx, "tok")
	check("delete", res, err)

	if n := pushes.Load(); n != 0 {
		t.Errorf("sent %d updates to a supervisor that cannot decode them", n)
	}
	sbs, err := d.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, sb := range sbs {
		if sb.Name == "old" && (sb.Supervisor == nil || !sb.Supervisor.Outdated) {
			t.Errorf("old sandbox should be listed as outdated: %+v", sb.Supervisor)
		}
	}

	// Only sandboxes using the secret are pushed to.
	if res, err := d.SetSecret(ctx, "unused", []byte("v"), []string{"other.example"}); err != nil || len(res.Warnings) != 0 {
		t.Errorf("set unused secret: %v %q", err, res.Warnings)
	}
}

package daemon

import (
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/store"
)

func TestImports(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{store: st, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	in := api.ImportedShare{Base: "https://mac.tailnet.ts.net", Token: "tok-1", Sandbox: "box", Label: "pair", ExpiresAt: time.Now().Add(time.Hour)}
	got, err := d.AddImport(in)
	if err != nil || got.ID == "" || got.Token != "" {
		t.Fatalf("AddImport = %+v, %v (the token must not come back)", got, err)
	}
	// Importing the same link again updates the entry.
	again, _ := d.AddImport(in)
	if again.ID != got.ID {
		t.Errorf("re-import made a new entry: %s vs %s", again.ID, got.ID)
	}
	list, _ := d.Imports()
	if len(list) != 1 || list[0].Token != "" {
		t.Fatalf("Imports = %+v", list)
	}
	full, err := d.Import(got.ID)
	if err != nil || full.Token != "tok-1" {
		t.Errorf("Import = %+v, %v", full, err)
	}
	if fi, _ := os.Stat(d.importsPath()); fi.Mode().Perm() != 0o600 {
		t.Errorf("imports.json mode %o", fi.Mode().Perm())
	}

	for _, bad := range []api.ImportedShare{
		{Base: "ftp://h", Token: "t", Sandbox: "b", ExpiresAt: in.ExpiresAt},
		{Base: "https://h/s/", Token: "t", Sandbox: "b", ExpiresAt: in.ExpiresAt},
		{Base: "https://user@h", Token: "t", Sandbox: "b", ExpiresAt: in.ExpiresAt},
		{Base: "https://h", Sandbox: "b", ExpiresAt: in.ExpiresAt},
		{Base: "https://h", Token: "t", ExpiresAt: in.ExpiresAt},
		{Base: "https://h", Token: "t", Sandbox: "b", ExpiresAt: time.Now().Add(-time.Minute)},
	} {
		if _, err := d.AddImport(bad); err == nil {
			t.Errorf("AddImport(%+v) must fail", bad)
		}
	}

	// Revoked: kept, disabled; a fresh import of the link clears it.
	if err := d.UpdateImport(got.ID, api.ImportedShareUpdate{Revoked: true}); err != nil {
		t.Fatal(err)
	}
	if list, _ := d.Imports(); !list[0].Revoked {
		t.Error("revoked flag not kept")
	}
	// Expired entries disappear.
	short := in
	short.Token, short.ExpiresAt = "tok-2", time.Now().Add(20*time.Millisecond)
	d.AddImport(short)
	time.Sleep(30 * time.Millisecond)
	if list, _ := d.Imports(); len(list) != 1 {
		t.Errorf("expired import still listed: %+v", list)
	}
	if err := d.RemoveImport(got.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveImport(got.ID); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("remove twice: %v", err)
	}
}

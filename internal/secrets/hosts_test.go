package secrets

import (
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

var testHosts = []string{"api.example.com"}

func TestHostsAreCanonicalAndRequired(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "secrets.db"))
	if err := s.Init(newKeyFile(t)); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("k", []byte("v"), nil); !errors.Is(err, ErrNoHosts) {
		t.Errorf("Set without hosts: %v", err)
	}
	for _, bad := range []string{"a.com,b.com", "a com", "", "x\x00y"} {
		if err := s.Set("k", []byte("v"), []string{bad}); err == nil {
			t.Errorf("Set with host %q must fail", bad)
		}
	}
	if err := s.Set("k", []byte("v"), []string{"B.example.com", "a.example.com", "b.example.com"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("k")
	if err != nil || !slices.Equal(got.Hosts, []string{"a.example.com", "b.example.com"}) {
		t.Errorf("Get = %v, %v", got.Hosts, err)
	}
	list, _ := s.List()
	if len(list) != 1 || !slices.Equal(list[0].Hosts, got.Hosts) {
		t.Errorf("List = %+v", list)
	}
}

// The hosts are authenticated with the value: editing them in the database
// must not redirect the secret.
func TestHostsCannotBeEditedInTheDatabase(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "secrets.db"))
	if err := s.Init(newKeyFile(t)); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("k", []byte("v"), testHosts); err != nil {
		t.Fatal(err)
	}
	for _, hosts := range []any{`["attacker.example"]`, `["api.example.com","attacker.example"]`, nil} {
		if _, err := s.db.Exec(`UPDATE secrets SET hosts = ? WHERE name = 'k'`, hosts); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Get("k"); err == nil {
			t.Errorf("hosts edited to %v: Get returned %q for %v; it must fail", hosts, got.Value, got.Hosts)
		}
	}
}

// Stores from before hosts existed: opening adds the column, old secrets
// decrypt with no hosts, and Bind gives them hosts exactly once.
func TestUpgradeAndBind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	kf := newKeyFile(t)
	s := openStore(t, path)
	if err := s.Init(kf); err != nil {
		t.Fatal(err)
	}
	// Write a secret the way the previous version did.
	dek, _ := s.key()
	nonce, ct, err := seal(dek, []byte("old"), []byte("bulkhead secret legacy"))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// The old schema had no hosts column.
	for _, q := range []string{
		`ALTER TABLE secrets DROP COLUMN hosts`,
		`INSERT INTO secrets (name, nonce, ciphertext, created_at, updated_at) VALUES ('legacy', ?, ?, 1, ?)`,
	} {
		args := []any{}
		if q[0] == 'I' {
			args = []any{nonce, ct, time.Now().UnixNano()}
		}
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s = openStore(t, path)
	if err := s.Unlock(kf); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("legacy")
	if err != nil || string(got.Value) != "old" || got.Hosts != nil {
		t.Fatalf("legacy secret: %q %v %v", got.Value, got.Hosts, err)
	}
	before, _ := s.List()
	if err := s.Bind("legacy", []string{"api.example.com"}); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get("legacy")
	if err != nil || string(got.Value) != "old" || !slices.Equal(got.Hosts, []string{"api.example.com"}) {
		t.Fatalf("after Bind: %q %v %v", got.Value, got.Hosts, err)
	}
	if after, _ := s.List(); !after[0].UpdatedAt.Equal(before[0].UpdatedAt) {
		t.Error("Bind must not look like a value update")
	}
	if err := s.Bind("legacy", []string{"attacker.example"}); !errors.Is(err, ErrBound) {
		t.Errorf("second Bind: %v; hosts must change only with the value", err)
	}
}

func TestRemoveHosts(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "secrets.db"))
	if err := s.Init(newKeyFile(t)); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("k", []byte("v"), []string{"a.example", "b.example", "c.example"}); err != nil {
		t.Fatal(err)
	}
	before, _ := s.List()
	left, err := s.RemoveHosts("k", []string{"B.example", "c.example"})
	if err != nil || !slices.Equal(left, []string{"a.example"}) {
		t.Fatalf("RemoveHosts = %v, %v", left, err)
	}
	got, err := s.Get("k")
	if err != nil || string(got.Value) != "v" || !slices.Equal(got.Hosts, []string{"a.example"}) {
		t.Fatalf("after removing: %q %v %v", got.Value, got.Hosts, err)
	}
	if after, _ := s.List(); !after[0].UpdatedAt.Equal(before[0].UpdatedAt) {
		t.Error("removing hosts must not look like a value update")
	}
	if _, err := s.RemoveHosts("k", []string{"a.example"}); !errors.Is(err, ErrNoHosts) {
		t.Errorf("removing the last host: %v", err)
	}
	if _, err := s.RemoveHosts("k", []string{"z.example"}); !errors.Is(err, ErrNoSuchHost) {
		t.Errorf("removing a host it does not have: %v", err)
	}
	if _, err := s.RemoveHosts("missing", []string{"a.example"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing secret: %v", err)
	}
	s.Lock()
	if _, err := s.RemoveHosts("k", []string{"a.example"}); !errors.Is(err, ErrLocked) {
		t.Errorf("locked: %v", err)
	}
}

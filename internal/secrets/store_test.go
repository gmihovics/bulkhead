package secrets

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newKeyFile(t *testing.T) KeyFile {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	if err := CreateKeyFile(path); err != nil {
		t.Fatal(err)
	}
	return KeyFile{Path: path}
}

func openStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestRoundTripAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	kf := newKeyFile(t)

	s := openStore(t, path)
	if ok, _ := s.Initialized(); ok {
		t.Fatal("new store reports initialized")
	}
	if err := s.Set("x", []byte("v"), testHosts); !errors.Is(err, ErrLocked) {
		t.Fatalf("set before init = %v, want ErrLocked", err)
	}
	if err := s.Init(kf); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("opencode-go", []byte("oc_sk_real"), testHosts); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Reopened, the store is locked until a key source unlocks it.
	s = openStore(t, path)
	if !s.Locked() {
		t.Fatal("reopened store should start locked")
	}
	if _, err := s.Get("opencode-go"); !errors.Is(err, ErrLocked) {
		t.Fatalf("get while locked = %v", err)
	}
	if list, _ := s.List(); len(list) != 1 || list[0].Name != "opencode-go" {
		t.Errorf("names should be listable while locked: %+v", list)
	}
	if err := s.Unlock(kf); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get("opencode-go"); err != nil || string(v.Value) != "oc_sk_real" {
		t.Fatalf("get = %q, %v", v, err)
	}
	if err := s.Set("opencode-go", []byte("rotated"), testHosts); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Get("opencode-go"); string(v.Value) != "rotated" {
		t.Errorf("after update = %q", v)
	}
	if err := s.Delete("opencode-go"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("opencode-go"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete = %v", err)
	}
}

func TestDatabaseHoldsNoPlaintext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	s := openStore(t, path)
	if err := s.Init(newKeyFile(t)); err != nil {
		t.Fatal(err)
	}
	marker := []byte("PLAINTEXT-MARKER-1f9c2e")
	if err := s.Set("k", marker, testHosts); err != nil {
		t.Fatal(err)
	}
	s.Close()
	for _, f := range []string{path, path + "-wal"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if bytes.Contains(b, marker) {
			t.Fatalf("%s contains the plaintext secret", filepath.Base(f))
		}
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("database mode = %o, want 600", st.Mode().Perm())
	}
}

func TestWrongKeysAreRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	s := openStore(t, path)
	if err := s.Init(newKeyFile(t), Passphrase{Value: []byte("correct horse battery")}); err != nil {
		t.Fatal(err)
	}
	s.Lock()

	if err := s.Unlock(newKeyFile(t)); !errors.Is(err, ErrWrongKey) {
		t.Errorf("another key file: %v, want ErrWrongKey", err)
	}
	if err := s.Unlock(Passphrase{Value: []byte("wrong horse battery")}); !errors.Is(err, ErrWrongKey) {
		t.Errorf("wrong passphrase: %v, want ErrWrongKey", err)
	}
	if err := s.Unlock(Passphrase{Value: []byte("correct horse battery")}); err != nil {
		t.Errorf("right passphrase: %v", err)
	}
}

func TestCiphertextIsBoundToItsName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	s := openStore(t, path)
	if err := s.Init(newKeyFile(t)); err != nil {
		t.Fatal(err)
	}
	s.Set("a", []byte("secret-a"), testHosts)
	s.Set("b", []byte("secret-b"), testHosts)
	// Someone with write access to the file swaps the two rows' contents.
	if _, err := s.db.Exec(`UPDATE secrets SET ciphertext = (SELECT ciphertext FROM secrets WHERE name='a'),
		nonce = (SELECT nonce FROM secrets WHERE name='a') WHERE name='b'`); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get("b"); err == nil {
		t.Fatalf("swapped ciphertext decrypted as %q; it must fail", v.Value)
	}
}

func TestMethods(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	s := openStore(t, path)
	kf := newKeyFile(t)
	if err := s.Init(kf); err != nil {
		t.Fatal(err)
	}
	if err := s.Init(kf); !errors.Is(err, ErrInitialized) {
		t.Errorf("second init = %v", err)
	}
	s.Set("k", []byte("v"), testHosts)

	pass := Passphrase{Value: []byte("a backup passphrase")}
	if err := s.AddMethod(pass); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.Methods(); strings.Join(m, ",") != "keyfile,passphrase" {
		t.Errorf("methods = %v", m)
	}
	// The backup unlocks the same data.
	s.Lock()
	if err := s.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Get("k"); string(v.Value) != "v" {
		t.Errorf("via backup = %q", v)
	}
	if err := s.RemoveMethod("keyfile"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMethod("passphrase"); err == nil {
		t.Error("removing the last unlock method must be refused")
	}
	s.Lock()
	if err := s.Unlock(kf); err == nil || errors.Is(err, ErrWrongKey) {
		t.Errorf("removed method should report it is not configured, got %v", err)
	}
}

func TestKeyFileAndPassphraseRules(t *testing.T) {
	dir := t.TempDir()
	short := filepath.Join(dir, "short")
	os.WriteFile(short, []byte("too short"), 0o600)
	if _, _, err := (KeyFile{Path: short}).NewKey(); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Errorf("short key file: %v", err)
	}
	loose := filepath.Join(dir, "loose")
	os.WriteFile(loose, bytes.Repeat([]byte("k"), 64), 0o644)
	if _, _, err := (KeyFile{Path: loose}).NewKey(); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("world-readable key file: %v", err)
	}
	if err := CreateKeyFile(short); err == nil {
		t.Error("CreateKeyFile must not overwrite an existing file")
	}
	if _, _, err := (Passphrase{Value: []byte("short")}).NewKey(); err == nil {
		t.Error("short passphrase accepted")
	}
	if err := ValidName("Bad Name"); err == nil {
		t.Error("invalid secret name accepted")
	}
}

// Touches the real login keychain, so it is opt-in.
func TestKeychainRoundTrip(t *testing.T) {
	if os.Getenv("BULKHEAD_TEST_KEYCHAIN") == "" {
		t.Skip("set BULKHEAD_TEST_KEYCHAIN=1 to test against the real keychain")
	}
	if !KeychainSupported() {
		t.Skip("no keychain on this platform")
	}
	path := filepath.Join(t.TempDir(), "secrets.db")
	s := openStore(t, path)
	if err := s.Init(Keychain{}, newKeyFile(t)); err != nil {
		t.Fatal(err)
	}
	s.Set("k", []byte("from keychain"), testHosts)
	s.Lock()
	if err := s.Unlock(Keychain{}); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Get("k"); string(v.Value) != "from keychain" {
		t.Errorf("got %q", v)
	}
	// Removing the method deletes the keychain item.
	params, _ := s.params("keychain")
	if err := s.RemoveMethod("keychain"); err != nil {
		t.Fatal(err)
	}
	var p keychainParams
	unmarshalParams(params, &p)
	if _, err := keychainGet(keychainService, p.Account); !errors.Is(err, errKeychainItemNotFound) {
		t.Errorf("keychain item should be gone, got %v", err)
	}
}

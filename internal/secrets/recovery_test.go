package secrets

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRecoveryKeyFormat(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		k, err := GenerateRecoveryKey()
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){8}$`).MatchString(k) {
			t.Fatalf("unexpected format %q", k)
		}
		if seen[k] {
			t.Fatal("duplicate recovery key")
		}
		seen[k] = true
		if _, err := parseRecoveryKey(k); err != nil {
			t.Fatalf("own key %q rejected: %v", k, err)
		}
	}
}

func TestRecoveryKeyParsingIsForgivingButCatchesTypos(t *testing.T) {
	k, _ := GenerateRecoveryKey()
	want, _ := parseRecoveryKey(k)

	// Lowercase, spaces instead of dashes, a trailing newline from a paste.
	loose := strings.ToLower(strings.ReplaceAll(k, "-", " ")) + "\n"
	if got, err := parseRecoveryKey(loose); err != nil || string(got) != string(want) {
		t.Errorf("loosely typed key: %v", err)
	}

	// One wrong character is a checksum error, not a silent wrong key.
	typo := []byte(k)
	if typo[0] == 'A' {
		typo[0] = 'B'
	} else {
		typo[0] = 'A'
	}
	if _, err := parseRecoveryKey(string(typo)); !errors.Is(err, ErrRecoveryKeyChecksum) {
		t.Errorf("typo: %v, want ErrRecoveryKeyChecksum", err)
	}
	for _, bad := range []string{"", "not a key", k[:20], k + "-ABCD"} {
		if _, err := parseRecoveryKey(bad); !errors.Is(err, ErrRecoveryKeyMalformed) {
			t.Errorf("parse(%q) = %v, want ErrRecoveryKeyMalformed", bad, err)
		}
	}
}

// The scenario it exists for: the everyday method is gone (a new machine,
// a reset keychain, a lost key file); the recovery key still opens the
// store, and a new everyday method can be added.
func TestRecoveryKeyRestoresAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	kf := newKeyFile(t)
	rk, _ := GenerateRecoveryKey()

	s := openStore(t, path)
	if err := s.Init(kf, RecoveryKey{Value: rk}); err != nil {
		t.Fatal(err)
	}
	s.Set("api", []byte("value"), testHosts)
	s.Close()

	// "New machine": the old key file is gone.
	s = openStore(t, path)
	if err := s.Unlock(newKeyFile(t)); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("a different key file must not unlock: %v", err)
	}
	other, _ := GenerateRecoveryKey()
	if err := s.Unlock(RecoveryKey{Value: other}); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("another recovery key must not unlock: %v", err)
	}
	if err := s.Unlock(RecoveryKey{Value: strings.ToLower(rk)}); err != nil {
		t.Fatalf("recovery key: %v", err)
	}
	if v, _ := s.Get("api"); string(v.Value) != "value" {
		t.Errorf("after recovery = %q", v)
	}
	// Re-establish an everyday method on the new machine.
	newKF := newKeyFile(t)
	if err := s.AddMethod(newKF); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if err := s.Unlock(newKF); err != nil {
		t.Errorf("new key file after recovery: %v", err)
	}
}

// Verify proves possession of a key without unlocking a locked store.
func TestVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	rk, _ := GenerateRecoveryKey()
	s := openStore(t, path)
	if err := s.Init(newKeyFile(t), RecoveryKey{Value: rk}); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if err := s.Verify(RecoveryKey{Value: rk}); err != nil {
		t.Fatalf("right recovery key: %v", err)
	}
	if !s.Locked() {
		t.Error("Verify must not unlock the store")
	}
	other, _ := GenerateRecoveryKey()
	if err := s.Verify(RecoveryKey{Value: other}); !errors.Is(err, ErrWrongKey) {
		t.Errorf("wrong recovery key: %v", err)
	}
	if ok, _ := s.HasMethod("recovery-key"); !ok {
		t.Error("HasMethod(recovery-key) = false")
	}
	if ok, _ := s.HasMethod("passphrase"); ok {
		t.Error("HasMethod(passphrase) = true")
	}
}

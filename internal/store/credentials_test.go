package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateCredentials(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Root, "config.json")
	orig := `{"defaultAllow":["registry.npmjs.org"],"futureSetting":{"x":1},` +
		`"credentials":[{"name":"a","host":"a.example","header":"Authorization","secret":"a"}]}`
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	add := CredentialRule{Name: "b", Host: "B.Example", Header: "x-api-key", Secret: "b", GuestEnv: map[string]string{"B_KEY": "placeholder"}}
	if err := s.UpdateCredentials(func(rs []CredentialRule) ([]CredentialRule, error) {
		return append(rs, add), nil
	}); err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw["futureSetting"]) == "" || !strings.Contains(string(raw["defaultAllow"]), "registry.npmjs.org") {
		t.Errorf("other fields must survive:\n%s", b)
	}
	cfg, err := s.LoadConfig()
	if err != nil || len(cfg.Credentials) != 2 || cfg.Credentials[1].Host != "b.example" {
		t.Fatalf("after add: %+v %v", cfg.Credentials, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", st.Mode().Perm())
	}

	// A result that would not load is refused and the file is unchanged.
	before, _ := os.ReadFile(path)
	for _, bad := range []CredentialRule{
		{Name: "c", Host: "*.example.com", Header: "x", Secret: "c"},
		{Name: "c", Host: "c.example", Header: "Host", Secret: "c"},
		{Name: "c", Host: "c.example", Header: "Transfer-Encoding", Secret: "c"},
		{Name: "c", Host: "c.example", Header: "bad header", Secret: "c"},
		{Name: "c", Host: "c.example", Header: "x", Secret: "c", GuestEnv: map[string]string{"1BAD": "x"}},
		{Name: "a", Host: "c.example", Header: "x", Secret: "c"}, // duplicate
	} {
		err := s.UpdateCredentials(func(rs []CredentialRule) ([]CredentialRule, error) { return append(rs, bad), nil })
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%+v: err = %v, want ErrInvalidConfig", bad, err)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("a refused update changed config.json")
	}

	// Removing the last credential drops the key, keeps the rest.
	if err := s.UpdateCredentials(func([]CredentialRule) ([]CredentialRule, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	if strings.Contains(string(b), "credentials") || !strings.Contains(string(b), "futureSetting") {
		t.Errorf("after removing all:\n%s", b)
	}
}

package daemon

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/secrets"
	"github.com/gmihovics/bulkhead/internal/store"
)

func bindingDaemon(t *testing.T, cfg string) (*Daemon, string) {
	t.Helper()
	root := t.TempDir()
	st, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	writeConfig(t, root, cfg)
	ss, err := secrets.Open(st.SecretsPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	keyFile := filepath.Join(root, "key")
	if err := secrets.CreateKeyFile(keyFile); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{secrets: ss, store: st, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := d.InitSecrets(api.UnlockMethod{KeyFile: keyFile}); err != nil {
		t.Fatal(err)
	}
	return d, keyFile
}

func writeConfig(t *testing.T, root, cfg string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, "config.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func credential(t *testing.T, d *Daemon, name string) api.CredentialInfo {
	t.Helper()
	list, err := d.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no credential %s", name)
	return api.CredentialInfo{}
}

const oneCredential = `{"credentials":[{"name":"oc","host":"opencode.ai","header":"Authorization","secret":"oc","format":"Bearer %s"}]}`

// A credential redirected to another host, through config.json or later
// the API, must not get the secret.
func TestSecretOnlyGoesToItsHosts(t *testing.T) {
	d, _ := bindingDaemon(t, oneCredential)
	ctx := context.Background()
	res, err := d.SetSecret(ctx, "oc", []byte("sk-1"), nil)
	if err != nil || !slices.Equal(res.Hosts, []string{"opencode.ai"}) {
		t.Fatalf("a new secret takes the hosts of the credentials naming it: %v %v", res.Hosts, err)
	}
	if c := credential(t, d, "oc"); !c.Available {
		t.Fatalf("credential on its own host: %+v", c)
	}

	writeConfig(t, d.store.Root, strings.Replace(oneCredential, "opencode.ai", "attacker.example", 1))
	c := credential(t, d, "oc")
	if c.Available || !strings.Contains(c.Problem, "may only be sent to opencode.ai") {
		t.Errorf("redirected credential: %+v", c)
	}
	rule, _ := mustConfig(t, d).Credential("oc")
	if v, err := d.resolve(rule); err == nil {
		t.Fatalf("resolved %q for attacker.example", v)
	}

	// Setting the value again keeps its hosts, unless new ones are given:
	// knowing the value, the caller may choose.
	if res, _ := d.SetSecret(ctx, "oc", []byte("sk-2"), nil); !slices.Equal(res.Hosts, []string{"opencode.ai"}) {
		t.Errorf("re-set kept hosts = %v", res.Hosts)
	}
	if credential(t, d, "oc").Available {
		t.Error("re-setting without hosts must not follow the config")
	}
	if _, err := d.SetSecret(ctx, "oc", []byte("sk-2"), []string{"opencode.ai", "Attacker.Example"}); err != nil {
		t.Fatal(err)
	}
	if c := credential(t, d, "oc"); !c.Available {
		t.Errorf("after allowing the host with the value: %+v", c)
	}
	if _, err := d.SetSecret(ctx, "oc", []byte("x"), []string{"*.example.com"}); err == nil {
		t.Error("wildcard hosts must be refused")
	}
	if _, err := d.SetSecret(ctx, "lonely", []byte("x"), nil); err == nil || !strings.Contains(err.Error(), "--host") {
		t.Errorf("a new secret nothing names needs hosts: %v", err)
	}
}

func mustConfig(t *testing.T, d *Daemon) store.Config {
	t.Helper()
	cfg, err := d.store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// Secrets from before hosts existed get the hosts of the credentials that
// use them at the upgrade; bound secrets and unused ones are left alone.
func TestLegacyBindings(t *testing.T) {
	cfg := store.Config{Credentials: []store.CredentialRule{
		{Name: "a", Host: "API.Example.com", Secret: "shared"},
		{Name: "b", Host: "other.example", Secret: "shared"},
		{Name: "c", Host: "c.example", Secret: "bound"},
		{Name: "d", Host: "d.example", ValueEnv: "D"},
	}}
	list := []secrets.Info{
		{Name: "shared"},
		{Name: "bound", Hosts: []string{"elsewhere.example"}},
		{Name: "orphan"},
	}
	got := legacyBindings(list, cfg)
	want := map[string][]string{"shared": {"api.example.com", "other.example"}}
	if len(got) != len(want) || !slices.Equal(got["shared"], want["shared"]) {
		t.Errorf("legacyBindings = %v, want %v", got, want)
	}
}

// Removing a host needs no value and makes credentials on it unavailable.
func TestRemoveSecretHosts(t *testing.T) {
	d, _ := bindingDaemon(t, oneCredential)
	ctx := context.Background()
	if _, err := d.SetSecret(ctx, "oc", []byte("sk"), []string{"opencode.ai", "backup.example"}); err != nil {
		t.Fatal(err)
	}
	res, err := d.RemoveSecretHosts(ctx, "oc", []string{"OpenCode.ai"})
	if err != nil || !slices.Equal(res.Hosts, []string{"backup.example"}) {
		t.Fatalf("remove: %v %v", res.Hosts, err)
	}
	if c := credential(t, d, "oc"); c.Available {
		t.Error("a credential on a removed host must become unavailable")
	}
	for _, tc := range []struct {
		hosts  []string
		status int
	}{
		{nil, 400},
		{[]string{"backup.example"}, 400}, // last host
		{[]string{"never.example"}, 400},
		{[]string{"*.example"}, 400},
	} {
		if _, err := d.RemoveSecretHosts(ctx, "oc", tc.hosts); statusFor(err) != tc.status {
			t.Errorf("remove %v: %v (status %d), want %d", tc.hosts, err, statusFor(err), tc.status)
		}
	}
	if _, err := d.RemoveSecretHosts(ctx, "nope", []string{"a.example"}); statusFor(err) != 404 {
		t.Errorf("missing secret: %v", err)
	}
}

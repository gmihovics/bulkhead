package creds

import (
	"slices"
	"testing"

	"github.com/gmihovics/bulkhead/internal/store"
)

var testCfg = store.Config{Credentials: []store.CredentialRule{
	{Name: "anthropic", Host: "api.anthropic.com", Header: "x-api-key", ValueEnv: "BULKHEAD_TEST_UNSET_A",
		GuestEnv: map[string]string{"ANTHROPIC_API_KEY": "placeholder", "A_SECOND": "x"}},
	{Name: "github", Host: "api.github.com", Header: "Authorization", ValueEnv: "BULKHEAD_TEST_SET_G", Format: "Bearer %s"},
}}

func TestGrantedAndGuestEnv(t *testing.T) {
	// "removed" was granted but later deleted from config.json: skipped.
	rules := Granted(testCfg, []string{"anthropic", "removed"})
	if len(rules) != 1 || rules[0].Name != "anthropic" {
		t.Fatalf("rules = %+v", rules)
	}
	if env := GuestEnv(rules); !slices.Equal(env, []string{"ANTHROPIC_API_KEY=placeholder", "A_SECOND=x"}) {
		t.Errorf("guest env = %v (must be deterministic)", env)
	}
	if env := GuestEnv(Granted(testCfg, nil)); len(env) != 0 {
		t.Errorf("no grants must mean no placeholders, got %v", env)
	}
}

func TestProxyCredentials(t *testing.T) {
	values := map[string]string{"github": HeaderValue(testCfg.Credentials[1], "token")}
	lookup := func(name string) (string, bool) { v, ok := values[name]; return v, ok }
	creds := ProxyCredentials(Granted(testCfg, []string{"github", "anthropic"}), lookup)
	if v, err := creds[0].Value(); err != nil || v != "Bearer token" {
		t.Errorf("github value = %q, %v", v, err)
	}
	if _, err := creds[1].Value(); err == nil {
		t.Error("a missing value must be an error, not an empty header")
	}
	// Values are looked up per request: a rotation applies immediately.
	values["github"] = "Bearer rotated"
	if v, _ := creds[0].Value(); v != "Bearer rotated" {
		t.Errorf("after rotation = %q", v)
	}
}

func TestSource(t *testing.T) {
	if got := Source(store.CredentialRule{Secret: "gh"}); got != "secret gh" {
		t.Errorf("secret source = %q", got)
	}
	if got := Source(store.CredentialRule{ValueEnv: "GH"}); got != "env $GH" {
		t.Errorf("env source = %q", got)
	}
}

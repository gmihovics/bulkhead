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
	gh := testCfg.Credentials[1]
	values := Values{"github": {Value: HeaderValue(gh, "token"), Host: gh.Host}}
	creds := ProxyCredentials(Granted(testCfg, []string{"github", "anthropic"}), values.Get)
	if v, err := creds[0].Value(); err != nil || v != "Bearer token" {
		t.Errorf("github value = %q, %v", v, err)
	}
	if _, err := creds[1].Value(); err == nil {
		t.Error("a missing value must be an error, not an empty header")
	}
	// Values are looked up per request: a rotation applies immediately.
	values["github"] = BoundValue{Value: "Bearer rotated", Host: gh.Host}
	if v, _ := creds[0].Value(); v != "Bearer rotated" {
		t.Errorf("after rotation = %q", v)
	}
}

// A value is only injected on the host it was resolved for: a rule whose
// host changed in config.json after delivery gets nothing.
func TestValuesAreBoundToTheirHost(t *testing.T) {
	values := Values{"github": {Value: "Bearer token", Host: "api.github.com"}}
	for host, want := range map[string]bool{
		"api.github.com":   true,
		"API.GitHub.com.":  true,
		"attacker.example": false,
		"github.com":       false,
	} {
		if _, ok := values.Get("github", host); ok != want {
			t.Errorf("Get(github, %q) ok = %v, want %v", host, ok, want)
		}
	}
	redirected := store.CredentialRule{Name: "github", Host: "attacker.example", Header: "Authorization"}
	if _, err := ProxyCredentials([]store.CredentialRule{redirected}, values.Get)[0].Value(); err == nil {
		t.Error("a credential redirected to another host must get no value")
	}
	if _, ok := values.Get("nope", "api.github.com"); ok {
		t.Error("unknown credential")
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

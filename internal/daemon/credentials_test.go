package daemon

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gmihovics/bulkhead/internal/proxy"
	"github.com/gmihovics/bulkhead/internal/store"
)

var testCfg = store.Config{Credentials: []store.CredentialRule{
	{Name: "anthropic", Host: "api.anthropic.com", Header: "x-api-key", ValueEnv: "BULKHEAD_TEST_UNSET_A",
		GuestEnv: map[string]string{"ANTHROPIC_API_KEY": "placeholder", "A_SECOND": "x"}},
	{Name: "github", Host: "api.github.com", Header: "Authorization", ValueEnv: "BULKHEAD_TEST_SET_G", Format: "Bearer %s"},
}}

// envResolvable treats a credential as available when its env var is set.
func envResolvable(r store.CredentialRule) error {
	if os.Getenv(r.ValueEnv) == "" {
		return errors.New("unset")
	}
	return nil
}

func TestGrantCredentials(t *testing.T) {
	t.Setenv("BULKHEAD_TEST_SET_G", "token")
	sb := store.Sandbox{Name: "s", Policy: proxy.Policy{Allow: []string{"*.github.com"}}}

	res, err := grantCredentials(&sb, testCfg, []string{"anthropic", "github", "anthropic"}, envResolvable)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sb.Credentials, []string{"anthropic", "github"}) {
		t.Errorf("granted = %v (duplicates must collapse)", sb.Credentials)
	}
	// api.github.com is already covered by the wildcard; only anthropic is added.
	if !slices.Equal(res.AddedHosts, []string{"api.anthropic.com"}) || !slices.Contains(sb.Policy.Allow, "api.anthropic.com") {
		t.Errorf("added hosts = %v, allow = %v", res.AddedHosts, sb.Policy.Allow)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "BULKHEAD_TEST_UNSET_A") {
		t.Errorf("warnings = %v, want one for the unset secret", res.Warnings)
	}

	if _, err := grantCredentials(&sb, testCfg, []string{"nope"}, envResolvable); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "anthropic, github") {
		t.Errorf("unknown credential: %v (should list configured names)", err)
	}
}

func TestRevokeCredentials(t *testing.T) {
	sb := store.Sandbox{Name: "s", Credentials: []string{"anthropic", "github"}, Policy: proxy.Policy{Allow: []string{"api.anthropic.com"}}}
	if err := revokeCredentials(&sb, []string{"anthropic"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sb.Credentials, []string{"github"}) {
		t.Errorf("after revoke = %v", sb.Credentials)
	}
	if !slices.Contains(sb.Policy.Allow, "api.anthropic.com") {
		t.Error("revoking a credential must not change the allowlist")
	}
	if err := revokeCredentials(&sb, []string{"anthropic"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("revoking an ungranted credential: %v", err)
	}
}

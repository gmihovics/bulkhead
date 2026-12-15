package daemon

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/proxy"
)

func TestApplyPolicyChange(t *testing.T) {
	yes := true
	base := proxy.Policy{Allow: []string{"a.com", "*.b.com"}}

	got, err := applyPolicyChange(base, api.PolicyChange{
		Allow:    []string{"C.com", "a.com"},
		Revoke:   []string{"A.com."},
		AllowAll: &yes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Allow, []string{"*.b.com", "c.com"}) || !got.AllowAll || got.AllowPrivate {
		t.Errorf("got %+v", got)
	}
	if !slices.Equal(base.Allow, []string{"a.com", "*.b.com"}) {
		t.Errorf("input policy was mutated: %+v", base)
	}

	// A host can be added and revoked in one change; revoke runs last.
	got, err = applyPolicyChange(base, api.PolicyChange{Allow: []string{"d.com"}, Revoke: []string{"d.com"}})
	if err != nil || slices.Contains(got.Allow, "d.com") {
		t.Errorf("allow+revoke = %+v, %v", got, err)
	}
}

func TestApplyPolicyChangeErrors(t *testing.T) {
	base := proxy.Policy{Allow: []string{"a.com", "*.b.com"}}
	cases := map[string]struct {
		change api.PolicyChange
		want   string
	}{
		"invalid allow":         {api.PolicyChange{Allow: []string{"https://x.com"}}, "invalid host"},
		"revoke unknown":        {api.PolicyChange{Revoke: []string{"z.com"}}, "not in the allowlist"},
		"revoke wildcard match": {api.PolicyChange{Revoke: []string{"api.b.com"}}, "wildcard"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := applyPolicyChange(base, tc.change)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want ErrInvalid containing %q", err, tc.want)
			}
		})
	}
}

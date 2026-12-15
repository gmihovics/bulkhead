package daemon

import (
	"errors"
	"fmt"
	"slices"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/proxy"
)

// ErrInvalid marks a request the caller must fix.
var ErrInvalid = errors.New("invalid request")

// applyPolicyChange returns pol with change applied. Revoking a host that is
// not listed is an error, since it usually means a typo or a host covered
// only by a wildcard, and silently succeeding would leave it reachable.
func applyPolicyChange(pol proxy.Policy, change api.PolicyChange) (proxy.Policy, error) {
	out := pol
	out.Allow = slices.Clone(pol.Allow)
	out.Allow = append(out.Allow, change.Allow...)
	out, err := out.Normalize()
	if err != nil {
		return proxy.Policy{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	for _, h := range change.Revoke {
		n, err := proxy.NormalizeHostPattern(h)
		if err != nil {
			return proxy.Policy{}, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		i := slices.Index(out.Allow, n)
		if i < 0 {
			if pol.AllowsHost(n) {
				return proxy.Policy{}, fmt.Errorf("%w: %s is not listed; it is allowed by a wildcard or --allow-all, so revoke that instead", ErrInvalid, n)
			}
			return proxy.Policy{}, fmt.Errorf("%w: %s is not in the allowlist", ErrInvalid, n)
		}
		out.Allow = slices.Delete(out.Allow, i, i+1)
	}
	if change.AllowAll != nil {
		out.AllowAll = *change.AllowAll
	}
	if change.AllowPrivate != nil {
		out.AllowPrivate = *change.AllowPrivate
	}
	return out, nil
}

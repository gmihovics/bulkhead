// Package creds turns a sandbox's credential grants into what the egress
// proxy injects and what guest processes see. Shared by the daemon (exec
// environment) and the supervisor (proxy configuration).
package creds

import (
	"fmt"
	"slices"

	"github.com/gmihovics/bulkhead/internal/proxy"
	"github.com/gmihovics/bulkhead/internal/store"
)

// Granted returns the config rules for a sandbox's grants. A grant whose
// rule was since removed from config.json is skipped, never guessed.
func Granted(cfg store.Config, granted []string) []store.CredentialRule {
	var out []store.CredentialRule
	for _, name := range granted {
		if r, ok := cfg.Credential(name); ok {
			out = append(out, r)
		}
	}
	return out
}

// Lookup returns the header value to inject for a credential, by name.
// The daemon resolves values (from the secret store or its environment) and
// delivers them to each supervisor; supervisors look them up here.
type Lookup func(credential string) (string, bool)

// ProxyCredentials turns rules into injectable headers whose values come
// from lookup at request time, so rotations apply without rebuilding.
func ProxyCredentials(rules []store.CredentialRule, lookup Lookup) []proxy.Credential {
	out := make([]proxy.Credential, 0, len(rules))
	for _, rule := range rules {
		name := rule.Name
		out = append(out, proxy.Credential{
			Host:   rule.Host,
			Header: rule.Header,
			Value: func() (string, error) {
				v, ok := lookup(name)
				if !ok {
					return "", fmt.Errorf("no value for credential %q: its secret is missing, the store is locked, or its env var is unset", name)
				}
				return v, nil
			},
		})
	}
	return out
}

// HeaderValue applies a rule's format to a raw secret.
func HeaderValue(rule store.CredentialRule, raw string) string {
	if rule.Format == "" {
		return raw
	}
	return fmt.Sprintf(rule.Format, raw)
}

// Source describes where a rule's secret comes from, for display.
func Source(rule store.CredentialRule) string {
	if rule.Secret != "" {
		return "secret " + rule.Secret
	}
	return "env $" + rule.ValueEnv
}

// GuestEnv is the placeholder environment for granted credentials, in a
// deterministic order.
func GuestEnv(rules []store.CredentialRule) []string {
	var env []string
	for _, r := range rules {
		keys := make([]string, 0, len(r.GuestEnv))
		for k := range r.GuestEnv {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			env = append(env, k+"="+r.GuestEnv[k])
		}
	}
	return env
}

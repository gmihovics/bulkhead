// Package creds turns a sandbox's credential grants into what the egress
// proxy injects and what guest processes see. Shared by the daemon (exec
// environment) and the supervisor (proxy configuration).
package creds

import (
	"fmt"
	"slices"
	"strings"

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

// BoundValue is a credential's header value and the one host it may be
// sent to. The daemon resolves it against the config and the secret's own
// hosts; the supervisor reads config.json itself, so the host travels with
// the value and is checked again at injection: editing config.json behind
// a running supervisor cannot redirect a value.
type BoundValue struct {
	Value string `json:"value"`
	Host  string `json:"host"`
}

// Values are a sandbox's credential values, by credential name.
type Values map[string]BoundValue

// Lookup returns the header value to inject for a credential on host. It
// reports false when there is no value or it is bound to another host.
type Lookup func(credential, host string) (string, bool)

// Get implements Lookup over v.
func (v Values) Get(credential, host string) (string, bool) {
	b, ok := v[credential]
	if !ok || !strings.EqualFold(strings.TrimSuffix(b.Host, "."), strings.TrimSuffix(host, ".")) {
		return "", false
	}
	return b.Value, true
}

// ProxyCredentials turns rules into injectable headers whose values come
// from lookup at request time, so rotations apply without rebuilding.
func ProxyCredentials(rules []store.CredentialRule, lookup Lookup) []proxy.Credential {
	out := make([]proxy.Credential, 0, len(rules))
	for _, rule := range rules {
		name, host := rule.Name, rule.Host
		out = append(out, proxy.Credential{
			Host:   rule.Host,
			Header: rule.Header,
			Value: func() (string, error) {
				v, ok := lookup(name, host)
				if !ok {
					return "", fmt.Errorf("no value for credential %q on %s: its secret is missing, not allowed for this host, the store is locked, or its env var is unset", name, host)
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

// Package creds turns a sandbox's credential grants into what the egress
// proxy injects and what guest processes see. Shared by the daemon (exec
// environment) and the supervisor (proxy configuration).
package creds

import (
	"fmt"
	"os"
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

// ProxyCredentials resolves rules into injectable headers. Secrets are read
// from this process's environment at request time.
func ProxyCredentials(rules []store.CredentialRule) []proxy.Credential {
	out := make([]proxy.Credential, 0, len(rules))
	for _, rule := range rules {
		format := rule.Format
		if format == "" {
			format = "%s"
		}
		envName := rule.ValueEnv
		out = append(out, proxy.Credential{
			Host:   rule.Host,
			Header: rule.Header,
			Value: func() (string, error) {
				v := os.Getenv(envName)
				if v == "" {
					return "", fmt.Errorf("$%s is not set in the daemon environment", envName)
				}
				return fmt.Sprintf(format, v), nil
			},
		})
	}
	return out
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

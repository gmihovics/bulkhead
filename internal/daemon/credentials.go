package daemon

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/creds"
	"github.com/gmihovics/bulkhead/internal/store"
)

// grantCredentials adds names to sb.Credentials, adding each credential's
// host to the allowlist so the grant is usable. Unknown names are errors.
// resolvable reports whether a credential's value is available now, to warn
// about grants that will not inject anything yet.
func grantCredentials(sb *store.Sandbox, cfg store.Config, names []string, resolvable func(store.CredentialRule) error) (api.CredentialsResult, error) {
	var res api.CredentialsResult
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		rule, ok := cfg.Credential(name)
		if !ok {
			return res, fmt.Errorf("%w: unknown credential %q (configured: %s)", ErrInvalid, name, credentialNames(cfg))
		}
		if !slices.Contains(sb.Credentials, name) {
			sb.Credentials = append(sb.Credentials, name)
		}
		if !sb.Policy.AllowsHost(rule.Host) {
			sb.Policy.Allow = append(sb.Policy.Allow, rule.Host)
			res.AddedHosts = append(res.AddedHosts, rule.Host)
		}
		if err := resolvable(rule); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"credential %s (%s) has no value yet: %v; requests to %s will be sent without %s until it does",
				rule.Name, creds.Source(rule), err, rule.Host, rule.Header))
		}
	}
	res.Granted = sb.Credentials
	return res, nil
}

func revokeCredentials(sb *store.Sandbox, names []string) error {
	for _, name := range names {
		i := slices.Index(sb.Credentials, name)
		if i < 0 {
			return fmt.Errorf("%w: credential %q is not granted to %s", ErrInvalid, name, sb.Name)
		}
		sb.Credentials = slices.Delete(sb.Credentials, i, i+1)
	}
	return nil
}

func credentialNames(cfg store.Config) string {
	if len(cfg.Credentials) == 0 {
		return "none; define them in config.json"
	}
	names := make([]string, len(cfg.Credentials))
	for i, r := range cfg.Credentials {
		names[i] = r.Name
	}
	return strings.Join(names, ", ")
}

// Credentials lists configured credentials without their secrets.
func (d *Daemon) Credentials() ([]api.CredentialInfo, error) {
	cfg, err := d.store.LoadConfig()
	if err != nil {
		return nil, err
	}
	out := make([]api.CredentialInfo, 0, len(cfg.Credentials))
	for _, r := range cfg.Credentials {
		_, err := d.resolve(r)
		info := api.CredentialInfo{
			Name: r.Name, Host: r.Host, Header: r.Header,
			Source: creds.Source(r), Available: err == nil,
		}
		if err != nil {
			info.Problem = err.Error()
		}
		out = append(out, info)
	}
	return out, nil
}

// UpdateCredentials grants and revokes credentials, persists the result and
// applies it to the running sandbox. Revocation stops injection immediately.
func (d *Daemon) UpdateCredentials(ctx context.Context, name string, change api.CredentialChange) (api.CredentialsResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	sb, err := d.store.GetSandbox(name)
	if err != nil {
		return api.CredentialsResult{}, err
	}
	cfg, err := d.store.LoadConfig()
	if err != nil {
		return api.CredentialsResult{}, err
	}
	if err := revokeCredentials(&sb, change.Revoke); err != nil {
		return api.CredentialsResult{}, err
	}
	res, err := grantCredentials(&sb, cfg, change.Grant, d.resolvable)
	if err != nil {
		return api.CredentialsResult{}, err
	}
	if err := d.store.SaveSandbox(sb); err != nil {
		return api.CredentialsResult{}, err
	}
	d.log.Info("credentials updated", "name", name, "granted", sb.Credentials)
	res.Granted = sb.Credentials
	if res.Granted == nil {
		res.Granted = []string{}
	}
	// Delivers the new set of values; the supervisor drops revoked ones and
	// resyncs its proxy.
	if w := d.pushSecrets(ctx, name); w != "" {
		res.Warnings = append(res.Warnings, w)
	}
	return res, nil
}

func (d *Daemon) resolvable(rule store.CredentialRule) error {
	_, err := d.resolve(rule)
	return err
}

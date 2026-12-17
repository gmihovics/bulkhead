package daemon

import (
	"context"
	"errors"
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
	sbs, err := d.store.ListSandboxes()
	if err != nil {
		return nil, err
	}
	out := make([]api.CredentialInfo, 0, len(cfg.Credentials))
	for _, r := range cfg.Credentials {
		out = append(out, d.credentialInfo(r, sbs))
	}
	return out, nil
}

func (d *Daemon) credentialInfo(r store.CredentialRule, sbs []store.Sandbox) api.CredentialInfo {
	_, err := d.resolve(r)
	info := api.CredentialInfo{
		Name: r.Name, Host: r.Host, Header: r.Header, Secret: r.Secret, ValueEnv: r.ValueEnv,
		Format: r.Format, GuestEnv: r.GuestEnv, GrantedTo: grantedTo(r.Name, sbs),
		Source: creds.Source(r), Available: err == nil,
	}
	if err != nil {
		info.Problem = err.Error()
	}
	return info
}

func grantedTo(credential string, sbs []store.Sandbox) []string {
	out := []string{}
	for _, sb := range sbs {
		if slices.Contains(sb.Credentials, credential) {
			out = append(out, sb.Name)
		}
	}
	return out
}

func ruleFromSpec(spec api.CredentialSpec) (store.CredentialRule, error) {
	if spec.Secret == "" {
		return store.CredentialRule{}, fmt.Errorf("%w: a credential needs a secret (credentials reading the daemon's environment are defined in config.json)", ErrInvalid)
	}
	return store.CredentialRule{
		Name: spec.Name, Host: spec.Host, Header: spec.Header, Secret: spec.Secret,
		Format: spec.Format, GuestEnv: spec.GuestEnv,
	}, nil
}

// CreateCredential adds a secret-backed credential to config.json. It
// cannot redirect any secret: a secret is only ever sent to its own hosts.
//
// Every running sandbox is refreshed: its proxy CA covers the hosts of all
// defined credentials, so it is reissued for the new one.
func (d *Daemon) CreateCredential(ctx context.Context, spec api.CredentialSpec) (api.CredentialResult, error) {
	rule, err := ruleFromSpec(spec)
	if err != nil {
		return api.CredentialResult{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	err = d.store.UpdateCredentials(func(rs []store.CredentialRule) ([]store.CredentialRule, error) {
		if slices.ContainsFunc(rs, func(r store.CredentialRule) bool { return r.Name == rule.Name }) {
			return nil, fmt.Errorf("credential %q %w", rule.Name, ErrExists)
		}
		return append(rs, rule), nil
	})
	if err != nil {
		return api.CredentialResult{}, configErr(err)
	}
	d.log.Info("credential created", "name", rule.Name, "host", rule.Host, "secret", rule.Secret)
	return d.credentialResult(rule.Name, d.pushAll(ctx, nil))
}

// ReplaceCredential redefines a secret-backed credential and applies it to
// running sandboxes granted it. Env-backed ones stay in config.json.
func (d *Daemon) ReplaceCredential(ctx context.Context, name string, spec api.CredentialSpec) (api.CredentialResult, error) {
	if spec.Name == "" {
		spec.Name = name
	}
	if spec.Name != name {
		return api.CredentialResult{}, fmt.Errorf("%w: credentials cannot be renamed (sandboxes are granted them by name); create a new one", ErrInvalid)
	}
	rule, err := ruleFromSpec(spec)
	if err != nil {
		return api.CredentialResult{}, err
	}
	d.mu.Lock()
	err = d.store.UpdateCredentials(func(rs []store.CredentialRule) ([]store.CredentialRule, error) {
		i := slices.IndexFunc(rs, func(r store.CredentialRule) bool { return r.Name == name })
		switch {
		case i < 0:
			return nil, fmt.Errorf("credential %q: %w", name, store.ErrNotFound)
		case rs[i].ValueEnv != "":
			return nil, fmt.Errorf("%w: credential %q reads the daemon's environment; edit it in config.json", ErrForbidden, name)
		}
		rs[i] = rule
		return rs, nil
	})
	d.mu.Unlock()
	if err != nil {
		return api.CredentialResult{}, configErr(err)
	}
	d.log.Info("credential replaced", "name", name, "host", rule.Host, "secret", rule.Secret)
	// All running sandboxes: those granted it take the new definition, and
	// every proxy CA follows a host change.
	return d.credentialResult(name, d.pushAll(ctx, nil))
}

// DeleteCredential removes a credential from config.json. While sandboxes
// are granted it, it refuses unless force, which revokes it from them
// first; running ones stop receiving the value at once.
func (d *Daemon) DeleteCredential(ctx context.Context, name string, force bool) (api.CredentialResult, error) {
	d.mu.Lock()
	cfg, err := d.store.LoadConfig()
	if err != nil {
		d.mu.Unlock()
		return api.CredentialResult{}, err
	}
	if _, ok := cfg.Credential(name); !ok {
		d.mu.Unlock()
		return api.CredentialResult{}, fmt.Errorf("credential %q: %w", name, store.ErrNotFound)
	}
	sbs, err := d.store.ListSandboxes()
	if err != nil {
		d.mu.Unlock()
		return api.CredentialResult{}, err
	}
	granted := grantedTo(name, sbs)
	if len(granted) > 0 && !force {
		d.mu.Unlock()
		return api.CredentialResult{}, fmt.Errorf("credential %q %w: granted to %s; revoke it there or delete with force", name, ErrInUse, strings.Join(granted, ", "))
	}
	for _, sb := range sbs {
		if !slices.Contains(granted, sb.Name) {
			continue
		}
		if err := revokeCredentials(&sb, []string{name}); err == nil {
			if err := d.store.SaveSandbox(sb); err != nil {
				d.mu.Unlock()
				return api.CredentialResult{}, err
			}
		}
	}
	err = d.store.UpdateCredentials(func(rs []store.CredentialRule) ([]store.CredentialRule, error) {
		return slices.DeleteFunc(rs, func(r store.CredentialRule) bool { return r.Name == name }), nil
	})
	d.mu.Unlock()
	if err != nil {
		return api.CredentialResult{}, configErr(err)
	}
	d.log.Info("credential deleted", "name", name, "revokedFrom", granted)
	// All running sandboxes: those it was revoked from drop the value, and
	// every proxy CA stops covering its host.
	return api.CredentialResult{RevokedFrom: granted, Warnings: d.pushAll(ctx, nil)}, nil
}

func (d *Daemon) credentialResult(name string, warnings []string) (api.CredentialResult, error) {
	cfg, err := d.store.LoadConfig()
	if err != nil {
		return api.CredentialResult{}, err
	}
	sbs, err := d.store.ListSandboxes()
	if err != nil {
		return api.CredentialResult{}, err
	}
	rule, _ := cfg.Credential(name)
	info := d.credentialInfo(rule, sbs)
	return api.CredentialResult{Credential: &info, Warnings: warnings}, nil
}

func configErr(err error) error {
	if errors.Is(err, store.ErrInvalidConfig) {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return err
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

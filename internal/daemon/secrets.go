package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/creds"
	"github.com/gmihovics/bulkhead/internal/proxy"
	"github.com/gmihovics/bulkhead/internal/secrets"
	"github.com/gmihovics/bulkhead/internal/store"
	"github.com/gmihovics/bulkhead/internal/supervisor"
	"github.com/gmihovics/bulkhead/internal/version"
)

// KeyFileEnv points the daemon at a key file for unlocking the secret store
// on headless hosts, overriding the path recorded when the method was added.
const KeyFileEnv = "BULKHEAD_KEY_FILE"

// autoUnlock tries the unattended unlock methods the store has: the
// keychain, then a key file. Passphrases need `bulkhead secret unlock`.
func autoUnlock(st *secrets.Store, log *slog.Logger) {
	methods, err := st.Methods()
	if err != nil {
		log.Error("secret store", "err", err)
		return
	}
	if len(methods) == 0 {
		return
	}
	var tried []error
	for _, src := range []secrets.KeySource{secrets.Keychain{}, secrets.KeyFile{Path: os.Getenv(KeyFileEnv)}} {
		if !slices.Contains(methods, src.ID()) {
			continue
		}
		if err := st.Unlock(src); err != nil {
			tried = append(tried, fmt.Errorf("%s: %w", src.ID(), err))
			continue
		}
		log.Info("secret store unlocked", "method", src.ID())
		return
	}
	log.Warn("secret store is locked; unlock it with `bulkhead secret unlock`", "methods", methods, "tried", errors.Join(tried...))
}

// resolve returns the header value for a credential, from the secret store
// or the daemon's environment.
func (d *Daemon) resolve(rule store.CredentialRule) (string, error) {
	var raw string
	switch {
	case rule.Secret != "":
		sec, err := d.secrets.Get(rule.Secret)
		if err != nil {
			return "", err
		}
		if err := allowedHost(rule, sec.Hosts); err != nil {
			return "", err
		}
		raw = string(sec.Value)
	default:
		raw = os.Getenv(rule.ValueEnv)
		if raw == "" {
			return "", fmt.Errorf("$%s is not set in the daemon's environment", rule.ValueEnv)
		}
	}
	return creds.HeaderValue(rule, raw), nil
}

// allowedHost checks that a secret may be sent to a credential's host. The
// secret's hosts were chosen by whoever entered its value, so a credential
// (in config.json or through the API) cannot redirect it elsewhere.
func allowedHost(rule store.CredentialRule, hosts []string) error {
	if hosts == nil {
		return fmt.Errorf("secret %s has no hosts yet; set it again with --host %s", rule.Secret, rule.Host)
	}
	host, err := proxy.NormalizeHostPattern(rule.Host)
	if err == nil && slices.Contains(hosts, host) {
		return nil
	}
	return fmt.Errorf("secret %s may only be sent to %s, not %s; to allow it, set the value again: bulkhead secret set %s %s",
		rule.Secret, strings.Join(hosts, ", "), rule.Host, rule.Secret, hostFlags(append(slices.Clone(hosts), rule.Host)))
}

func hostFlags(hosts []string) string {
	flags := make([]string, len(hosts))
	for i, h := range hosts {
		flags[i] = "--host " + h
	}
	return strings.Join(flags, " ")
}

// secretHosts validates the hosts a secret may be sent to: exact
// hostnames, since credentials for secrets name one host.
func secretHosts(hosts []string) ([]string, error) {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		n, err := proxy.NormalizeHostPattern(h)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if strings.HasPrefix(n, "*.") {
			return nil, fmt.Errorf("%w: secrets go to exact hosts, not %q", ErrInvalid, h)
		}
		out = append(out, n)
	}
	slices.Sort(out) // as the store keeps them
	return slices.Compact(out), nil
}

// bindLegacySecrets gives hosts to secrets stored before secrets had them:
// the hosts of the credentials that use each one now. It runs once the
// store is unlocked, and only ever changes such secrets; later host changes
// need the value.
func (d *Daemon) bindLegacySecrets() {
	list, err := d.secrets.List()
	if err != nil {
		d.log.Warn("secret hosts upgrade", "err", err)
		return
	}
	cfg, err := d.store.LoadConfig()
	if err != nil {
		d.log.Warn("secret hosts upgrade", "err", err)
		return
	}
	bindings := legacyBindings(list, cfg)
	for _, s := range list {
		hosts, ok := bindings[s.Name]
		switch {
		case s.Hosts != nil:
		case !ok:
			d.log.Warn("secret has no hosts and no credential uses it; set it again with --host to use it", "name", s.Name)
		default:
			if err := d.secrets.Bind(s.Name, hosts); err != nil {
				d.log.Warn("secret hosts upgrade", "name", s.Name, "err", err)
				continue
			}
			d.log.Info("secret bound to the hosts of the credentials using it", "name", s.Name, "hosts", hosts)
		}
	}
}

// legacyBindings maps each secret without hosts to the hosts of the
// credentials that use it.
func legacyBindings(list []secrets.Info, cfg store.Config) map[string][]string {
	out := map[string][]string{}
	for _, s := range list {
		if s.Hosts != nil {
			continue
		}
		for _, r := range cfg.Credentials {
			if r.Secret != s.Name {
				continue
			}
			if h, err := proxy.NormalizeHostPattern(r.Host); err == nil && !strings.HasPrefix(h, "*.") {
				out[s.Name] = append(out[s.Name], h)
			}
		}
	}
	return out
}

// sandboxSecrets resolves the values for a sandbox's granted credentials.
// While the secret store is locked, store-backed credentials are listed in
// Keep so a running supervisor holds on to what it has: locking is
// temporary. Anything else that cannot be resolved (a deleted secret, an
// unset env var) is left out, so the supervisor drops it.
func (d *Daemon) sandboxSecrets(sb store.Sandbox, cfg store.Config) supervisor.SecretUpdate {
	u := supervisor.SecretUpdate{Values: creds.Values{}}
	for _, rule := range creds.Granted(cfg, sb.Credentials) {
		v, err := d.resolve(rule)
		switch {
		case err == nil:
			u.Values[rule.Name] = creds.BoundValue{Value: v, Host: rule.Host}
		case errors.Is(err, secrets.ErrLocked):
			u.Keep = append(u.Keep, rule.Name)
		}
	}
	return u
}

// pushSecrets sends a running sandbox its current credential values. A
// stopped sandbox gets them when it starts. A failure is returned as a
// warning, not an error: the change that triggered the push is already
// saved, and one unreachable sandbox must not make it look failed. Warnings
// are also logged.
func (d *Daemon) pushSecrets(ctx context.Context, name string) (warning string) {
	err := d.tryPushSecrets(ctx, name)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, supervisor.ErrOutdated):
		warning = fmt.Sprintf("sandbox %s runs a supervisor from an older bulkhead that cannot receive secret updates; restart it to apply them: bulkhead stop %s && bulkhead start %s", name, name, name)
	default:
		warning = fmt.Sprintf("could not give running sandbox %s the new values: %v", name, err)
	}
	d.log.Warn("secrets not applied to a running sandbox", "name", name, "err", err)
	return warning
}

func (d *Daemon) tryPushSecrets(ctx context.Context, name string) error {
	sb, err := d.store.GetSandbox(name)
	if err != nil {
		return err
	}
	cfg, err := d.store.LoadConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	sup := d.supervisor(name)
	st, err := sup.Status(ctx)
	switch {
	case errors.Is(err, supervisor.ErrNotRunning):
		return nil
	case err != nil:
		return err
	case st.Protocol != version.SupervisorProtocol:
		// It could not decode the update; it keeps what it holds.
		return supervisor.ErrOutdated
	}
	err = sup.PushSecrets(ctx, d.sandboxSecrets(sb, cfg))
	if errors.Is(err, supervisor.ErrNotRunning) {
		return nil
	}
	return err
}

// pushAll pushes secrets to every running sandbox matching keep (all if
// nil), returning a warning for each one that could not take them.
func (d *Daemon) pushAll(ctx context.Context, keep func(store.Sandbox, store.Config) bool) []string {
	sbs, err := d.store.ListSandboxes()
	if err == nil {
		var cfg store.Config
		if cfg, err = d.store.LoadConfig(); err == nil {
			return d.pushEach(ctx, sbs, cfg, keep)
		}
	}
	d.log.Warn("secrets not applied to running sandboxes", "err", err)
	return []string{fmt.Sprintf("could not give running sandboxes the new values: %v", err)}
}

func (d *Daemon) pushEach(ctx context.Context, sbs []store.Sandbox, cfg store.Config, keep func(store.Sandbox, store.Config) bool) []string {
	var warnings []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, sb := range sbs {
		if keep != nil && !keep(sb, cfg) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := d.pushSecrets(ctx, sb.Name); w != "" {
				mu.Lock()
				warnings = append(warnings, w)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	slices.Sort(warnings)
	return warnings
}

// usesSecret reports whether a sandbox is granted a credential backed by
// the named secret.
func usesSecret(secret string) func(store.Sandbox, store.Config) bool {
	return func(sb store.Sandbox, cfg store.Config) bool {
		for _, r := range creds.Granted(cfg, sb.Credentials) {
			if r.Secret == secret {
				return true
			}
		}
		return false
	}
}

// --- API ---------------------------------------------------------------

func (d *Daemon) SecretsStatus() (api.SecretsStatus, error) {
	methods, err := d.secrets.Methods()
	if err != nil {
		return api.SecretsStatus{}, err
	}
	list, err := d.secrets.List()
	if err != nil {
		return api.SecretsStatus{}, err
	}
	cfg, err := d.store.LoadConfig()
	if err != nil {
		return api.SecretsStatus{}, err
	}
	st := api.SecretsStatus{
		Initialized:       len(methods) > 0,
		Locked:            d.secrets.Locked(),
		Methods:           methods,
		KeychainSupported: secrets.KeychainSupported(),
		Secrets:           []api.SecretInfo{},
	}
	for _, s := range list {
		info := api.SecretInfo{Name: s.Name, UpdatedAt: s.UpdatedAt, Hosts: s.Hosts}
		for _, r := range cfg.Credentials {
			if r.Secret == s.Name {
				info.UsedBy = append(info.UsedBy, r.Name)
			}
		}
		st.Secrets = append(st.Secrets, info)
	}
	return st, nil
}

// keySources turns an API request into key sources.
func keySources(m api.UnlockMethod) ([]secrets.KeySource, error) {
	var out []secrets.KeySource
	if m.Keychain {
		if !secrets.KeychainSupported() {
			return nil, fmt.Errorf("%w: the keychain is only available on macOS", ErrInvalid)
		}
		out = append(out, secrets.Keychain{})
	}
	if m.KeyFile != "" {
		out = append(out, secrets.KeyFile{Path: m.KeyFile})
	}
	if m.Passphrase != "" {
		out = append(out, secrets.Passphrase{Value: []byte(m.Passphrase)})
	}
	if m.RecoveryKey != "" {
		out = append(out, secrets.RecoveryKey{Value: m.RecoveryKey})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: choose at least one unlock method (keychain, key file, passphrase or recovery key)", ErrInvalid)
	}
	return out, nil
}

// newKeySources is keySources for methods being set (init, add), checked
// here so every client gets the same rules: a key file path must be
// absolute and is created if missing, and a passphrase must be long enough.
func newKeySources(m api.UnlockMethod) ([]secrets.KeySource, error) {
	if m.KeyFile != "" {
		if !filepath.IsAbs(m.KeyFile) {
			return nil, fmt.Errorf("%w: the key file path must be absolute", ErrInvalid)
		}
		if _, err := os.Stat(m.KeyFile); errors.Is(err, os.ErrNotExist) {
			if err := secrets.CreateKeyFile(m.KeyFile); err != nil {
				return nil, fmt.Errorf("%w: create key file: %v", ErrInvalid, err)
			}
		}
	}
	if m.Passphrase != "" && len(m.Passphrase) < secrets.MinPassphraseLength {
		return nil, fmt.Errorf("%w: a passphrase needs at least %d characters", ErrInvalid, secrets.MinPassphraseLength)
	}
	return keySources(m)
}

func (d *Daemon) InitSecrets(m api.UnlockMethod) error {
	srcs, err := newKeySources(m)
	if err != nil {
		return err
	}
	if err := d.secrets.Init(srcs...); err != nil {
		return secretsErr(err)
	}
	d.log.Info("secret store initialized")
	return nil
}

// ChangeUnlockMethods adds, replaces or removes unlock methods. Anything
// that can reach the daemon could otherwise add a method it knows and then
// decrypt a copy of the store offline, defeating write-only secrets; so a
// change must prove the current recovery key, and stores without one keep
// the methods chosen at init.
func (d *Daemon) ChangeUnlockMethods(m api.MethodChange) error {
	recovery := secrets.RecoveryKey{}.ID()
	if ok, err := d.secrets.HasMethod(recovery); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("%w: this store has no recovery key, so its unlock methods cannot change after init", ErrForbidden)
	}
	if m.RecoveryKey == "" {
		return fmt.Errorf("%w: changing unlock methods requires the recovery key", ErrForbidden)
	}
	proof := secrets.RecoveryKey{Value: m.RecoveryKey}
	if err := d.secrets.Verify(proof); err != nil {
		if errors.Is(err, secrets.ErrRecoveryKeyChecksum) || errors.Is(err, secrets.ErrRecoveryKeyMalformed) {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		return fmt.Errorf("%w: the recovery key does not unlock this store", ErrForbidden)
	}
	if d.secrets.Locked() { // wrapping needs the data key
		if err := d.secrets.Unlock(proof); err != nil {
			return secretsErr(err)
		}
		d.bindLegacySecrets()
	}

	var adds []secrets.KeySource
	if m.Add != (api.UnlockMethod{}) {
		var err error
		if adds, err = newKeySources(m.Add); err != nil {
			return err
		}
	}
	if len(adds) == 0 && m.Remove == "" {
		return fmt.Errorf("%w: nothing to change", ErrInvalid)
	}
	for _, src := range adds {
		if err := d.secrets.AddMethod(src); err != nil {
			return secretsErr(err)
		}
		d.log.Info("secret store unlock method set", "method", src.ID())
	}
	if m.Remove != "" {
		if err := d.secrets.RemoveMethod(m.Remove); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		d.log.Info("secret store unlock method removed", "method", m.Remove)
	}
	return nil
}

func (d *Daemon) UnlockSecrets(ctx context.Context, m api.UnlockMethod) (api.SecretsResult, error) {
	srcs, err := keySources(m)
	if err != nil {
		return api.SecretsResult{}, err
	}
	var errs []error
	for _, src := range srcs {
		if err := d.secrets.Unlock(src); err != nil {
			errs = append(errs, err)
			continue
		}
		d.log.Info("secret store unlocked", "method", src.ID())
		d.bindLegacySecrets()
		// Running sandboxes may have been waiting for these values.
		return api.SecretsResult{Warnings: d.pushAll(ctx, nil)}, nil
	}
	return api.SecretsResult{}, secretsErr(errors.Join(errs...))
}

func (d *Daemon) LockSecrets() {
	d.secrets.Lock()
	d.log.Info("secret store locked")
}

// SetSecret stores a value and the hosts it may be sent to. Without hosts,
// a secret keeps the ones it has, or a new one gets those of the
// credentials that name it; since the caller supplies the value, it may
// choose any hosts.
func (d *Daemon) SetSecret(ctx context.Context, name string, value []byte, hosts []string) (api.SecretsResult, error) {
	if len(value) == 0 {
		return api.SecretsResult{}, fmt.Errorf("%w: empty secret value", ErrInvalid)
	}
	if ok, err := d.secrets.Initialized(); err != nil {
		return api.SecretsResult{}, err
	} else if !ok {
		return api.SecretsResult{}, secretsErr(secrets.ErrNotInitialized)
	}
	if d.secrets.Locked() {
		return api.SecretsResult{}, secretsErr(secrets.ErrLocked)
	}
	hosts, err := secretHosts(hosts)
	if err != nil {
		return api.SecretsResult{}, err
	}
	if len(hosts) == 0 {
		if hosts, err = d.defaultHosts(name); err != nil {
			return api.SecretsResult{}, err
		}
	}
	if err := d.secrets.Set(name, value, hosts); err != nil {
		if errors.Is(err, secrets.ErrNoHosts) {
			return api.SecretsResult{}, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		return api.SecretsResult{}, secretsErr(err)
	}
	d.log.Info("secret set", "name", name, "hosts", hosts)
	return api.SecretsResult{Hosts: hosts, Warnings: d.pushAll(ctx, usesSecret(name))}, nil
}

// RemoveSecretHosts narrows where a secret may be sent; it needs no value,
// since it can only reduce exposure. Running sandboxes whose credentials
// pointed at a removed host stop receiving the value at once.
func (d *Daemon) RemoveSecretHosts(ctx context.Context, name string, remove []string) (api.SecretsResult, error) {
	if len(remove) == 0 {
		return api.SecretsResult{}, fmt.Errorf("%w: name the hosts to remove", ErrInvalid)
	}
	remove, err := secretHosts(remove)
	if err != nil {
		return api.SecretsResult{}, err
	}
	left, err := d.secrets.RemoveHosts(name, remove)
	if err != nil {
		return api.SecretsResult{}, secretsErr(err)
	}
	d.log.Info("secret hosts removed", "name", name, "removed", remove, "hosts", left)
	return api.SecretsResult{Hosts: left, Warnings: d.pushAll(ctx, usesSecret(name))}, nil
}

// defaultHosts are a secret's current hosts, or those of the credentials
// that name it.
func (d *Daemon) defaultHosts(name string) ([]string, error) {
	list, err := d.secrets.List()
	if err != nil {
		return nil, err
	}
	for _, s := range list {
		if s.Name == name && s.Hosts != nil {
			return s.Hosts, nil
		}
	}
	cfg, err := d.store.LoadConfig()
	if err != nil {
		return nil, err
	}
	var hosts []string
	for _, r := range cfg.Credentials {
		if r.Secret == name {
			hosts = append(hosts, r.Host)
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("%w: say which hosts secret %s may be sent to (--host)", ErrInvalid, name)
	}
	return secretHosts(hosts)
}

func (d *Daemon) DeleteSecret(ctx context.Context, name string) (api.SecretsResult, error) {
	if err := d.secrets.Delete(name); err != nil {
		return api.SecretsResult{}, secretsErr(err)
	}
	d.log.Info("secret deleted", "name", name)
	return api.SecretsResult{Warnings: d.pushAll(ctx, usesSecret(name))}, nil
}

// Errors the API maps to statuses.
var (
	ErrLocked    = errors.New("secret store is locked")
	ErrForbidden = errors.New("not allowed")
)

func secretsErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, secrets.ErrLocked):
		return fmt.Errorf("%w: unlock it with `bulkhead secret unlock`", ErrLocked)
	case errors.Is(err, secrets.ErrNotFound):
		return fmt.Errorf("%w: %v", store.ErrNotFound, err)
	case errors.Is(err, secrets.ErrNotInitialized):
		return fmt.Errorf("%w: secret store is not set up; run `bulkhead secret init`", ErrInvalid)
	case errors.Is(err, secrets.ErrInitialized), errors.Is(err, secrets.ErrWrongKey),
		errors.Is(err, secrets.ErrNoHosts), errors.Is(err, secrets.ErrNoSuchHost),
		errors.Is(err, secrets.ErrRecoveryKeyMalformed), errors.Is(err, secrets.ErrRecoveryKeyChecksum):
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	default:
		return err
	}
}

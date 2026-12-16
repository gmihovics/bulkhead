// Package store persists images, sandboxes and host configuration under the
// bulkhead home directory:
//
//	$BULKHEAD_HOME/
//	  config.json              credentials and defaults
//	  ca/                      egress proxy CA
//	  kernel/vmlinux           guest kernel
//	  images/<name>/           rootfs.ext4, image.json
//	  sandboxes/<name>/        sandbox.json, rootfs.ext4, sockets, logs
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/gmihovics/bulkhead/internal/proxy"
	"github.com/gmihovics/bulkhead/internal/secrets"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrInvalidName   = errors.New("invalid name")
	ErrInvalidConfig = errors.New("invalid configuration")
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)

// ValidName reports whether name can name a sandbox or image. Names become
// directory names, so every lookup checks them: one from a URL could
// otherwise contain "../".
func ValidName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("%w %q: use lowercase letters, digits, '.', '_' or '-'", ErrInvalidName, name)
	}
	return nil
}

type Store struct{ Root string }

// DefaultRoot is $BULKHEAD_HOME, /var/lib/bulkhead for root on Linux, or ~/.bulkhead.
func DefaultRoot() (string, error) {
	if v := os.Getenv("BULKHEAD_HOME"); v != "" {
		return v, nil
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		return "/var/lib/bulkhead", nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".bulkhead"), nil
}

func Open(root string) (*Store, error) {
	for _, d := range []string{"", "images", "sandboxes", "kernel", "ca", "run"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			return nil, err
		}
	}
	return &Store{Root: root}, nil
}

func (s *Store) SocketPath() string         { return filepath.Join(s.Root, "bulkhead.sock") }
func (s *Store) DaemonLog() string          { return filepath.Join(s.Root, "daemon.log") }
func (s *Store) DaemonLock() string         { return filepath.Join(s.Root, "daemon.pid") }
func (s *Store) CADir() string              { return filepath.Join(s.Root, "ca") }
func (s *Store) KernelPath() string         { return filepath.Join(s.Root, "kernel", "vmlinux") }
func (s *Store) InitramfsDir() string       { return filepath.Join(s.Root, "initramfs") }
func (s *Store) ImageDir(n string) string   { return filepath.Join(s.Root, "images", n) }
func (s *Store) SandboxDir(n string) string { return filepath.Join(s.Root, "sandboxes", n) }

// Config is host-side configuration. Secrets are referenced by environment
// variable name and resolved in the daemon process; they are never written
// into a guest.
type Config struct {
	Credentials []CredentialRule `json:"credentials,omitempty"`
	// DefaultAllow is merged into every sandbox's allowlist.
	DefaultAllow []string `json:"defaultAllow,omitempty"`
	// GuestTrustedCAs lists PEM files of CA certificates every guest should
	// trust in addition to its image's bundle, e.g. a corporate TLS-inspecting
	// gateway that sits between the host and the internet. Relative paths
	// resolve against the store root.
	GuestTrustedCAs []string `json:"guestTrustedCAs,omitempty"`
}

// CredentialRule is a named secret the proxy can inject. Sandboxes receive
// none by default; each must be granted the rules it may use by name.
type CredentialRule struct {
	Name   string `json:"name"`
	Host   string `json:"host"` // exact host; wildcards are refused for secrets
	Header string `json:"header"`
	// The secret comes from exactly one of Secret (the encrypted store, see
	// `bulkhead secret`) or ValueEnv (the daemon's environment).
	Secret   string `json:"secret,omitempty"`
	ValueEnv string `json:"valueEnv,omitempty"`
	// Format wraps the value, e.g. "Bearer %s". Defaults to "%s".
	Format string `json:"format,omitempty"`
	// GuestEnv is set for processes in sandboxes granted this credential, so
	// tools believe a credential exists. Use placeholder values only.
	GuestEnv map[string]string `json:"guestEnv,omitempty"`
}

// Credential returns the rule with the given name.
func (c Config) Credential(name string) (CredentialRule, bool) {
	for _, r := range c.Credentials {
		if r.Name == name {
			return r, true
		}
	}
	return CredentialRule{}, false
}

// LoadConfig reads and validates config.json. A missing file is an empty config.
func (s *Store) LoadConfig() (Config, error) {
	var c Config
	path := filepath.Join(s.Root, "config.json")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.validate(); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func (c *Config) validate() error {
	seen := map[string]bool{}
	for i := range c.Credentials {
		r := &c.Credentials[i]
		if r.Name == "" {
			return fmt.Errorf("credentials[%d] (host %q) needs a \"name\"; sandboxes are granted credentials by name", i, r.Host)
		}
		if err := ValidName(r.Name); err != nil {
			return fmt.Errorf("credential %q: %w", r.Name, err)
		}
		if seen[r.Name] {
			return fmt.Errorf("credential %q is defined twice", r.Name)
		}
		seen[r.Name] = true
		host, err := proxy.NormalizeHostPattern(r.Host)
		if err != nil {
			return fmt.Errorf("credential %q: %w", r.Name, err)
		}
		if strings.HasPrefix(host, "*.") {
			return fmt.Errorf("credential %q: host must be exact; a wildcard would send the secret to every subdomain", r.Name)
		}
		r.Host = host
		if err := validHeader(r.Header); err != nil {
			return fmt.Errorf("credential %q: %w", r.Name, err)
		}
		for k := range r.GuestEnv {
			if !envNameRE.MatchString(k) {
				return fmt.Errorf("credential %q: invalid guestEnv name %q", r.Name, k)
			}
		}
		switch {
		case r.Secret != "" && r.ValueEnv != "":
			return fmt.Errorf("credential %q: set either secret or valueEnv, not both", r.Name)
		case r.Secret == "" && r.ValueEnv == "":
			return fmt.Errorf("credential %q: needs a secret (from `bulkhead secret set`) or a valueEnv", r.Name)
		case r.Secret != "":
			if err := secrets.ValidName(r.Secret); err != nil {
				return fmt.Errorf("credential %q: %w", r.Name, err)
			}
		}
		if r.Format != "" && strings.Count(r.Format, "%s") != 1 {
			return fmt.Errorf("credential %q: format must contain exactly one %%s", r.Name)
		}
	}
	return nil
}

var (
	headerRE  = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$") // RFC 9110 token
	envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// Headers the proxy must control itself; a credential setting them
	// could break framing or routing.
	reservedHeaders = map[string]bool{
		"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
		"upgrade": true, "te": true, "trailer": true, "keep-alive": true,
		"proxy-connection": true, "proxy-authorization": true, "proxy-authenticate": true,
	}
)

func validHeader(h string) error {
	if !headerRE.MatchString(h) {
		return fmt.Errorf("invalid header name %q", h)
	}
	if reservedHeaders[strings.ToLower(h)] {
		return fmt.Errorf("header %q is managed by the proxy and cannot carry a credential", h)
	}
	return nil
}

// UpdateCredentials rewrites the credentials in config.json with fn,
// leaving every other field of the file as it is, and refuses a result
// that would not load. Callers serialize updates.
func (s *Store) UpdateCredentials(fn func([]CredentialRule) ([]CredentialRule, error)) error {
	path := filepath.Join(s.Root, "config.json")
	raw := map[string]json.RawMessage{}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(b, &raw); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	cfg, err := s.LoadConfig()
	if err != nil {
		return err
	}
	rules, err := fn(slices.Clone(cfg.Credentials))
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		delete(raw, "credentials")
	} else if raw["credentials"], err = json.Marshal(rules); err != nil {
		return err
	}
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	var check Config
	if err := json.Unmarshal(out, &check); err != nil {
		return err
	}
	if err := check.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

type Image struct {
	Name    string   `json:"name"`
	Ref     string   `json:"ref"`
	Digest  string   `json:"digest"`
	Env     []string `json:"env,omitempty"`
	Command []string `json:"command,omitempty"` // ENTRYPOINT + CMD; default for `bulkhead run`
	WorkDir string   `json:"workDir,omitempty"`
	User    string   `json:"user,omitempty"`
	// Credentials the image declares it needs (label dev.bulkhead.credentials);
	// `bulkhead run` grants them when no --credential is given.
	Credentials []string  `json:"credentials,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
}

func (i Image) RootfsPath(s *Store) string { return filepath.Join(s.ImageDir(i.Name), "rootfs.ext4") }

func (s *Store) SaveImage(img Image) error {
	if err := ValidName(img.Name); err != nil {
		return err
	}
	return writeJSON(filepath.Join(s.ImageDir(img.Name), "image.json"), img)
}

func (s *Store) GetImage(name string) (Image, error) {
	var img Image
	if err := ValidName(name); err != nil {
		return img, err
	}
	err := readJSON(filepath.Join(s.ImageDir(name), "image.json"), &img)
	if errors.Is(err, os.ErrNotExist) {
		return img, fmt.Errorf("image %q: %w", name, ErrNotFound)
	}
	return img, err
}

func (s *Store) ListImages() ([]Image, error) {
	return list(filepath.Join(s.Root, "images"), "image.json", func(n string) (Image, error) { return s.GetImage(n) })
}

type Sandbox struct {
	Name      string       `json:"name"`
	Image     string       `json:"image"`
	Workspace string       `json:"workspace,omitempty"` // absolute host path, mounted at the same path
	CPUs      int          `json:"cpus"`
	MemoryMiB int          `json:"memoryMiB"`
	Docker    bool         `json:"docker"`
	Policy    proxy.Policy `json:"policy"`
	// Credentials are the names of config credentials this sandbox may use.
	Credentials []string  `json:"credentials,omitempty"`
	User        string    `json:"user,omitempty"` // default exec user
	CreatedAt   time.Time `json:"createdAt"`
}

func (sb Sandbox) RootfsPath(s *Store) string {
	return filepath.Join(s.SandboxDir(sb.Name), "rootfs.ext4")
}

// SecretsPath is the encrypted secret store.
func (s *Store) SecretsPath() string { return filepath.Join(s.Root, "secrets.db") }

// SupervisorSocket is the control socket of a sandbox's supervisor. It lives
// under run/ with a hashed name because unix socket paths are limited to
// 104 bytes on macOS, which a long sandbox name inside its own directory
// would exceed.
func (s *Store) SupervisorSocket(name string) string {
	sum := sha256.Sum256([]byte(name))
	return filepath.Join(s.Root, "run", hex.EncodeToString(sum[:8])+".sock")
}

// SupervisorLock is held by the one supervisor allowed to run a sandbox.
func (s *Store) SupervisorLock(name string) string {
	return filepath.Join(s.SandboxDir(name), "supervisor.lock")
}

// SupervisorLog receives the supervisor's own log output.
func (s *Store) SupervisorLog(name string) string {
	return filepath.Join(s.SandboxDir(name), "supervisor.log")
}

// ConsoleLog receives the guest's serial console: kernel and agent output.
func (s *Store) ConsoleLog(name string) string {
	return filepath.Join(s.SandboxDir(name), "console.log")
}

// ProxyLogPath is the egress proxy's JSON-lines decision log for a sandbox.
func (s *Store) ProxyLogPath(name string) string {
	return filepath.Join(s.SandboxDir(name), "proxy.log")
}

func (s *Store) SaveSandbox(sb Sandbox) error {
	if err := ValidName(sb.Name); err != nil {
		return err
	}
	return writeJSON(filepath.Join(s.SandboxDir(sb.Name), "sandbox.json"), sb)
}

func (s *Store) GetSandbox(name string) (Sandbox, error) {
	var sb Sandbox
	if err := ValidName(name); err != nil {
		return sb, err
	}
	err := readJSON(filepath.Join(s.SandboxDir(name), "sandbox.json"), &sb)
	if errors.Is(err, os.ErrNotExist) {
		return sb, fmt.Errorf("sandbox %q: %w", name, ErrNotFound)
	}
	return sb, err
}

func (s *Store) ListSandboxes() ([]Sandbox, error) {
	return list(filepath.Join(s.Root, "sandboxes"), "sandbox.json", func(n string) (Sandbox, error) { return s.GetSandbox(n) })
}

func (s *Store) DeleteSandbox(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	return os.RemoveAll(s.SandboxDir(name))
}

func list[T any](dir, marker string, get func(string) (T, error)) ([]T, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []T
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, e.Name(), marker)); err != nil {
			continue // partially created or foreign directory
		}
		v, err := get(e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil // os.ReadDir returns entries sorted by name
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

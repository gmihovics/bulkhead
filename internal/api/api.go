// Package api defines the JSON types exchanged between the bulkhead CLI and the
// daemon over its unix socket.
package api

import (
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/gmihovics/bulkhead/internal/proxy"
	"github.com/gmihovics/bulkhead/internal/store"
)

// ExecUpgrade is the HTTP Upgrade token for exec streams. After the 101
// response, the client sends one length-prefixed proto.ExecSpec, and the
// connection then carries proto frames.
const ExecUpgrade = "bulkhead-exec"

// ExecUseImageCommand, as the "command" query parameter, substitutes the
// image's ENTRYPOINT+CMD when the exec spec has no argv.
const ExecUseImageCommand = "image"

type CreateRequest struct {
	Name      string       `json:"name"`
	Image     string       `json:"image"`
	Workspace string       `json:"workspace,omitempty"`
	CPUs      int          `json:"cpus,omitempty"`
	MemoryMiB int          `json:"memoryMiB,omitempty"`
	Docker    bool         `json:"docker"`
	Policy    proxy.Policy `json:"policy"`
	User      string       `json:"user,omitempty"`
	// Credentials to grant, by config name. Each one's host is added to
	// the allowlist.
	Credentials []string `json:"credentials,omitempty"`
	// UseImageCredentials grants the image's declared credentials when
	// Credentials is empty.
	UseImageCredentials bool `json:"useImageCredentials,omitempty"`
}

// CredentialChange grants or revokes credentials by config name.
type CredentialChange struct {
	Grant  []string `json:"grant,omitempty"`
	Revoke []string `json:"revoke,omitempty"`
}

// CredentialsResult is a sandbox's credentials after a change.
type CredentialsResult struct {
	Granted []string `json:"granted"`
	// AddedHosts were added to the allowlist because a granted credential
	// targets them.
	AddedHosts []string `json:"addedHosts,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

// DaemonStatus describes the running daemon.
type DaemonStatus struct {
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"startedAt"`
	// Build is the VCS revision the binary was built from, "+dirty" when
	// it had uncommitted changes; empty when unknown.
	Build string `json:"build,omitempty"`
	Home  string `json:"home"` // state directory
	// Service is the service manager running the daemon (launchd,
	// systemd), empty when it was started by hand.
	Service string `json:"service,omitempty"`
}

// ShareRequest creates a share: access to one sandbox (status, egress and
// console logs, terminal) for whoever holds its token.
type ShareRequest struct {
	Sandbox string `json:"sandbox"`
	// Expires is a Go duration ("8h"); empty for the default. Capped.
	Expires string `json:"expires,omitempty"`
	Label   string `json:"label,omitempty"` // who it is for, as a reminder
}

// Share describes a share. Its token is only returned when it is created.
type Share struct {
	ID        string    `json:"id"`
	Sandbox   string    `json:"sandbox"`
	Label     string    `json:"label,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ShareCreated is a new share and its token, shown once.
type ShareCreated struct {
	Share
	Token string `json:"token"`
}

// ShareCheck asks the daemon which share a token opens.
type ShareCheck struct {
	Token string `json:"token"`
}

// ImportedShare is a sandbox someone else shared with you, saved from its
// link. Token is only returned by GET /v1/imports/{id} (for bulkhead-web
// and the CLI to connect with), never in the list.
type ImportedShare struct {
	ID string `json:"id"`
	// Base is where the owner's share listener is reached, e.g.
	// https://mac.tailnet.ts.net.
	Base       string    `json:"base"`
	Token      string    `json:"token,omitempty"`
	Sandbox    string    `json:"sandbox"` // its name on the owner's machine
	Label      string    `json:"label,omitempty"`
	ExpiresAt  time.Time `json:"expiresAt"`
	ImportedAt time.Time `json:"importedAt"`
	// Revoked is set when the owner's listener refused the token; the entry
	// stays, disabled, until it expires or is removed.
	Revoked bool `json:"revoked"`
}

// ImportedShareUpdate marks an imported share as revoked.
type ImportedShareUpdate struct {
	Revoked bool `json:"revoked"`
}

// ParseShareLink splits a share link (https://host/s/#share=TOKEN) into the
// share listener's base URL and the token.
func ParseShareLink(link string) (base, token string, err error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", errors.New("not a share link (expected https://host/s/#share=...)")
	}
	frag, _ := url.ParseQuery(u.Fragment)
	if token = frag.Get("share"); token == "" {
		return "", "", errors.New("the link has no #share=... part; copy the whole link")
	}
	return u.Scheme + "://" + u.Host, token, nil
}

// SecretsResult reports a secret store change (unlock, set, delete). The
// change itself succeeded; Warnings name running sandboxes that could not
// be given the new values.
type SecretsResult struct {
	// Hosts the secret may now be sent to (after a set).
	Hosts    []string `json:"hosts,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// SecretsStatus describes the encrypted secret store. Values are never
// returned by the API.
type SecretsStatus struct {
	Initialized       bool         `json:"initialized"`
	Locked            bool         `json:"locked"`
	Methods           []string     `json:"methods"` // keychain, keyfile, passphrase
	KeychainSupported bool         `json:"keychainSupported"`
	Secrets           []SecretInfo `json:"secrets"`
}

type SecretInfo struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updatedAt"`
	// UsedBy lists the credentials whose value is this secret.
	UsedBy []string `json:"usedBy,omitempty"`
	// Hosts the secret may be sent to; null for a secret from before
	// secrets had hosts that no credential used when it was upgraded.
	Hosts []string `json:"hosts"`
}

// UnlockMethod selects key sources for init, unlock and adding a method.
type UnlockMethod struct {
	Keychain   bool   `json:"keychain,omitempty"`
	KeyFile    string `json:"keyFile,omitempty"` // absolute path, readable by the daemon
	Passphrase string `json:"passphrase,omitempty"`
	// RecoveryKey is generated by the client (see secrets.GenerateRecoveryKey)
	// and shown to the user once; the daemon stores it only as a wrapping.
	RecoveryKey string `json:"recoveryKey,omitempty"`
}

// MethodChange changes how the secret store unlocks: add or replace a method
// (a new recovery key rotates it), or remove one. It must prove the current
// recovery key, so access to the daemon alone cannot create a way to decrypt
// the store elsewhere. Stores without a recovery key cannot change after init.
type MethodChange struct {
	RecoveryKey string       `json:"recoveryKey"` // proof: the current recovery key
	Add         UnlockMethod `json:"add,omitempty"`
	Remove      string       `json:"remove,omitempty"` // keychain, keyfile, passphrase or recovery-key
}

// SecretHostsChange removes hosts a secret may be sent to. Adding hosts
// takes the value (SecretValue), so only someone who knows it can widen
// where it goes.
type SecretHostsChange struct {
	Remove []string `json:"remove"`
}

// SecretValue sets a secret. It is only ever sent to the daemon.
type SecretValue struct {
	Value string `json:"value"`
	// Hosts the secret may be sent to. Empty keeps the current ones, or for
	// a new secret uses the hosts of the credentials that name it.
	Hosts []string `json:"hosts,omitempty"`
}

// CredentialSpec defines a credential whose value comes from the secret
// store. Credentials reading the daemon's environment (valueEnv) can only
// be defined in config.json: unlike secrets, env values carry no hosts of
// their own, so the API must not be able to point them anywhere.
type CredentialSpec struct {
	Name     string            `json:"name"`
	Host     string            `json:"host"`
	Header   string            `json:"header"`
	Secret   string            `json:"secret"`
	Format   string            `json:"format,omitempty"`
	GuestEnv map[string]string `json:"guestEnv,omitempty"`
}

// CredentialResult reports a credential change.
type CredentialResult struct {
	Credential *CredentialInfo `json:"credential,omitempty"`
	// RevokedFrom lists sandboxes a forced delete revoked it from.
	RevokedFrom []string `json:"revokedFrom,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
}

// CredentialInfo describes a configured credential. The secret itself is
// never sent over the API.
type CredentialInfo struct {
	Name     string            `json:"name"`
	Host     string            `json:"host"`
	Header   string            `json:"header"`
	Secret   string            `json:"secret,omitempty"`
	ValueEnv string            `json:"valueEnv,omitempty"`
	Format   string            `json:"format,omitempty"`
	GuestEnv map[string]string `json:"guestEnv,omitempty"` // placeholders, not secrets
	// GrantedTo lists the sandboxes granted it.
	GrantedTo []string `json:"grantedTo"`
	// Source is where the value comes from: "secret NAME" or "env $VAR".
	Source string `json:"source"`
	// Available reports whether the daemon can resolve the value now;
	// Problem says why not.
	Available bool   `json:"available"`
	Problem   string `json:"problem,omitempty"`
}

// PolicyChange edits a sandbox's egress policy. Nil fields are unchanged.
type PolicyChange struct {
	Allow        []string `json:"allow,omitempty"`
	Revoke       []string `json:"revoke,omitempty"`
	AllowAll     *bool    `json:"allowAll,omitempty"`
	AllowPrivate *bool    `json:"allowPrivate,omitempty"`
}

type State string

const (
	StateStopped  State = "stopped"
	StateStarting State = "starting"
	StateRunning  State = "running"
	StateStopping State = "stopping"
)

type SandboxStatus struct {
	store.Sandbox
	State State `json:"state"`
	// Supervisor describes the process running the sandbox, when it runs.
	Supervisor *SupervisorInfo `json:"supervisor,omitempty"`
}

// SupervisorInfo describes a running sandbox's supervisor.
type SupervisorInfo struct {
	PID      int    `json:"pid"`
	Build    string `json:"build,omitempty"`
	Protocol int    `json:"protocol"`
	// Outdated means it was started by a bulkhead with another daemon–
	// supervisor protocol: it keeps working with what it has, but cannot
	// take credential changes until the sandbox is restarted.
	Outdated bool `json:"outdated"`
}

type Error struct {
	Error string `json:"error"`
}

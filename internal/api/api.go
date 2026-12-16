// Package api defines the JSON types exchanged between the bulkhead CLI and the
// daemon over its unix socket.
package api

import (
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
}

// UnlockMethod selects key sources for init, unlock and adding a method.
type UnlockMethod struct {
	Keychain   bool   `json:"keychain,omitempty"`
	KeyFile    string `json:"keyFile,omitempty"` // absolute path, readable by the daemon
	Passphrase string `json:"passphrase,omitempty"`
}

// SecretValue sets a secret. It is only ever sent to the daemon.
type SecretValue struct {
	Value string `json:"value"`
}

// CredentialInfo describes a configured credential. The secret itself is
// never sent over the API.
type CredentialInfo struct {
	Name   string `json:"name"`
	Host   string `json:"host"`
	Header string `json:"header"`
	// Source is where the value comes from: "secret NAME" or "env $VAR".
	Source string `json:"source"`
	// Available reports whether the daemon can resolve the value now.
	Available bool `json:"available"`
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
}

type Error struct {
	Error string `json:"error"`
}

// Package client talks to the bulkhead daemon over its unix socket.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"syscall"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/netutil"
	"github.com/gmihovics/bulkhead/internal/proto"
	"github.com/gmihovics/bulkhead/internal/proxy"
)

var ErrDaemonDown = errors.New("the bulkhead daemon is not running (start it: bulkhead daemon start)")

type Client struct {
	socket string
	http   *http.Client
}

func New(socket string) *Client {
	c := &Client{socket: socket}
	c.http = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx) },
	}}
	return c
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.socket)
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, ErrDaemonDown
	}
	return conn, err
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://bulkhead"+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, ErrDaemonDown) {
			return ErrDaemonDown
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return decodeError(resp)
	}
	if out != nil && resp.StatusCode != http.StatusNoContent {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func decodeError(resp *http.Response) error {
	var e api.Error
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e); err == nil && e.Error != "" {
		return errors.New(e.Error)
	}
	return fmt.Errorf("daemon returned %s", resp.Status)
}

func (c *Client) DaemonStatus(ctx context.Context) (api.DaemonStatus, error) {
	var out api.DaemonStatus
	return out, c.do(ctx, http.MethodGet, "/v1/daemon", nil, &out)
}

// RestartDaemon replaces the daemon with the binary on disk and returns
// the new daemon's pid; running sandboxes are not affected.
func (c *Client) RestartDaemon(ctx context.Context) (int, error) {
	var out api.DaemonStatus
	err := c.do(ctx, http.MethodPost, "/v1/daemon/restart", nil, &out)
	return out.PID, err
}

func (c *Client) CreateShare(ctx context.Context, req api.ShareRequest) (api.ShareCreated, error) {
	var out api.ShareCreated
	return out, c.do(ctx, http.MethodPost, "/v1/shares", req, &out)
}

func (c *Client) Shares(ctx context.Context) ([]api.Share, error) {
	var out []api.Share
	return out, c.do(ctx, http.MethodGet, "/v1/shares", nil, &out)
}

func (c *Client) RevokeShare(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/shares/"+url.PathEscape(id), nil, nil)
}

// CheckShare returns the share a token opens.
func (c *Client) CheckShare(ctx context.Context, token string) (api.Share, error) {
	var out api.Share
	return out, c.do(ctx, http.MethodPost, "/v1/shares/check", api.ShareCheck{Token: token}, &out)
}

func (c *Client) AddImport(ctx context.Context, s api.ImportedShare) (api.ImportedShare, error) {
	var out api.ImportedShare
	return out, c.do(ctx, http.MethodPost, "/v1/imports", s, &out)
}

func (c *Client) Imports(ctx context.Context) ([]api.ImportedShare, error) {
	var out []api.ImportedShare
	return out, c.do(ctx, http.MethodGet, "/v1/imports", nil, &out)
}

// Import returns an imported share with its token.
func (c *Client) Import(ctx context.Context, id string) (api.ImportedShare, error) {
	var out api.ImportedShare
	return out, c.do(ctx, http.MethodGet, "/v1/imports/"+url.PathEscape(id), nil, &out)
}

func (c *Client) MarkImportRevoked(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPatch, "/v1/imports/"+url.PathEscape(id), api.ImportedShareUpdate{Revoked: true}, nil)
}

func (c *Client) RemoveImport(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/imports/"+url.PathEscape(id), nil, nil)
}

// StopDaemon asks the daemon to exit; running sandboxes keep running.
func (c *Client) StopDaemon(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/daemon/stop", nil, nil)
}

func (c *Client) List(ctx context.Context) ([]api.SandboxStatus, error) {
	var out []api.SandboxStatus
	return out, c.do(ctx, http.MethodGet, "/v1/sandboxes", nil, &out)
}

func (c *Client) Get(ctx context.Context, name string) (api.SandboxStatus, error) {
	var out api.SandboxStatus
	return out, c.do(ctx, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(name), nil, &out)
}

func (c *Client) Create(ctx context.Context, req api.CreateRequest) (api.SandboxStatus, error) {
	var out api.SandboxStatus
	return out, c.do(ctx, http.MethodPost, "/v1/sandboxes", req, &out)
}

func (c *Client) Start(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(name)+"/start", nil, nil)
}

func (c *Client) Stop(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(name)+"/stop", nil, nil)
}

func (c *Client) Remove(ctx context.Context, name string, force bool) error {
	return c.do(ctx, http.MethodDelete, fmt.Sprintf("/v1/sandboxes/%s?force=%t", url.PathEscape(name), force), nil, nil)
}

func (c *Client) Policy(ctx context.Context, name string) (proxy.Policy, error) {
	var out proxy.Policy
	return out, c.do(ctx, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(name)+"/policy", nil, &out)
}

func (c *Client) UpdatePolicy(ctx context.Context, name string, change api.PolicyChange) (proxy.Policy, error) {
	var out proxy.Policy
	return out, c.do(ctx, http.MethodPatch, "/v1/sandboxes/"+url.PathEscape(name)+"/policy", change, &out)
}

func (c *Client) Credentials(ctx context.Context) ([]api.CredentialInfo, error) {
	var out []api.CredentialInfo
	return out, c.do(ctx, http.MethodGet, "/v1/credentials", nil, &out)
}

func (c *Client) CreateCredential(ctx context.Context, spec api.CredentialSpec) (api.CredentialResult, error) {
	var out api.CredentialResult
	return out, c.do(ctx, http.MethodPost, "/v1/credentials", spec, &out)
}

func (c *Client) ReplaceCredential(ctx context.Context, name string, spec api.CredentialSpec) (api.CredentialResult, error) {
	var out api.CredentialResult
	return out, c.do(ctx, http.MethodPut, "/v1/credentials/"+url.PathEscape(name), spec, &out)
}

// DeleteCredential removes a credential; force revokes it from sandboxes
// granted it first.
func (c *Client) DeleteCredential(ctx context.Context, name string, force bool) (api.CredentialResult, error) {
	var out api.CredentialResult
	return out, c.do(ctx, http.MethodDelete, fmt.Sprintf("/v1/credentials/%s?force=%t", url.PathEscape(name), force), nil, &out)
}

func (c *Client) UpdateCredentials(ctx context.Context, name string, change api.CredentialChange) (api.CredentialsResult, error) {
	var out api.CredentialsResult
	return out, c.do(ctx, http.MethodPatch, "/v1/sandboxes/"+url.PathEscape(name)+"/credentials", change, &out)
}

// Exec opens an exec stream through the daemon. The local CLI connects to
// the sandbox's supervisor instead (see supervisor.Client.Exec), so its
// sessions survive daemon restarts; this serves other API clients.
func (c *Client) Exec(ctx context.Context, name string, spec proto.ExecSpec, useImageCommand bool) (net.Conn, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	path := "/v1/sandboxes/" + url.PathEscape(name) + "/exec"
	if useImageCommand {
		path += "?command=" + api.ExecUseImageCommand
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://bulkhead"+path, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	stream, resp, err := netutil.Upgrade(conn, req, api.ExecUpgrade)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if stream == nil {
		defer conn.Close()
		return nil, decodeError(resp)
	}
	if err := proto.WriteJSON(stream, spec); err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}

// --- secrets -------------------------------------------------------------

func (c *Client) SecretsStatus(ctx context.Context) (api.SecretsStatus, error) {
	var out api.SecretsStatus
	return out, c.do(ctx, http.MethodGet, "/v1/secrets", nil, &out)
}

func (c *Client) InitSecrets(ctx context.Context, m api.UnlockMethod) error {
	return c.do(ctx, http.MethodPost, "/v1/secrets/init", m, nil)
}

func (c *Client) UnlockSecrets(ctx context.Context, m api.UnlockMethod) (api.SecretsResult, error) {
	var out api.SecretsResult
	return out, c.do(ctx, http.MethodPost, "/v1/secrets/unlock", m, &out)
}

func (c *Client) LockSecrets(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/secrets/lock", nil, nil)
}

// ChangeUnlockMethods adds, replaces or removes unlock methods, proving the
// current recovery key.
func (c *Client) ChangeUnlockMethods(ctx context.Context, m api.MethodChange) error {
	return c.do(ctx, http.MethodPost, "/v1/secrets/methods", m, nil)
}

// SetSecret stores a secret's value. Values can be written but never read
// back through the API.
func (c *Client) SetSecret(ctx context.Context, name, value string, hosts []string) (api.SecretsResult, error) {
	var out api.SecretsResult
	return out, c.do(ctx, http.MethodPut, "/v1/secrets/"+url.PathEscape(name), api.SecretValue{Value: value, Hosts: hosts}, &out)
}

// RemoveSecretHosts narrows the hosts a secret may be sent to.
func (c *Client) RemoveSecretHosts(ctx context.Context, name string, remove []string) (api.SecretsResult, error) {
	var out api.SecretsResult
	return out, c.do(ctx, http.MethodPatch, "/v1/secrets/"+url.PathEscape(name)+"/hosts", api.SecretHostsChange{Remove: remove}, &out)
}

func (c *Client) DeleteSecret(ctx context.Context, name string) (api.SecretsResult, error) {
	var out api.SecretsResult
	return out, c.do(ctx, http.MethodDelete, "/v1/secrets/"+url.PathEscape(name), nil, &out)
}

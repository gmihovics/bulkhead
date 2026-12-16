package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/creds"
	"github.com/gmihovics/bulkhead/internal/netutil"
	"github.com/gmihovics/bulkhead/internal/proto"
)

// ErrNotRunning means no supervisor answers on the socket.
var ErrNotRunning = errors.New("no supervisor running")

// ErrOutdated means the supervisor runs an older build that lacks the
// endpoint; restarting the sandbox starts a current one.
var ErrOutdated = errors.New("supervisor is from an older bulkhead")

// ReadyFDEnv tells `bulkhead supervise` which inherited fd to report
// readiness on; SecretsFDEnv which one carries its initial credential
// values (JSON, then EOF).
const (
	ReadyFDEnv   = "BULKHEAD_READY_FD"
	SecretsFDEnv = "BULKHEAD_SECRETS_FD"
)

// inheritedEnv are the only variables a supervisor gets from its parent.
// Everything else, in particular every credential secret, stays behind.
var inheritedEnv = []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE"}

func supervisorEnv(home string) []string {
	env := []string{"BULKHEAD_HOME=" + home, ReadyFDEnv + "=3", SecretsFDEnv + "=4"}
	for _, k := range inheritedEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// Client talks to one sandbox's supervisor.
type Client struct {
	socket string
	http   *http.Client
}

func NewClient(socket string) *Client {
	c := &Client{socket: socket}
	c.http = &http.Client{Transport: &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx) },
		DisableKeepAlives: true,
	}}
	return c
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.socket)
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, ErrNotRunning // no socket, or one left by a crashed supervisor
	}
	return conn, err
}

func (c *Client) do(ctx context.Context, method, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://supervisor"+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, ErrNotRunning) {
			return ErrNotRunning
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return decodeError(resp)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func decodeError(resp *http.Response) error {
	var e api.Error
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e) == nil && e.Error != "" {
		return errors.New(e.Error)
	}
	return fmt.Errorf("supervisor returned %s", resp.Status)
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var st Status
	return st, c.do(ctx, http.MethodGet, "/status", &st)
}

// Stop powers the sandbox off and waits until its supervisor has exited.
func (c *Client) Stop(ctx context.Context) error {
	if err := c.do(ctx, http.MethodPost, "/stop", nil); err != nil {
		return err
	}
	for {
		if _, err := c.Status(ctx); errors.Is(err, ErrNotRunning) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("supervisor still running after stop: %w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (c *Client) Reload(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/reload", nil)
}

// PushSecrets replaces the supervisor's credential values.
func (c *Client) PushSecrets(ctx context.Context, u SecretUpdate) error {
	body, err := json.Marshal(u)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://supervisor/secrets", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, ErrNotRunning) {
			return ErrNotRunning
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound { // PUT /secrets never returns 404 itself
		return ErrOutdated
	}
	if resp.StatusCode >= 300 {
		return decodeError(resp)
	}
	return nil
}

// DialExec opens an exec session and returns the raw stream; the caller
// sends the ExecSpec. useImageCommand runs the image's command when the
// spec has no argv.
func (c *Client) DialExec(ctx context.Context, useImageCommand bool) (net.Conn, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	path := "http://supervisor/exec"
	if useImageCommand {
		path += "?command=" + api.ExecUseImageCommand
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, path, nil)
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
	return stream, nil
}

// Exec opens an exec session for spec. The returned stream carries frames.
func (c *Client) Exec(ctx context.Context, spec proto.ExecSpec, useImageCommand bool) (net.Conn, error) {
	stream, err := c.DialExec(ctx, useImageCommand)
	if err != nil {
		return nil, err
	}
	if err := proto.WriteJSON(stream, spec); err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}

type SpawnOptions struct {
	Exe       string // the bulkhead binary
	Home      string // BULKHEAD_HOME
	Name      string
	AgentPath string
	// Secrets are the sandbox's credential values, by credential name. They
	// reach the supervisor over a pipe, never its environment or arguments.
	Secrets creds.Values
	LogPath string
	Timeout time.Duration
}

// Spawn starts a detached supervisor and waits for it to report that the
// sandbox booted, or why it did not. The supervisor runs in its own session
// so it outlives the caller.
func Spawn(ctx context.Context, o SpawnOptions) error {
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer readyR.Close()
	logf, err := os.OpenFile(o.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		readyW.Close()
		return err
	}
	secretsR, secretsW, err := os.Pipe()
	if err != nil {
		readyW.Close()
		logf.Close()
		return err
	}
	cmd := exec.Command(o.Exe, "supervise", o.Name, "--agent", o.AgentPath)
	cmd.Env = supervisorEnv(o.Home)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.ExtraFiles = []*os.File{readyW, secretsR} // fds 3 and 4
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	readyW.Close() // the child holds the only copies now
	secretsR.Close()
	logf.Close()
	if err != nil {
		secretsW.Close()
		return fmt.Errorf("start supervisor: %w", err)
	}
	go func() {
		json.NewEncoder(secretsW).Encode(o.Secrets)
		secretsW.Close()
	}()
	go cmd.Wait() // reap it if we outlive it

	type result struct {
		msg map[string]string
		err error
	}
	got := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(readyR).ReadBytes('\n')
		if err != nil {
			got <- result{err: err}
			return
		}
		var msg map[string]string
		err = json.Unmarshal(line, &msg)
		got <- result{msg: msg, err: err}
	}()

	timeout := o.Timeout
	if timeout == 0 {
		timeout = bootTimeout + 30*time.Second
	}
	select {
	case r := <-got:
		if r.err != nil {
			return fmt.Errorf("supervisor exited before reporting: %v\n%s", r.err, logTail(o.LogPath, 10))
		}
		if e := r.msg["error"]; e != "" {
			return errors.New(e)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(timeout):
		return fmt.Errorf("supervisor did not report within %s (see %s)", timeout, o.LogPath)
	}
}

func logTail(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

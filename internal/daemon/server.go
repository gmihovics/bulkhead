package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/egresslog"
	"github.com/gmihovics/bulkhead/internal/logtail"
	"github.com/gmihovics/bulkhead/internal/netutil"
	"github.com/gmihovics/bulkhead/internal/store"
	"github.com/gmihovics/bulkhead/internal/version"
)

// Serve runs the control API on a unix socket that only the owner can use,
// until ctx is done or a client asks it to stop. Only one daemon may serve
// a state directory.
func (d *Daemon) Serve(ctx context.Context, socketPath string) error {
	lock := lockInstance
	if d.takeover {
		lock = func(path string) (func(), error) { return lockInstanceWaiting(path, takeoverTimeout) }
	}
	release, err := lock(d.store.DaemonLock())
	if err != nil {
		return err
	}
	defer release()
	os.Remove(socketPath) // left by a daemon that crashed: nothing holds the lock
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	defer os.Remove(socketPath)
	if err := os.Chmod(socketPath, 0o600); err != nil {
		l.Close()
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d.shutdownMu.Lock()
	d.shutdown = cancel
	d.startedAt = time.Now()
	d.shutdownMu.Unlock()

	srv := &http.Server{Handler: d.Handler()}
	// Sandboxes kept running while no daemon was up; give them current
	// credential values (the environment or store may have changed).
	// Failures are logged by pushAll.
	go d.pushAll(ctx, nil)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		// Let in-flight requests (a stop reply, a sandbox starting) finish.
		sctx, scancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer scancel()
		if err := srv.Shutdown(sctx); err != nil {
			d.log.Warn("requests still running at shutdown", "err", err)
			srv.Close()
		}
	}()
	d.log.Info("listening", "socket", socketPath, "pid", os.Getpid(), "build", version.Build())
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	d.mu.Lock()
	bySupervisor := d.restartBySupervisor
	d.mu.Unlock()
	if bySupervisor {
		d.log.Info("exiting for the service manager to start the new daemon; sandboxes keep running")
		return ErrRestartBySupervisor
	}
	d.log.Info("stopped; sandboxes keep running")
	return nil
}

// Status describes this daemon.
func (d *Daemon) Status() api.DaemonStatus {
	d.shutdownMu.Lock()
	defer d.shutdownMu.Unlock()
	return api.DaemonStatus{PID: os.Getpid(), StartedAt: d.startedAt, Build: version.Build(), Home: d.store.Root, Service: Supervised()}
}

// Shutdown makes Serve return once in-flight requests finish.
func (d *Daemon) Shutdown() {
	d.shutdownMu.Lock()
	defer d.shutdownMu.Unlock()
	if d.shutdown != nil {
		d.log.Info("stop requested")
		d.shutdown()
	}
}

func (d *Daemon) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, r *http.Request) {
		reply(w, d.Status(), nil)
	})
	mux.HandleFunc("GET /v1/daemon/logs", func(w http.ResponseWriter, r *http.Request) {
		d.serveLog(w, r, d.store.DaemonLog())
	})
	mux.HandleFunc("GET /v1/images", func(w http.ResponseWriter, r *http.Request) {
		imgs, err := d.store.ListImages()
		if imgs == nil {
			imgs = []store.Image{}
		}
		reply(w, imgs, err)
	})
	mux.HandleFunc("GET /v1/sandboxes/{name}/egress", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if _, err := d.store.GetSandbox(name); err != nil {
			reply(w, nil, err)
			return
		}
		n, err := lineCount(r)
		if err != nil {
			reply(w, nil, err)
			return
		}
		entries, err := egresslog.Last(d.store.ProxyLogPath(name), n)
		reply(w, entries, err)
	})
	mux.HandleFunc("GET /v1/sandboxes/{name}/logs/{log}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if _, err := d.store.GetSandbox(name); err != nil {
			reply(w, nil, err)
			return
		}
		switch r.PathValue("log") {
		case "supervisor":
			d.serveLog(w, r, d.store.SupervisorLog(name))
		case "console":
			d.serveLog(w, r, d.store.ConsoleLog(name))
		default:
			reply(w, nil, fmt.Errorf("%w: unknown log %q (supervisor or console)", ErrInvalid, r.PathValue("log")))
		}
	})
	// Replaces the daemon with the binary on disk; sandboxes are not affected.
	mux.HandleFunc("POST /v1/daemon/restart", func(w http.ResponseWriter, r *http.Request) {
		pid, err := d.Restart()
		if err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, api.DaemonStatus{PID: pid}, nil)
		w.(http.Flusher).Flush()
		d.Shutdown()
	})
	mux.HandleFunc("GET /v1/shares", func(w http.ResponseWriter, r *http.Request) {
		list, err := d.Shares()
		reply(w, list, err)
	})
	mux.HandleFunc("POST /v1/shares", func(w http.ResponseWriter, r *http.Request) {
		var req api.ShareRequest
		if decode(w, r, &req) {
			res, err := d.CreateShare(req)
			reply(w, res, err)
		}
	})
	mux.HandleFunc("DELETE /v1/shares/{id}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, d.RevokeShare(r.PathValue("id")))
	})
	mux.HandleFunc("GET /v1/imports", func(w http.ResponseWriter, r *http.Request) {
		list, err := d.Imports()
		reply(w, list, err)
	})
	mux.HandleFunc("POST /v1/imports", func(w http.ResponseWriter, r *http.Request) {
		var s api.ImportedShare
		if decode(w, r, &s) {
			res, err := d.AddImport(s)
			reply(w, res, err)
		}
	})
	// With the token: for bulkhead-web and the CLI only, never relayed.
	mux.HandleFunc("GET /v1/imports/{id}", func(w http.ResponseWriter, r *http.Request) {
		s, err := d.Import(r.PathValue("id"))
		reply(w, s, err)
	})
	mux.HandleFunc("PATCH /v1/imports/{id}", func(w http.ResponseWriter, r *http.Request) {
		var u api.ImportedShareUpdate
		if decode(w, r, &u) {
			reply(w, nil, d.UpdateImport(r.PathValue("id"), u))
		}
	})
	mux.HandleFunc("DELETE /v1/imports/{id}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, d.RemoveImport(r.PathValue("id")))
	})
	// For bulkhead-web's share listener: which share a token opens.
	mux.HandleFunc("POST /v1/shares/check", func(w http.ResponseWriter, r *http.Request) {
		var c api.ShareCheck
		if decode(w, r, &c) {
			res, err := d.CheckShare(c.Token)
			reply(w, res, err)
		}
	})
	// Stops the daemon; running sandboxes are not affected.
	mux.HandleFunc("POST /v1/daemon/stop", func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, nil)
		w.(http.Flusher).Flush()
		d.Shutdown()
	})
	mux.HandleFunc("GET /v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		list, err := d.List(r.Context())
		reply(w, list, err)
	})
	mux.HandleFunc("GET /v1/sandboxes/{name}", func(w http.ResponseWriter, r *http.Request) {
		sb, err := d.Get(r.Context(), r.PathValue("name"))
		reply(w, sb, err)
	})
	mux.HandleFunc("POST /v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		var req api.CreateRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		sb, err := d.Create(r.Context(), req)
		reply(w, sb, err)
	})
	mux.HandleFunc("POST /v1/sandboxes/{name}/start", func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, d.Start(r.Context(), r.PathValue("name")))
	})
	mux.HandleFunc("POST /v1/sandboxes/{name}/stop", func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, d.Stop(r.Context(), r.PathValue("name")))
	})
	mux.HandleFunc("DELETE /v1/sandboxes/{name}", func(w http.ResponseWriter, r *http.Request) {
		force := r.URL.Query().Get("force") == "true"
		reply(w, nil, d.Remove(r.Context(), r.PathValue("name"), force))
	})
	mux.HandleFunc("POST /v1/sandboxes/{name}/exec", d.handleExec)
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		st, err := d.SecretsStatus()
		reply(w, st, err)
	})
	mux.HandleFunc("POST /v1/secrets/init", func(w http.ResponseWriter, r *http.Request) {
		var m api.UnlockMethod
		if decode(w, r, &m) {
			reply(w, nil, d.InitSecrets(m))
		}
	})
	mux.HandleFunc("POST /v1/secrets/unlock", func(w http.ResponseWriter, r *http.Request) {
		var m api.UnlockMethod
		if decode(w, r, &m) {
			res, err := d.UnlockSecrets(r.Context(), m)
			reply(w, res, err)
		}
	})
	mux.HandleFunc("POST /v1/secrets/lock", func(w http.ResponseWriter, r *http.Request) {
		d.LockSecrets()
		reply(w, nil, nil)
	})
	mux.HandleFunc("POST /v1/secrets/methods", func(w http.ResponseWriter, r *http.Request) {
		var m api.MethodChange
		if decode(w, r, &m) {
			reply(w, nil, d.ChangeUnlockMethods(m))
		}
	})
	// Values go in, never out: there is no GET for a secret's value.
	mux.HandleFunc("PUT /v1/secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		var v api.SecretValue
		if decode(w, r, &v) {
			res, err := d.SetSecret(r.Context(), r.PathValue("name"), []byte(v.Value), v.Hosts)
			reply(w, res, err)
		}
	})
	mux.HandleFunc("PATCH /v1/secrets/{name}/hosts", func(w http.ResponseWriter, r *http.Request) {
		var c api.SecretHostsChange
		if decode(w, r, &c) {
			res, err := d.RemoveSecretHosts(r.Context(), r.PathValue("name"), c.Remove)
			reply(w, res, err)
		}
	})
	mux.HandleFunc("DELETE /v1/secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		res, err := d.DeleteSecret(r.Context(), r.PathValue("name"))
		reply(w, res, err)
	})
	mux.HandleFunc("GET /v1/credentials", func(w http.ResponseWriter, r *http.Request) {
		list, err := d.Credentials()
		reply(w, list, err)
	})
	mux.HandleFunc("POST /v1/credentials", func(w http.ResponseWriter, r *http.Request) {
		var spec api.CredentialSpec
		if decode(w, r, &spec) {
			res, err := d.CreateCredential(r.Context(), spec)
			reply(w, res, err)
		}
	})
	mux.HandleFunc("PUT /v1/credentials/{name}", func(w http.ResponseWriter, r *http.Request) {
		var spec api.CredentialSpec
		if decode(w, r, &spec) {
			res, err := d.ReplaceCredential(r.Context(), r.PathValue("name"), spec)
			reply(w, res, err)
		}
	})
	mux.HandleFunc("DELETE /v1/credentials/{name}", func(w http.ResponseWriter, r *http.Request) {
		res, err := d.DeleteCredential(r.Context(), r.PathValue("name"), r.URL.Query().Get("force") == "true")
		reply(w, res, err)
	})
	mux.HandleFunc("PATCH /v1/sandboxes/{name}/credentials", func(w http.ResponseWriter, r *http.Request) {
		var change api.CredentialChange
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&change); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		res, err := d.UpdateCredentials(r.Context(), r.PathValue("name"), change)
		reply(w, res, err)
	})
	mux.HandleFunc("GET /v1/sandboxes/{name}/policy", func(w http.ResponseWriter, r *http.Request) {
		pol, err := d.Policy(r.PathValue("name"))
		reply(w, pol, err)
	})
	mux.HandleFunc("PATCH /v1/sandboxes/{name}/policy", func(w http.ResponseWriter, r *http.Request) {
		var change api.PolicyChange
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&change); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		pol, err := d.UpdatePolicy(r.Context(), r.PathValue("name"), change)
		reply(w, pol, err)
	})
	return mux
}

func (d *Daemon) handleExec(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !strings.EqualFold(r.Header.Get("Upgrade"), api.ExecUpgrade) {
		writeError(w, http.StatusBadRequest, errors.New("exec requires Upgrade: "+api.ExecUpgrade))
		return
	}
	if _, err := d.store.GetSandbox(name); err != nil {
		reply(w, nil, err)
		return
	}
	if d.state(r.Context(), name) != api.StateRunning {
		reply(w, nil, fmt.Errorf("sandbox %q %w", name, ErrNotRunning))
		return
	}
	conn, err := netutil.AcceptUpgrade(w, api.ExecUpgrade)
	if err != nil {
		d.log.Error("exec upgrade", "err", err)
		return
	}
	useImageCmd := r.URL.Query().Get("command") == api.ExecUseImageCommand
	// The request context ends with the hijack; the session lives until either side closes.
	d.Exec(context.Background(), name, conn, useImageCmd)
}

const (
	defaultLogLines = 200
	maxLogLines     = 10000
	maxLogBytes     = 4 << 20
)

// lineCount reads ?lines=N (default 200, at most 10000).
func lineCount(r *http.Request) (int, error) {
	v := r.URL.Query().Get("lines")
	if v == "" {
		return defaultLogLines, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > maxLogLines {
		return 0, fmt.Errorf("%w: lines must be 1 to %d", ErrInvalid, maxLogLines)
	}
	return n, nil
}

// serveLog sends the last ?lines= lines of a log file as plain text.
func (d *Daemon) serveLog(w http.ResponseWriter, r *http.Request, path string) {
	n, err := lineCount(r)
	if err != nil {
		reply(w, nil, err)
		return
	}
	b, err := logtail.File(path, n, maxLogBytes)
	if err != nil {
		reply(w, nil, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(b)
}

func reply(w http.ResponseWriter, v any, err error) {
	if err != nil {
		writeError(w, statusFor(err), err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if v == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	json.NewEncoder(w).Encode(v)
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, store.ErrInvalidName):
		return http.StatusBadRequest
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, ErrLocked):
		return http.StatusLocked
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, ErrExists), errors.Is(err, ErrNotRunning), errors.Is(err, ErrRunning), errors.Is(err, ErrInUse):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

// decode reads a JSON body, answering 400 itself when it cannot.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, status int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(api.Error{Error: err.Error()})
}

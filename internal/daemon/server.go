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
	"strings"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/netutil"
	"github.com/gmihovics/bulkhead/internal/store"
)

// Serve runs the control API on a unix socket that only the owner can use.
func (d *Daemon) Serve(ctx context.Context, socketPath string) error {
	os.Remove(socketPath)
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		l.Close()
		return err
	}
	srv := &http.Server{Handler: d.Handler()}
	go func() { <-ctx.Done(); srv.Close() }()
	d.log.Info("listening", "socket", socketPath)
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (d *Daemon) Handler() http.Handler {
	mux := http.NewServeMux()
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
	mux.HandleFunc("GET /v1/credentials", func(w http.ResponseWriter, r *http.Request) {
		list, err := d.Credentials()
		reply(w, list, err)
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
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, ErrExists), errors.Is(err, ErrNotRunning), errors.Is(err, ErrRunning):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

func writeError(w http.ResponseWriter, status int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(api.Error{Error: err.Error()})
}

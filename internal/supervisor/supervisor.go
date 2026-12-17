// Package supervisor runs one sandbox in its own process.
//
// The supervisor owns everything that lives as long as the VM: the VMM (the
// VM itself on macOS, the cloud-hypervisor child on Linux), the egress
// proxy, the boot-config server and the vsock link to the guest agent. It
// runs detached from the daemon, so the daemon can crash, restart or be
// upgraded while sandboxes, and the exec sessions attached to them, keep
// running; a restarted daemon rediscovers them through their control sockets.
//
// Control API (HTTP on the sandbox's supervisor socket):
//
//	GET  /status   state and pid
//	POST /stop     power the guest off and exit
//	POST /reload   re-read sandbox.json and config.json into the live proxy
//	PUT  /secrets  replace this sandbox's credential values (from the daemon)
//	POST /exec     upgrade to an exec session (the CLI connects here directly)
package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/creds"
	"github.com/gmihovics/bulkhead/internal/netutil"
	"github.com/gmihovics/bulkhead/internal/proto"
	"github.com/gmihovics/bulkhead/internal/proxy"
	"github.com/gmihovics/bulkhead/internal/store"
	"github.com/gmihovics/bulkhead/internal/version"
	"github.com/gmihovics/bulkhead/internal/vmm"
)

// ErrAlreadyRunning means another supervisor holds the sandbox's lock.
var ErrAlreadyRunning = errors.New("sandbox already has a supervisor")

const (
	StateStarting = "starting"
	StateRunning  = "running"
	StateStopping = "stopping"
)

type Status struct {
	State     string    `json:"state"`
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"startedAt"`
	// Protocol is version.SupervisorProtocol of the bulkhead that started
	// this supervisor; 0 from supervisors that predate it.
	Protocol int    `json:"protocol"`
	Build    string `json:"build,omitempty"`
}

type Options struct {
	Store     *store.Store
	Name      string
	AgentPath string
	Log       *slog.Logger
	// Ready, if set, receives one JSON line once boot succeeds or fails.
	Ready io.WriteCloser
	// Secrets are the header values for this sandbox's granted credentials,
	// by credential name, as delivered by the daemon. The supervisor holds
	// nothing else: it starts with a scrubbed environment.
	Secrets creds.Values
}

// SecretUpdate replaces a supervisor's credential values. Values not listed
// are dropped (a revoked grant), except names in Keep, whose current value
// is retained: the daemon sends those when it cannot resolve a value right
// now (for example while its secret store is locked).
type SecretUpdate struct {
	Values creds.Values `json:"values"`
	Keep   []string     `json:"keep,omitempty"`
}

type supervisor struct {
	o         Options
	log       *slog.Logger
	startedAt time.Time

	// ctx scopes the per-sandbox services (proxy, config server).
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	vm       vmm.VM       // set once the guest agent answers
	proxy    *proxy.Proxy // set once the proxy exists, before vm
	stopping bool

	// ca is this sandbox's proxy CA; its key lives only in this process.
	// trusted is the CA certificate the guest was last given, and trust
	// the rest of what it trusts.
	ca      *proxy.CA
	trusted string
	trust   proto.Trust

	stopOnce sync.Once
	stopErr  error

	valuesMu sync.RWMutex
	values   creds.Values
}

// Run boots the sandbox and serves its control socket until the VM exits.
// Cancelling ctx (SIGTERM) shuts the guest down gracefully.
func Run(ctx context.Context, o Options) error {
	err := run(ctx, o)
	if err != nil && o.Ready != nil {
		report(o.Ready, err)
	}
	return err
}

func run(ctx context.Context, o Options) error {
	lock, err := acquireLock(o.Store.SupervisorLock(o.Name), 5*time.Second)
	if err != nil {
		return err
	}
	defer lock.Close() // releases the lock last, after the socket is gone

	sockPath := o.Store.SupervisorSocket(o.Name)
	os.Remove(sockPath) // left by a supervisor that crashed; we hold the lock
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		return err
	}
	defer os.Remove(sockPath)
	if err := os.Chmod(sockPath, 0o600); err != nil {
		l.Close()
		return err
	}

	s := &supervisor{o: o, log: o.Log, startedAt: time.Now().UTC(), values: creds.Values{}}
	for k, v := range o.Secrets {
		s.values[k] = v
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()

	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(l)
	defer func() {
		// Let an in-flight /stop finish its response before the socket goes.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdownCtx)
	}()

	if err := s.boot(ctx); err != nil {
		return err
	}
	if o.Ready != nil {
		report(o.Ready, nil)
	}
	s.log.Info("running", "pid", os.Getpid())

	select {
	case <-s.vm.Done():
	case <-ctx.Done():
		s.log.Info("signal received; shutting down guest")
		if err := s.stop(context.Background()); err != nil {
			s.log.Error("shutdown", "err", err)
		}
	}
	<-s.vm.Done()
	if err := s.vm.Err(); err != nil {
		s.log.Error("VM exited", "err", err)
	} else {
		s.log.Info("VM stopped")
	}
	return nil
}

func report(w io.WriteCloser, err error) {
	msg := map[string]string{}
	if err != nil {
		msg["error"] = err.Error()
	}
	json.NewEncoder(w).Encode(msg)
	w.Close()
}

// acquireLock takes an exclusive lock on path, waiting briefly for a
// supervisor that is still exiting. The kernel releases it if we crash.
func acquireLock(path string, wait time.Duration) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, ErrAlreadyRunning
			}
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *supervisor) status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{State: StateStarting, PID: os.Getpid(), StartedAt: s.startedAt,
		Protocol: version.SupervisorProtocol, Build: version.Build()}
	switch {
	case s.stopping:
		st.State = StateStopping
	case s.vm != nil:
		st.State = StateRunning
	}
	return st
}

func (s *supervisor) runningVM() (vmm.VM, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vm == nil || s.stopping {
		return nil, errors.New("sandbox is not running")
	}
	return s.vm, nil
}

// stop powers the guest off once; concurrent callers share the result.
func (s *supervisor) stop(ctx context.Context) error {
	vm, err := s.runningVM()
	if err != nil {
		return err
	}
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopping = true
		s.mu.Unlock()
		s.stopErr = s.shutdown(ctx, vm)
	})
	return s.stopErr
}

func (s *supervisor) reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proxy == nil {
		return nil // boot re-reads the store when it attaches the proxy
	}
	return s.syncProxy(s.proxy)
}

// lookup serves credential values to the proxy, per request, only for the
// host each value is bound to.
func (s *supervisor) lookup(credential, host string) (string, bool) {
	s.valuesMu.RLock()
	defer s.valuesMu.RUnlock()
	return s.values.Get(credential, host)
}

// updateSecrets applies an update from the daemon and resyncs the proxy,
// which also cuts sessions whose credentials came or went.
func (s *supervisor) updateSecrets(u SecretUpdate) error {
	next := make(creds.Values, len(u.Values)+len(u.Keep))
	s.valuesMu.Lock()
	for _, k := range u.Keep {
		if v, ok := s.values[k]; ok {
			next[k] = v
		}
	}
	for k, v := range u.Values {
		next[k] = v
	}
	s.values = next
	s.valuesMu.Unlock()
	return s.reload()
}

func (s *supervisor) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.status())
	})
	mux.HandleFunc("POST /stop", func(w http.ResponseWriter, r *http.Request) {
		if s.status().State == StateStarting {
			writeError(w, http.StatusConflict, errors.New("sandbox is still starting"))
			return
		}
		if err := s.stop(r.Context()); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /secrets", func(w http.ResponseWriter, r *http.Request) {
		var u SecretUpdate
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&u); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if err := s.updateSecrets(u); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /reload", func(w http.ResponseWriter, r *http.Request) {
		if err := s.reload(); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /exec", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.runningVM(); err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
		client, err := netutil.AcceptUpgrade(w, api.ExecUpgrade)
		if err != nil {
			s.log.Error("exec upgrade", "err", err)
			return
		}
		s.exec(client, r.URL.Query().Get("command") == api.ExecUseImageCommand)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, api.Error{Error: err.Error()})
}

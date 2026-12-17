package daemon

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

// RestartFDEnv tells a daemon started by Restart which inherited fd to
// report readiness on. The daemon that started it then exits, releasing
// the instance lock its successor is waiting for.
const RestartFDEnv = "BULKHEAD_RESTART_FD"

// RestartCheckEnv makes a daemon started by Restart only initialize,
// report, and exit: under a service manager the old daemon then exits
// non-zero and the service manager starts the new binary itself.
const RestartCheckEnv = "BULKHEAD_RESTART_CHECK"

// ServiceEnv names the service manager running the daemon (launchd or
// systemd); set by the unit `bulkhead daemon install` writes.
const ServiceEnv = "BULKHEAD_SERVICE"

// ErrRestartBySupervisor is returned by Serve after a restart under a
// service manager: exiting with an error makes it start the new binary.
var ErrRestartBySupervisor = errors.New("restarting: the service manager starts the new daemon")

const (
	// restartReadyTimeout bounds how long the old daemon waits for its
	// successor to initialize (it may be waiting on a Keychain prompt).
	restartReadyTimeout = 30 * time.Second
	// takeoverTimeout bounds how long a successor waits for the lock.
	takeoverTimeout = 60 * time.Second
)

// TakeOver reads RestartFDEnv: if this daemon was started by Restart, it
// returns a function that reports readiness to the old daemon, and Serve
// waits for the old daemon's lock instead of failing.
func (d *Daemon) TakeOver() (ready func(), checkOnly bool, err error) {
	v := os.Getenv(RestartFDEnv)
	if v == "" {
		return func() {}, false, nil
	}
	os.Unsetenv(RestartFDEnv)
	checkOnly = os.Getenv(RestartCheckEnv) != ""
	os.Unsetenv(RestartCheckEnv)
	fd, err := strconv.Atoi(v)
	if err != nil {
		return nil, false, fmt.Errorf("%s=%q: %w", RestartFDEnv, v, err)
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "restart")
	d.takeover = true
	return func() {
		fmt.Fprintln(f, "ready")
		f.Close()
	}, checkOnly, nil
}

// Supervised reports the service manager running this daemon, if any.
func Supervised() string { return os.Getenv(ServiceEnv) }

// Restart replaces this daemon with a new one running the binary on disk
// with the same arguments, so an upgraded build takes over. Sandboxes are
// not affected. The successor reports once it has initialized; only then
// does this daemon shut down. If it fails, this daemon keeps running and
// returns the error. It returns the successor's pid, or 0 under a service
// manager: there the successor only checks that the new binary starts, and
// the service manager runs the new daemon once this one exits non-zero.
func (d *Daemon) Restart() (int, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	logf, err := os.OpenFile(d.store.DaemonLog(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		w.Close()
		return 0, err
	}
	// The daemon's own environment: valueEnv credentials read it.
	cmd := exec.Command(d.exe, os.Args[1:]...)
	cmd.Env = append(os.Environ(), RestartFDEnv+"=3")
	if Supervised() != "" {
		cmd.Env = append(cmd.Env, RestartCheckEnv+"=1")
	}
	cmd.ExtraFiles = []*os.File{w}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	w.Close()
	logf.Close()
	if err != nil {
		return 0, fmt.Errorf("start the new daemon: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	ready := make(chan bool, 1)
	go func() {
		line, _ := bufio.NewReader(r).ReadString('\n')
		ready <- line == "ready\n"
	}()

	select {
	case ok := <-ready:
		if ok {
			if Supervised() != "" {
				d.log.Info("restarting: the new binary starts; handing over to the service manager", "service", Supervised())
				d.mu.Lock()
				d.restartBySupervisor = true
				d.mu.Unlock()
				return 0, nil
			}
			d.log.Info("restarting: a new daemon is taking over", "pid", cmd.Process.Pid)
			return cmd.Process.Pid, nil
		}
		// The pipe closed without a report: it is exiting.
		err = errors.New("the new daemon exited during startup")
	case <-time.After(restartReadyTimeout):
		err = fmt.Errorf("the new daemon did not start within %s (waiting for a Keychain prompt?)", restartReadyTimeout)
	}
	cmd.Process.Kill()
	select {
	case werr := <-exited:
		if werr != nil {
			err = fmt.Errorf("%w (%v)", err, werr)
		}
	case <-time.After(5 * time.Second):
	}
	d.log.Warn("restart failed; this daemon keeps running", "err", err)
	return 0, fmt.Errorf("%w; still running the current daemon, see %s", err, d.store.DaemonLog())
}

// lockInstanceWaiting is lockInstance, retried until the daemon being
// replaced releases the lock.
func lockInstanceWaiting(path string, timeout time.Duration) (func(), error) {
	deadline := time.Now().Add(timeout)
	for {
		release, err := lockInstance(path)
		if !errors.Is(err, ErrAlreadyRunning) || time.Now().After(deadline) {
			return release, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

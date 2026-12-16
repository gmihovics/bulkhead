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
func (d *Daemon) TakeOver() (ready func(), err error) {
	v := os.Getenv(RestartFDEnv)
	if v == "" {
		return func() {}, nil
	}
	os.Unsetenv(RestartFDEnv)
	fd, err := strconv.Atoi(v)
	if err != nil {
		return nil, fmt.Errorf("%s=%q: %w", RestartFDEnv, v, err)
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "restart")
	d.takeover = true
	return func() {
		fmt.Fprintln(f, "ready")
		f.Close()
	}, nil
}

// Restart replaces this daemon with a new one running the binary on disk
// with the same arguments, so an upgraded build takes over. Sandboxes are
// not affected. The successor reports once it has initialized; only then
// does this daemon shut down. If it fails, this daemon keeps running and
// returns the error. It returns the successor's pid.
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

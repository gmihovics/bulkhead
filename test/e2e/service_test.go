//go:build e2e

package e2e

import (
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The daemon as a login service (launchd): restarted after a crash and by
// `daemon restart`, left stopped by `daemon stop`, started again through
// launchd by `daemon start`; sandboxes run on throughout.
func TestDaemonLoginService(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("launchd only; the systemd unit is not validated yet")
	}
	name := sandbox(t, "")
	mustCLI(t, "start", name)

	if err := daemon.stop(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cli(t, "", "daemon", "uninstall")
		cli(t, "", "daemon", "stop")
		var err error
		if daemon, err = startDaemon(testStore); err != nil {
			t.Fatalf("restart the harness daemon: %v", err)
		}
	})

	if out := mustCLI(t, "daemon", "install"); !strings.Contains(out, "starts at login") {
		t.Fatalf("install: %s", out)
	}
	st := mustCLI(t, "daemon", "status")
	if !strings.Contains(st, "run by launchd") || !strings.Contains(st, "at login:     yes") {
		t.Fatalf("status after install:\n%s", st)
	}
	pid := pidIn(t, st)

	// A crash: launchd starts it again (after its throttle interval).
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	pid = waitForNewDaemon(t, pid, 40*time.Second)
	if out := strings.TrimSpace(mustCLI(t, "exec", name, "--", "echo", "ok")); out != "ok" {
		t.Errorf("exec after the crash: %q", out)
	}

	// A restart under launchd: the new daemon is still run by launchd.
	out := mustCLI(t, "daemon", "restart")
	if !strings.Contains(out, "restarted") || pidIn(t, out) == pid {
		t.Fatalf("restart: %s", out)
	}
	if st := mustCLI(t, "daemon", "status"); !strings.Contains(st, "run by launchd") {
		t.Errorf("after restart, the daemon should still be run by launchd:\n%s", st)
	}

	// Stop: launchd must leave it stopped (wait out its throttle interval).
	mustCLI(t, "daemon", "stop")
	time.Sleep(12 * time.Second)
	if r := cli(t, "", "daemon", "status"); r.code != 3 {
		t.Fatalf("launchd restarted a daemon that was stopped on purpose:\n%s", r)
	}
	// Start goes through launchd.
	if out := mustCLI(t, "daemon", "start"); !strings.Contains(out, "login service") {
		t.Errorf("start with a login service installed: %s", out)
	}
	if st := mustCLI(t, "daemon", "status"); !strings.Contains(st, "run by launchd") {
		t.Errorf("after start:\n%s", st)
	}

	// Uninstall stops it; the sandbox keeps running.
	if out := mustCLI(t, "daemon", "uninstall"); !strings.Contains(out, "removed") {
		t.Errorf("uninstall: %s", out)
	}
	if r := cli(t, "", "daemon", "status"); r.code != 3 || !strings.Contains(r.stdout, "not running") {
		t.Errorf("after uninstall: %s", r)
	}
	if out := strings.TrimSpace(mustCLI(t, "exec", name, "--", "echo", "still")); out != "still" {
		t.Errorf("sandbox after uninstall: %q", out)
	}
}

func waitForNewDaemon(t *testing.T, old int, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if r := cli(t, "", "daemon", "status"); r.code == 0 {
			if pid := pidIn(t, r.stdout); pid != old {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no new daemon within %s after pid %s went away", timeout, strconv.Itoa(old))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

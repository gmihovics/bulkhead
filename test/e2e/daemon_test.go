//go:build e2e

package e2e

import (
	"context"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gmihovics/bulkhead/internal/client"
	"github.com/gmihovics/bulkhead/internal/version"
)

var pidRE = regexp.MustCompile(`pid (\d+)`)

func pidIn(t *testing.T, s string) int {
	t.Helper()
	m := pidRE.FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("no pid in %q", s)
	}
	pid, _ := strconv.Atoi(m[1])
	return pid
}

// daemon start/stop/status/logs, with a sandbox running throughout: it must
// survive the daemon stopping, and a second daemon must not take over the
// first one's socket.
func TestDaemonLifecycle(t *testing.T) {
	name := sandbox(t, "")
	mustCLI(t, "start", name)

	if err := daemon.stop(); err != nil {
		t.Fatal(err)
	}
	// Give the harness its foreground daemon back, whatever happens here.
	t.Cleanup(func() {
		cli(t, "", "daemon", "stop")
		var err error
		if daemon, err = startDaemon(testStore); err != nil {
			t.Fatalf("restart the harness daemon: %v", err)
		}
	})

	if r := cli(t, "", "daemon", "status"); r.code != 3 || !strings.Contains(r.stdout, "not running") {
		t.Errorf("status with no daemon must say so and exit 3: %s", r)
	}
	if r := cli(t, "", "daemon", "stop"); r.code != 0 || !strings.Contains(r.stdout, "not running") {
		t.Errorf("stop with no daemon: %s", r)
	}

	out := mustCLI(t, "daemon", "start", "--debug")
	if !strings.Contains(out, "daemon started") {
		t.Fatalf("start: %s", out)
	}
	pid := pidIn(t, out)
	if r := mustCLI(t, "daemon", "start"); !strings.Contains(r, "already running") || pidIn(t, r) != pid {
		t.Errorf("a second start must leave the running daemon alone: %s", r)
	}
	// A second daemon must refuse rather than replace the socket.
	if r := cli(t, "", "daemon", "run"); r.code == 0 || !strings.Contains(r.stderr, "already running (pid "+strconv.Itoa(pid)+")") {
		t.Errorf("daemon run while one is running: %s", r)
	}

	st := mustCLI(t, "daemon", "status")
	for _, want := range []string{"running (pid " + strconv.Itoa(pid), "1 running", name, "secrets:", "credentials:"} {
		if !strings.Contains(st, want) {
			t.Errorf("status lacks %q:\n%s", want, st)
		}
	}
	// Its supervisor speaks the current protocol.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := client.New(testStore.SocketPath()).Get(ctx, name)
	if err != nil || got.Supervisor == nil || got.Supervisor.Protocol != version.SupervisorProtocol || got.Supervisor.Outdated {
		t.Errorf("supervisor info: %+v %v", got.Supervisor, err)
	}
	if strings.Contains(mustCLI(t, "ls"), "older bulkhead") {
		t.Error("a current sandbox must not be flagged as outdated")
	}

	// The started daemon serves the sandbox it adopted.
	if out := mustCLI(t, "exec", name, "--", "echo", "ok"); strings.TrimSpace(out) != "ok" {
		t.Errorf("exec: %q", out)
	}

	logs := mustCLI(t, "daemon", "logs", "-n", "500")
	if !strings.Contains(logs, "listening") || !strings.Contains(logs, "pid="+strconv.Itoa(pid)) {
		t.Errorf("logs lack the started daemon's startup line:\n%s", logs)
	}
	if n := strings.Count(mustCLI(t, "daemon", "logs", "-n", "2"), "\n"); n != 2 {
		t.Errorf("logs -n 2 printed %d lines", n)
	}

	// Restart: a new process takes over; the sandbox is untouched.
	out = mustCLI(t, "daemon", "restart")
	newPID := pidIn(t, out)
	if !strings.Contains(out, "restarted") || newPID == pid {
		t.Fatalf("restart: %s", out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("old daemon %d still running after restart", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st := mustCLI(t, "daemon", "status"); !strings.Contains(st, "pid "+strconv.Itoa(newPID)) || !strings.Contains(st, "1 running") {
		t.Errorf("status after restart:\n%s", st)
	}
	if out := mustCLI(t, "exec", name, "--", "echo", "ok"); strings.TrimSpace(out) != "ok" {
		t.Errorf("exec after restart: %q", out)
	}
	pid = newPID

	if out := mustCLI(t, "daemon", "stop"); !strings.Contains(out, "stopped") {
		t.Errorf("stop: %s", out)
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Errorf("daemon pid %d still exists after stop returned", pid)
	}
	if _, err := os.Stat(testStore.SocketPath()); !os.IsNotExist(err) {
		t.Errorf("socket left behind after stop: %v", err)
	}
	if r := cli(t, "", "daemon", "status"); r.code != 3 {
		t.Errorf("status after stop: %s", r)
	}
	// Sandboxes outlive the daemon.
	deadline = time.Now().Add(10 * time.Second)
	for {
		out := strings.TrimSpace(mustCLI(t, "exec", name, "--", "echo", "still"))
		if out == "still" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sandbox not usable after daemon stop: %q", out)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

//go:build e2e

package e2e

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gmihovics/bulkhead/internal/client"
	"github.com/gmihovics/bulkhead/internal/proto"
)

// supervisorPID finds the supervisor process for a sandbox.
func supervisorPID(t *testing.T, name string) int {
	t.Helper()
	out, err := exec.Command("pgrep", "-f", "supervise "+name+" --agent").Output()
	if err != nil {
		t.Fatalf("no supervisor process for %s: %v", name, err)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 1 {
		t.Fatalf("want exactly one supervisor for %s, found pids %v", name, fields)
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

func waitForState(t *testing.T, name, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := state(t, name)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s state = %s after %s, want %s", name, got, timeout, want)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestSandboxSurvivesDaemonCrash(t *testing.T) {
	name := sandbox(t, "", "--allow", "example.com")
	bootID := mustSh(t, name, "cat /proc/sys/kernel/random/boot_id")
	mustSh(t, name, "echo still-here > /run/e2e-marker") // tmpfs: gone on any reboot
	pid := supervisorPID(t, name)

	// An attached session that spans the crash must finish normally.
	session := make(chan result, 1)
	go func() {
		session <- cli(t, "", "exec", name, "--", "sh", "-c", "sleep 4; echo session-survived; exit 3")
	}()
	time.Sleep(time.Second)

	if err := daemon.crash(); err != nil {
		t.Fatal(err)
	}
	// With no daemon at all, the supervisor and VM must still be alive...
	time.Sleep(time.Second)
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("supervisor died with the daemon: %v", err)
	}
	// ...and new sessions work too: exec does not need the daemon.
	if got := mustSh(t, name, "echo no-daemon-needed"); got != "no-daemon-needed" {
		t.Errorf("exec with the daemon down = %q", got)
	}
	select {
	case r := <-session:
		if r.code != 3 || strings.TrimSpace(r.stdout) != "session-survived" {
			t.Errorf("session across the daemon crash: %s", r)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("session attached during the crash never finished")
	}
	var err error
	if daemon, err = startDaemon(testStore); err != nil {
		t.Fatal(err)
	}

	if got := state(t, name); got != "running" {
		t.Fatalf("restarted daemon reports %s as %s", name, got)
	}
	if got := mustSh(t, name, "cat /proc/sys/kernel/random/boot_id; cat /run/e2e-marker"); got != bootID+"\nstill-here" {
		t.Fatalf("guest rebooted or lost state across the daemon crash:\n%s", got)
	}
	if supervisorPID(t, name) != pid {
		t.Error("supervisor was replaced; it should have been adopted")
	}
	// The proxy lives in the supervisor: enforcement never stopped.
	if got := mustSh(t, name, "curl -s -o /dev/null -w '%{http_code}' https://example.com/"); got != "200" {
		t.Errorf("allowed host after daemon crash = %s", got)
	}
	if got := mustSh(t, name, "curl -s -o /dev/null -w '%{http_code}' http://github.com/"); got != "403" {
		t.Errorf("denied host after daemon crash = %s, want 403", got)
	}
	// The new daemon can still change the running sandbox's policy.
	mustCLI(t, "policy", "allow", name, "github.com")
	if got := mustSh(t, name, "curl -s -o /dev/null -w '%{http_code}' http://github.com/"); got == "403" {
		t.Error("policy change from the restarted daemon did not reach the running sandbox")
	}

	mustCLI(t, "stop", name)
	if got := state(t, name); got != "stopped" {
		t.Errorf("after stop: %s", got)
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Error("supervisor still running after stop")
	}
}

// API clients that cannot reach supervisor sockets exec through the daemon,
// which relays the session unchanged.
func TestExecRelayedThroughDaemon(t *testing.T) {
	name := sandbox(t, "", "--user", "tester")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := client.New(testStore.SocketPath()).Exec(ctx, name,
		proto.ExecSpec{Argv: []string{"sh", "-c", "id -un; echo err >&2; exit 5"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fw := proto.NewFrameWriter(conn)
	fw.Write(proto.FrameCloseStdin, nil)
	var stdout, stderr strings.Builder
	for {
		typ, data, err := proto.ReadFrame(conn)
		if err != nil {
			t.Fatalf("relay ended without an exit frame: %v", err)
		}
		switch typ {
		case proto.FrameStdout:
			stdout.Write(data)
		case proto.FrameStderr:
			stderr.Write(data)
		case proto.FrameError:
			t.Fatalf("relay error: %s", data)
		case proto.FrameExit:
			// The supervisor applied the sandbox's default user.
			if code := proto.DecodeExit(data); code != 5 || stdout.String() != "tester\n" || stderr.String() != "err\n" {
				t.Errorf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
			return
		}
	}
}

func TestSupervisorCrashAndRestart(t *testing.T) {
	name := sandbox(t, "")

	// The lock admits one supervisor per sandbox, however it is started.
	cmd := exec.Command(cliBin, "supervise", name, "--agent", "/nonexistent")
	cmd.Env = append(cmd.Environ(), "BULKHEAD_HOME="+home)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "already has a supervisor") {
		t.Errorf("second supervisor should be refused: %v\n%s", err, out)
	}

	pid := supervisorPID(t, name)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	// The VM dies with its supervisor and the daemon notices.
	waitForState(t, name, "stopped", 10*time.Second)

	// Stale socket and lock from the crash must not block a fresh start.
	mustCLI(t, "start", name)
	if got := mustSh(t, name, "echo ok"); got != "ok" {
		t.Errorf("exec after restart = %q", got)
	}
	if supervisorPID(t, name) == pid {
		t.Error("expected a new supervisor process")
	}
}

func TestStopIsGracefulOnSIGTERM(t *testing.T) {
	name := sandbox(t, "")
	pid := supervisorPID(t, name)
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitForState(t, name, "stopped", 40*time.Second)
	console := readConsole(t, name)
	if !strings.Contains(console, "bulkhead-agent: shutting down") {
		t.Errorf("SIGTERM should power the guest off cleanly; console:\n%s", tail(console, 15))
	}
}

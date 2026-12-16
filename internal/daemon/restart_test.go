package daemon

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gmihovics/bulkhead/internal/store"
)

func restartDaemon(t *testing.T, script string) *Daemon {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "fake-bulkhead")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return &Daemon{store: st, exe: exe, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestRestartWaitsForTheSuccessor(t *testing.T) {
	// A successor that initializes, reports, and then runs.
	d := restartDaemon(t, `test "$BULKHEAD_RESTART_FD" = 3 || exit 9; echo ready >&3; exec sleep 5`)
	pid, err := d.Restart()
	if err != nil || pid == 0 {
		t.Fatalf("Restart = %d, %v", pid, err)
	}
	p, _ := os.FindProcess(pid)
	p.Kill()
}

// A successor that fails must leave the current daemon in charge.
func TestRestartKeepsRunningWhenTheSuccessorFails(t *testing.T) {
	d := restartDaemon(t, `echo "guest agent: not found" >&2; exit 1`)
	if _, err := d.Restart(); err == nil || !strings.Contains(err.Error(), "still running the current daemon") {
		t.Fatalf("Restart with a failing successor: %v", err)
	}
	log, _ := os.ReadFile(d.store.DaemonLog())
	if !strings.Contains(string(log), "guest agent: not found") {
		t.Errorf("the successor's output should be in daemon.log:\n%s", log)
	}
}

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/client"
	"github.com/gmihovics/bulkhead/internal/daemon"
	"github.com/gmihovics/bulkhead/internal/logtail"
)

const (
	daemonStartTimeout = 30 * time.Second
	// daemonStopTimeout exceeds the daemon's own wait for in-flight requests.
	daemonStopTimeout = 45 * time.Second
	// The log is rotated to daemon.log.1 at start once it is this big.
	daemonLogMaxBytes = 10 << 20
)

func daemonCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Start, stop and inspect the background daemon",
		Long: "The daemon is the control plane the CLI talks to. Sandboxes have their own\n" +
			"supervisors and keep running while it is stopped or restarted.\n\n" +
			"Credentials with valueEnv read the daemon's environment, which `daemon\n" +
			"start` inherits from the shell it is run in.",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(daemonRunCmd(), daemonStartCmd(), daemonStopCmd(), daemonRestartCmd(), daemonStatusCmd(a), daemonLogsCmd(),
		daemonInstallCmd(), daemonUninstallCmd())
	return cmd
}

// daemonFlags are passed from `daemon start` to the `daemon run` it starts.
type daemonFlags struct {
	debug     bool
	agentPath string
}

func (f *daemonFlags) register(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&f.debug, "debug", false, "verbose logging")
	cmd.Flags().StringVar(&f.agentPath, "agent", "", "linux bulkhead-agent binary to boot guests with (default: next to bulkhead)")
}

func daemonRunCmd() *cobra.Command {
	var f daemonFlags
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the daemon in the foreground, logging to stderr",
		Long: "Run the daemon in the foreground, logging to stderr, until interrupted.\n" +
			"For service managers (launchd, systemd) and debugging; `daemon start`\n" +
			"runs it in the background.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			level := slog.LevelInfo
			if f.debug {
				level = slog.LevelDebug
			}
			log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
			s, err := openStore()
			if err != nil {
				return err
			}
			agentPath := f.agentPath
			if agentPath == "" {
				if agentPath, err = defaultAgentPath(runtime.GOARCH); err != nil {
					return err
				}
			}
			d, err := daemon.New(s, log, agentPath)
			if err != nil {
				return err
			}
			// Started by `daemon restart`: tell the old daemon we are up.
			ready, checkOnly, err := d.TakeOver()
			if err != nil {
				return err
			}
			ready()
			if checkOnly {
				return nil // the service manager starts the real successor
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			// Sandboxes have their own supervisors and keep running after
			// the daemon exits; `bulkhead stop` stops them.
			return d.Serve(ctx, s.SocketPath())
		},
	}
	f.register(cmd)
	return cmd
}

func daemonStartCmd() *cobra.Command {
	var f daemonFlags
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start the daemon in the background",
		Long: "Start the daemon in the background, logging to daemon.log in the state\n" +
			"directory, and wait until it answers. Does nothing if it is running.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := openStore()
			if err != nil {
				return err
			}
			c := client.New(s.SocketPath())
			ctx := cmd.Context()
			if st, err := c.DaemonStatus(ctx); err == nil {
				fmt.Printf("the daemon is already running (pid %d)\n", st.PID)
				return nil
			} else if !errors.Is(err, client.ErrDaemonDown) {
				return err
			}
			// Installed as a login service: start it there, so it stays managed.
			if _, ok := serviceInstalled(serviceName(s.Root)); ok {
				if err := startService(serviceName(s.Root)); err != nil {
					return err
				}
				if err := waitForDaemon(cmd, c); err != nil {
					return err
				}
				st, _ := c.DaemonStatus(ctx)
				fmt.Printf("daemon started by the login service (pid %d); logs: bulkhead daemon logs\n", st.PID)
				return nil
			}

			logPath := s.DaemonLog()
			if fi, err := os.Stat(logPath); err == nil && fi.Size() > daemonLogMaxBytes {
				if err := os.Rename(logPath, logPath+".1"); err != nil {
					return err
				}
			}
			logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return err
			}
			offset, _ := logf.Seek(0, io.SeekEnd)
			exe, err := os.Executable()
			if err != nil {
				logf.Close()
				return err
			}
			args := []string{"daemon", "run"}
			if f.debug {
				args = append(args, "--debug")
			}
			if f.agentPath != "" {
				args = append(args, "--agent", f.agentPath)
			}
			// The daemon inherits this environment (valueEnv credentials
			// read it); supervisors it starts get a scrubbed one.
			run := exec.Command(exe, args...)
			run.Stdout, run.Stderr = logf, logf
			run.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // outlive this terminal
			err = run.Start()
			logf.Close()
			if err != nil {
				return err
			}
			exited := make(chan error, 1)
			go func() { exited <- run.Wait() }()

			deadline := time.Now().Add(daemonStartTimeout)
			for {
				pctx, cancel := context.WithTimeout(ctx, time.Second)
				st, err := c.DaemonStatus(pctx)
				cancel()
				switch {
				case err == nil && st.PID == run.Process.Pid:
					fmt.Printf("daemon started (pid %d); logs: bulkhead daemon logs\n", st.PID)
					return nil
				case err == nil: // another start won the race
					fmt.Printf("the daemon is already running (pid %d)\n", st.PID)
					return nil
				}
				select {
				case werr := <-exited:
					return fmt.Errorf("the daemon exited during startup (%v):\n%s", werr, logSince(logPath, offset))
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(100 * time.Millisecond):
				}
				if time.Now().After(deadline) {
					return fmt.Errorf("the daemon (pid %d) did not answer within %s; see %s", run.Process.Pid, daemonStartTimeout, logPath)
				}
			}
		},
	}
	f.register(cmd)
	return cmd
}

// logSince returns what was appended to the log after offset, trimmed.
func logSince(path string, offset int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.NewSectionReader(f, offset, 1<<16))
	return strings.TrimSpace(string(b))
}

func daemonStopCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "Stop the daemon (sandboxes keep running)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			st, err := c.DaemonStatus(ctx)
			if errors.Is(err, client.ErrDaemonDown) {
				fmt.Println("the daemon is not running")
				return nil
			} else if err != nil {
				return err
			}
			if err := stopAndWait(cmd, c, st.PID); err != nil {
				return err
			}
			fmt.Println("daemon stopped; sandboxes keep running")
			return nil
		},
	}
}

// stopAndWait asks the daemon to stop and waits until its process is gone,
// not just its socket.
func stopAndWait(cmd *cobra.Command, c *client.Client, pid int) error {
	ctx := cmd.Context()
	if err := c.StopDaemon(ctx); err != nil {
		return err
	}
	deadline := time.Now().Add(daemonStopTimeout)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			return fmt.Errorf("the daemon (pid %d) did not exit within %s", pid, daemonStopTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil
}

// waitForDaemon waits until a daemon answers and returns its status.
func waitForDaemon(cmd *cobra.Command, c *client.Client) error {
	ctx := cmd.Context()
	deadline := time.Now().Add(daemonStartTimeout)
	for {
		pctx, cancel := context.WithTimeout(ctx, time.Second)
		_, err := c.DaemonStatus(pctx)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the daemon did not answer within %s; see bulkhead daemon logs", daemonStartTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func daemonRestartCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "restart",
		Short: "Replace the daemon with the bulkhead binary on disk (after an upgrade)",
		Long: "Replace the running daemon with a new one from the bulkhead binary on disk,\n" +
			"with the same flags and environment. Sandboxes are not affected. If the new\n" +
			"daemon fails to start, the old one keeps running. Either way it logs to\n" +
			"daemon.log afterwards.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			old, err := c.DaemonStatus(ctx)
			if err != nil {
				return err
			}
			// 0: a service manager starts the new daemon; any new pid will do.
			pid, err := c.RestartDaemon(ctx)
			if err != nil {
				return err
			}
			deadline := time.Now().Add(daemonStartTimeout + 30*time.Second)
			for {
				pctx, cancel := context.WithTimeout(ctx, time.Second)
				st, err := c.DaemonStatus(pctx)
				cancel()
				if err == nil && (st.PID == pid || pid == 0 && st.PID != old.PID) {
					fmt.Printf("daemon restarted (pid %d)\n", st.PID)
					return nil
				}
				if time.Now().After(deadline) {
					return fmt.Errorf("the new daemon (pid %d) did not answer; see bulkhead daemon logs", pid)
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(100 * time.Millisecond):
				}
			}
		},
	}
}

func daemonStatusCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show whether the daemon runs, and the state it manages",
		Long:  "Show the daemon, sandboxes, secret store and credentials. Exits 3 if the\ndaemon is not running.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := openStore()
			if err != nil {
				return err
			}
			c := client.New(s.SocketPath())
			ctx := cmd.Context()
			st, err := c.DaemonStatus(ctx)
			if errors.Is(err, client.ErrDaemonDown) {
				fmt.Println("daemon:       not running (start it: bulkhead daemon start)")
				a.exitCode = 3
				return nil
			} else if err != nil {
				return err
			}
			sbs, err := c.List(ctx)
			if err != nil {
				return err
			}
			sec, err := c.SecretsStatus(ctx)
			if err != nil {
				return err
			}
			creds, err := c.Credentials(ctx)
			if err != nil {
				return err
			}
			var out bytes.Buffer
			line := func(k, f string, a ...any) { fmt.Fprintf(&out, "%-13s %s\n", k+":", fmt.Sprintf(f, a...)) }
			build := ""
			if st.Build != "" {
				build = ", build " + st.Build
			}
			if st.Service != "" {
				build += ", run by " + st.Service
			}
			line("daemon", "running (pid %d, up %s%s)", st.PID, time.Since(st.StartedAt).Round(time.Second), build)
			line("home", "%s", st.Home)
			line("log", "%s", s.DaemonLog())
			if where, ok := serviceInstalled(serviceName(s.Root)); ok {
				line("at login", "yes (%s)", where)
			} else {
				line("at login", "no (bulkhead daemon install)")
			}
			line("sandboxes", "%s", sandboxSummary(sbs))
			line("secrets", "%s", secretsSummary(sec))
			line("credentials", "%s", credentialsSummary(creds))
			fmt.Print(out.String())
			return nil
		},
	}
}

func sandboxSummary(sbs []api.SandboxStatus) string {
	if len(sbs) == 0 {
		return "none"
	}
	var running []string
	for _, sb := range sbs {
		if sb.State == api.StateRunning {
			running = append(running, sb.Name)
		}
	}
	sum := fmt.Sprintf("%d running, %d total", len(running), len(sbs))
	if len(running) > 0 {
		sum += " (" + strings.Join(running, ", ") + ")"
	}
	var outdated []string
	for _, sb := range sbs {
		if sb.Supervisor != nil && sb.Supervisor.Outdated {
			outdated = append(outdated, sb.Name)
		}
	}
	if len(outdated) > 0 {
		sum += "; restart to apply updates: " + strings.Join(outdated, ", ")
	}
	return sum
}

func secretsSummary(st api.SecretsStatus) string {
	switch {
	case !st.Initialized:
		return "not set up (bulkhead secret init)"
	case st.Locked:
		return fmt.Sprintf("locked (bulkhead secret unlock); %d stored; unlock methods: %s", len(st.Secrets), strings.Join(st.Methods, ", "))
	default:
		return fmt.Sprintf("unlocked; %d stored; unlock methods: %s", len(st.Secrets), strings.Join(st.Methods, ", "))
	}
}

func credentialsSummary(creds []api.CredentialInfo) string {
	if len(creds) == 0 {
		return "none configured"
	}
	var missing []string
	for _, c := range creds {
		if !c.Available {
			missing = append(missing, c.Name)
		}
	}
	sum := fmt.Sprintf("%d of %d available", len(creds)-len(missing), len(creds))
	if len(missing) > 0 {
		sum += " (unavailable: " + strings.Join(missing, ", ") + "; see bulkhead credential ls)"
	}
	return sum
}

func daemonLogsCmd() *cobra.Command {
	var follow bool
	var lines int
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Show the daemon's log",
		Long:  "Show the log of the daemon started by `daemon start` (daemon.log in the\nstate directory). `daemon run` logs to stderr instead.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := openStore()
			if err != nil {
				return err
			}
			path := s.DaemonLog()
			f, err := os.Open(path)
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("no log at %s yet: the daemon writes it when started with `bulkhead daemon start`", path)
			} else if err != nil {
				return err
			}
			defer f.Close()
			if err := logtail.Tail(f, lines, os.Stdout); err != nil {
				return err
			}
			if !follow {
				return nil
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return logtail.Follow(ctx, path, f, os.Stdout)
		},
	}
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "keep printing new lines")
	cmd.Flags().IntVarP(&lines, "lines", "n", 100, "lines to show (0 for all)")
	return cmd
}

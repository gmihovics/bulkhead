package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/gmihovics/bulkhead/internal/proto"
	"github.com/gmihovics/bulkhead/internal/supervisor"
)

type execOptions struct {
	argv  []string
	user  string
	dir   string
	env   []string
	noTTY bool
}

func (o *execOptions) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.user, "exec-user", "", "user to run as (default: the sandbox's user)")
	cmd.Flags().StringVar(&o.dir, "workdir", "", "working directory in the sandbox")
	cmd.Flags().StringArrayVarP(&o.env, "env", "e", nil, "set environment variable KEY=VALUE")
	cmd.Flags().BoolVarP(&o.noTTY, "no-tty", "T", false, "don't allocate a terminal even if stdin is one")
}

// runExec streams a process in the sandbox to the local terminal and returns
// its exit code.
//
// It connects to the sandbox's supervisor directly rather than through the
// daemon, so the session survives the daemon restarting.
func runExec(ctx context.Context, name string, o execOptions, useImageCommand bool) (int, error) {
	s, err := openStore()
	if err != nil {
		return 1, err
	}
	if _, err := s.GetSandbox(name); err != nil {
		return 1, err
	}
	inFd, outFd := int(os.Stdin.Fd()), int(os.Stdout.Fd())
	tty := !o.noTTY && term.IsTerminal(inFd) && term.IsTerminal(outFd)

	spec := proto.ExecSpec{Argv: o.argv, Env: o.env, Dir: o.dir, User: o.user, TTY: tty}
	if tty {
		if cols, rows, err := term.GetSize(outFd); err == nil {
			spec.Cols, spec.Rows = uint16(cols), uint16(rows)
		}
		termName := os.Getenv("TERM")
		if termName == "" {
			termName = "xterm-256color"
		}
		spec.Env = append([]string{"TERM=" + termName}, spec.Env...)
	}

	conn, err := supervisor.NewClient(s.SupervisorSocket(name)).Exec(ctx, spec, useImageCommand)
	if errors.Is(err, supervisor.ErrNotRunning) {
		return 1, fmt.Errorf("sandbox %s is not running (start it with: bulkhead start %s)", name, name)
	}
	if err != nil {
		return 1, err
	}
	defer conn.Close()
	fw := proto.NewFrameWriter(conn)

	if tty {
		old, err := term.MakeRaw(inFd)
		if err != nil {
			return 1, err
		}
		defer term.Restore(inFd, old)

		winch := make(chan os.Signal, 1)
		signal.Notify(winch, syscall.SIGWINCH)
		defer signal.Stop(winch)
		go func() {
			for range winch {
				if cols, rows, err := term.GetSize(outFd); err == nil {
					fw.Write(proto.FrameResize, proto.EncodeResize(uint16(rows), uint16(cols)))
				}
			}
		}()
	}

	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				if fw.Write(proto.FrameStdin, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				fw.Write(proto.FrameCloseStdin, nil)
				return
			}
		}
	}()

	for {
		t, data, err := proto.ReadFrame(conn)
		if err != nil {
			return 255, fmt.Errorf("lost connection to sandbox: %w", err)
		}
		switch t {
		case proto.FrameStdout:
			os.Stdout.Write(data)
		case proto.FrameStderr:
			os.Stderr.Write(data)
		case proto.FrameError:
			fmt.Fprintf(os.Stderr, "bulkhead: %s\r\n", data)
		case proto.FrameExit:
			return proto.DecodeExit(data), nil
		}
	}
}

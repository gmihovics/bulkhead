//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/creack/pty"

	"github.com/gmihovics/bulkhead/internal/proto"
)

// outputDrainTimeout bounds how long we wait for a TTY's output after the
// process exits, in case a background child keeps the terminal open.
const outputDrainTimeout = 2 * time.Second

func (a *agent) handleExec(conn net.Conn, spec *proto.ExecSpec) {
	fw := proto.NewFrameWriter(conn)
	fail := func(err error) {
		fw.Write(proto.FrameError, []byte(err.Error()))
		fw.Write(proto.FrameExit, proto.EncodeExit(127))
		drained := make(chan struct{})
		go func() { io.Copy(io.Discard, conn); close(drained) }()
		lingerClose(conn, drained)
	}

	cmd, err := a.buildCmd(spec)
	if err != nil {
		fail(err)
		return
	}

	var (
		stdin      io.WriteCloser
		resize     func(rows, cols uint16)
		outputDone chan struct{}
	)
	if spec.TTY {
		cmd.SysProcAttr.Setsid = true
		cmd.SysProcAttr.Setctty = true
		ptmx, err := pty.StartWithAttrs(cmd, &pty.Winsize{Rows: spec.Rows, Cols: spec.Cols}, cmd.SysProcAttr)
		if err != nil {
			fail(err)
			return
		}
		defer ptmx.Close()
		stdin = ptmx
		resize = func(rows, cols uint16) { pty.Setsize(ptmx, &pty.Winsize{Rows: rows, Cols: cols}) }
		outputDone = make(chan struct{})
		go func() {
			io.Copy(fw.Stream(proto.FrameStdout), ptmx)
			close(outputDone)
		}()
	} else {
		cmd.SysProcAttr.Setpgid = true
		in, err := cmd.StdinPipe()
		if err != nil {
			fail(err)
			return
		}
		stdin = in
		cmd.Stdout = fw.Stream(proto.FrameStdout)
		cmd.Stderr = fw.Stream(proto.FrameStderr)
		cmd.WaitDelay = outputDrainTimeout
		if err := cmd.Start(); err != nil {
			fail(err)
			return
		}
	}

	exited := make(chan struct{})
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		for {
			t, data, err := proto.ReadFrame(conn)
			if err != nil {
				select {
				case <-exited:
				default:
					// Client went away: don't leave its processes running.
					syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
				return
			}
			switch t {
			case proto.FrameStdin:
				stdin.Write(data)
			case proto.FrameCloseStdin:
				if !spec.TTY {
					stdin.Close()
				}
			case proto.FrameResize:
				if rows, cols, ok := proto.DecodeResize(data); ok && resize != nil {
					resize(rows, cols)
				}
			}
		}
	}()

	waitErr := cmd.Wait()
	close(exited)
	if outputDone != nil {
		select {
		case <-outputDone:
		case <-time.After(outputDrainTimeout):
		}
	}
	if err := fw.Write(proto.FrameExit, proto.EncodeExit(exitCode(waitErr))); err != nil {
		logf("exec %q: send exit status: %v", spec.Argv, err)
		return
	}
	lingerClose(conn, clientDone)
}

// lingerTimeout bounds how long a finished session waits for the client.
const lingerTimeout = 5 * time.Second

// lingerClose half-closes conn and waits for the client to hang up before
// the caller closes it. Closing outright while the client's last frames are
// still unread resets the connection, and the reset can discard the exit
// frame before the client reads it. clientDone is closed once the client's
// side of the stream reaches EOF.
func lingerClose(conn net.Conn, clientDone <-chan struct{}) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			logf("half-close: %v", err)
		}
	}
	select {
	case <-clientDone:
	case <-time.After(lingerTimeout):
		logf("client did not close within %s", lingerTimeout)
	}
}

func (a *agent) buildCmd(spec *proto.ExecSpec) (*exec.Cmd, error) {
	argv := spec.Argv
	if len(argv) == 0 {
		argv = []string{"/bin/sh", "-l"}
		if _, err := os.Stat("/bin/bash"); err == nil {
			argv = []string{"/bin/bash", "-l"}
		}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{}
	env := a.env

	if spec.User != "" && spec.User != "root" && spec.User != "0" {
		u, err := lookupUser(spec.User)
		if err != nil {
			return nil, err
		}
		cred, err := credential(u)
		if err != nil {
			return nil, err
		}
		cmd.SysProcAttr.Credential = cred
		env = mergeEnv(env, []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "LOGNAME=" + u.Username})
		cmd.Dir = u.HomeDir
	} else {
		env = mergeEnv(env, []string{"USER=root", "LOGNAME=root"})
		cmd.Dir = "/root"
	}

	if a.cfg.WorkDir != "" {
		cmd.Dir = a.cfg.WorkDir
	}
	if _, err := os.Stat(cmd.Dir); err != nil {
		cmd.Dir = "/" // implicit default missing from this image
	}
	if spec.Dir != "" {
		cmd.Dir = spec.Dir // explicit: let a bad path fail loudly
	}
	cmd.Env = mergeEnv(env, spec.Env)
	return cmd, nil
}

func lookupUser(s string) (*user.User, error) {
	if _, err := strconv.Atoi(s); err == nil {
		return user.LookupId(s)
	}
	return user.Lookup(s)
}

func credential(u *user.User) (*syscall.Credential, error) {
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("gid %q: %w", u.Gid, err)
	}
	cred := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	if ids, err := u.GroupIds(); err == nil {
		for _, id := range ids {
			if g, err := strconv.ParseUint(id, 10, 32); err == nil {
				cred.Groups = append(cred.Groups, uint32(g))
			}
		}
	}
	return cred, nil
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	return 255
}

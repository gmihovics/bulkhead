package supervisor

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gmihovics/bulkhead/internal/creds"
	"github.com/gmihovics/bulkhead/internal/netutil"
	"github.com/gmihovics/bulkhead/internal/proto"
)

// agentDialTimeout bounds connecting to the guest agent for a new session.
const agentDialTimeout = 10 * time.Second

// exec runs one session: it reads the ExecSpec from client, completes it
// from the stored sandbox, and splices client to the guest agent. Sessions
// live in the supervisor, so they survive daemon restarts.
func (s *supervisor) exec(client net.Conn, useImageCommand bool) {
	defer client.Close()
	fw := proto.NewFrameWriter(client)
	fail := func(err error) {
		fw.Write(proto.FrameError, []byte(err.Error()))
		fw.Write(proto.FrameExit, proto.EncodeExit(255))
	}

	var spec proto.ExecSpec
	if err := proto.ReadJSON(client, &spec); err != nil {
		fail(fmt.Errorf("read exec spec: %w", err))
		return
	}
	if err := s.completeSpec(&spec, useImageCommand); err != nil {
		fail(err)
		return
	}
	vm, err := s.runningVM()
	if err != nil {
		fail(err)
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, agentDialTimeout)
	guest, err := vm.DialGuest(ctx, proto.AgentPort)
	cancel()
	if err != nil {
		fail(fmt.Errorf("connect to guest agent: %w", err))
		return
	}
	if err := proto.WriteJSON(guest, proto.Request{Op: proto.OpExec, Exec: &spec}); err != nil {
		guest.Close()
		fail(err)
		return
	}
	s.log.Info("exec", "argv", strings.Join(spec.Argv, " "), "tty", spec.TTY)
	netutil.Splice(client, guest)
}

// completeSpec applies the sandbox's defaults: its exec user, placeholders
// for granted credentials (first, so an explicit -e wins), and the image's
// command when asked for and none was given.
func (s *supervisor) completeSpec(spec *proto.ExecSpec, useImageCommand bool) error {
	st := s.o.Store
	sb, err := st.GetSandbox(s.o.Name)
	if err != nil {
		return err
	}
	cfg, err := st.LoadConfig()
	if err != nil {
		return err
	}
	if spec.User == "" {
		spec.User = sb.User
	}
	spec.Env = append(creds.GuestEnv(creds.Granted(cfg, sb.Credentials)), spec.Env...)
	if len(spec.Argv) == 0 && useImageCommand {
		img, err := st.GetImage(sb.Image)
		if err != nil {
			return err
		}
		spec.Argv = img.Command
	}
	return nil
}

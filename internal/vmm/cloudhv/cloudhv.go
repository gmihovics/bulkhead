//go:build linux

// Package cloudhv runs sandboxes under Cloud Hypervisor on Linux/KVM.
//
// Workspace shares are served by virtiofsd (one process per share). vsock
// uses Cloud Hypervisor's hybrid vsock: host->guest connections go through
// the main socket with a "CONNECT <port>" handshake, and guest->host
// connections arrive on "<socket>_<port>" listeners.
package cloudhv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gmihovics/bulkhead/internal/vmm"
)

type Backend struct {
	Binary    string // cloud-hypervisor
	Virtiofsd string // virtiofsd
}

func New() *Backend {
	return &Backend{Binary: "cloud-hypervisor", Virtiofsd: "virtiofsd"}
}

func (b *Backend) Name() string { return "cloud-hypervisor" }

func (b *Backend) Start(ctx context.Context, spec vmm.Spec) (vmm.VM, error) {
	vsockPath := filepath.Join(spec.StateDir, "vsock.sock")
	apiPath := filepath.Join(spec.StateDir, "api.sock")
	removeSockets(spec.StateDir)

	logf, err := os.OpenFile(filepath.Join(spec.StateDir, "vmm.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}

	vm := &machine{vsockPath: vsockPath, done: make(chan struct{})}
	fail := func(err error) (vmm.VM, error) {
		vm.killHelpers()
		logf.Close()
		return nil, err
	}

	mem := fmt.Sprintf("size=%dM", spec.MemoryMiB)
	if len(spec.Shares) > 0 {
		mem += ",shared=on" // required by vhost-user-fs
	}
	args := []string{
		"--api-socket", "path=" + apiPath,
		"--kernel", spec.Kernel,
		"--initramfs", spec.Initrd,
		"--cmdline", "console=ttyS0 " + vmm.GuestCmdline,
		"--cpus", fmt.Sprintf("boot=%d", spec.CPUs),
		"--memory", mem,
		"--disk", "path=" + spec.Rootfs,
		"--vsock", "cid=3,socket=" + vsockPath,
		"--serial", "file=" + spec.ConsoleLog,
		"--console", "off",
		"--rng", "src=/dev/urandom",
	}

	for i, sh := range spec.Shares {
		sock := filepath.Join(spec.StateDir, fmt.Sprintf("fs%d.sock", i))
		fsArgs := []string{"--socket-path=" + sock, "--shared-dir=" + sh.HostPath, "--cache=auto"}
		if sh.ReadOnly {
			fsArgs = append(fsArgs, "--readonly")
		}
		if os.Geteuid() != 0 {
			fsArgs = append(fsArgs, "--sandbox=none")
		}
		cmd := exec.Command(b.Virtiofsd, fsArgs...)
		cmd.Stdout, cmd.Stderr = logf, logf
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		if err := cmd.Start(); err != nil {
			return fail(fmt.Errorf("start virtiofsd: %w", err))
		}
		vm.helpers = append(vm.helpers, cmd)
		if err := waitForPath(ctx, sock, 5*time.Second); err != nil {
			return fail(fmt.Errorf("virtiofsd for %s: %w", sh.HostPath, err))
		}
		args = append(args, "--fs", fmt.Sprintf("tag=%s,socket=%s", sh.Tag, sock))
	}

	cmd := exec.Command(b.Binary, args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	// VMs are owned by the daemon process for now; see docs/ARCHITECTURE.md.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return fail(fmt.Errorf("start cloud-hypervisor: %w", err))
	}
	vm.proc = cmd

	go func() {
		err := cmd.Wait()
		vm.killHelpers()
		logf.Close()
		vm.mu.Lock()
		if err != nil {
			vm.err = fmt.Errorf("cloud-hypervisor exited: %w (see %s)", err, filepath.Join(spec.StateDir, "vmm.log"))
		}
		vm.mu.Unlock()
		close(vm.done)
	}()
	return vm, nil
}

type machine struct {
	vsockPath string
	proc      *exec.Cmd
	helpers   []*exec.Cmd
	done      chan struct{}
	mu        sync.Mutex
	err       error
}

func (m *machine) DialGuest(ctx context.Context, port uint32) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", m.vsockPath)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		conn.Close()
		return nil, err
	}
	// Read the reply byte by byte so no stream data is consumed past it.
	line, err := readLine(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("vsock handshake: %w", err)
	}
	if !strings.HasPrefix(line, "OK ") {
		conn.Close()
		return nil, fmt.Errorf("vsock handshake: unexpected reply %q", line)
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

func (m *machine) ListenHost(port uint32) (net.Listener, error) {
	path := fmt.Sprintf("%s_%d", m.vsockPath, port)
	os.Remove(path)
	return net.Listen("unix", path)
}

func (m *machine) Done() <-chan struct{} { return m.done }

func (m *machine) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

func (m *machine) Kill() error {
	if m.proc == nil || m.proc.Process == nil {
		return nil
	}
	err := m.proc.Process.Kill()
	if errors.Is(err, os.ErrProcessDone) {
		return nil
	}
	return err
}

func (m *machine) killHelpers() {
	for _, h := range m.helpers {
		if h.Process != nil {
			h.Process.Kill()
			h.Wait()
		}
	}
	m.helpers = nil
}

func readLine(conn net.Conn) (string, error) {
	var sb strings.Builder
	b := make([]byte, 1)
	for sb.Len() < 64 {
		if _, err := conn.Read(b); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			return sb.String(), nil
		}
		sb.WriteByte(b[0])
	}
	return "", errors.New("reply too long")
}

func waitForPath(ctx context.Context, path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", path)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func removeSockets(dir string) {
	matches, _ := filepath.Glob(filepath.Join(dir, "*.sock*"))
	for _, m := range matches {
		os.Remove(m)
	}
}

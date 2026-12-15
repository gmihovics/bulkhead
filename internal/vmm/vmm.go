// Package vmm abstracts the virtual machine monitor that runs a sandbox.
//
// Backends: cloudhv (Linux/KVM, Cloud Hypervisor) and vz (macOS,
// Virtualization.framework). Both expose the same three primitives the rest
// of the system relies on: a root block device, virtio-fs shares, and vsock.
// Guests deliberately get no network device; all egress goes through the
// host proxy over vsock.
package vmm

import (
	"context"
	"net"
)

// GuestCmdline is appended after the backend-specific console argument. The
// kernel runs /init from the initramfs; the agent mounts the root itself.
const GuestCmdline = "panic=-1"

type Share struct {
	Tag      string // virtio-fs tag the guest mounts
	HostPath string
	ReadOnly bool
}

type Spec struct {
	Name       string
	StateDir   string // per-sandbox directory for sockets and logs
	Kernel     string // uncompressed kernel (vmlinux on x86_64 CH, Image on arm64)
	Initrd     string // initramfs carrying the guest agent as /init
	Rootfs     string // ext4 image, attached as /dev/vda
	CPUs       int
	MemoryMiB  int
	Shares     []Share
	ConsoleLog string
}

type Backend interface {
	Name() string
	Start(ctx context.Context, spec Spec) (VM, error)
}

type VM interface {
	// DialGuest opens a vsock stream to a port the guest listens on.
	DialGuest(ctx context.Context, port uint32) (net.Conn, error)
	// ListenHost accepts vsock streams the guest opens to the host on port.
	ListenHost(port uint32) (net.Listener, error)
	// Done is closed when the VM has exited; Err then reports why.
	Done() <-chan struct{}
	Err() error
	// Kill stops the VM immediately. Prefer a guest shutdown first.
	Kill() error
}

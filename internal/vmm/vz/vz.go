//go:build darwin

// Package vz runs sandboxes under Apple's Virtualization.framework.
//
// The binary that uses this package must be signed with the
// com.apple.security.virtualization entitlement (see the Makefile).
package vz

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/Code-Hex/vz/v3"

	"github.com/gmihovics/bulkhead/internal/vmm"
)

type Backend struct{}

func New() *Backend { return &Backend{} }

func (b *Backend) Name() string { return "vz" }

func (b *Backend) Start(ctx context.Context, spec vmm.Spec) (vmm.VM, error) {
	boot, err := vz.NewLinuxBootLoader(spec.Kernel,
		vz.WithCommandLine("console=hvc0 "+vmm.GuestCmdline),
		vz.WithInitrd(spec.Initrd),
	)
	if err != nil {
		return nil, fmt.Errorf("boot loader: %w", err)
	}
	cfg, err := vz.NewVirtualMachineConfiguration(boot, uint(spec.CPUs), uint64(spec.MemoryMiB)*1024*1024)
	if err != nil {
		return nil, err
	}

	logf, err := os.OpenFile(spec.ConsoleLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		logf.Close()
		return nil, err
	}
	closeFiles := func() { logf.Close(); devnull.Close() }

	if err := configure(cfg, spec, devnull, logf); err != nil {
		closeFiles()
		return nil, err
	}
	if ok, err := cfg.Validate(); !ok || err != nil {
		closeFiles()
		return nil, fmt.Errorf("invalid VM configuration: %w", err)
	}
	vm, err := vz.NewVirtualMachine(cfg)
	if err != nil {
		closeFiles()
		return nil, err
	}
	if err := vm.Start(); err != nil {
		closeFiles()
		return nil, fmt.Errorf("start VM: %w", err)
	}

	m := &machine{vm: vm, done: make(chan struct{})}
	go func() {
		defer closeFiles()
		for state := range vm.StateChangedNotify() {
			switch state {
			case vz.VirtualMachineStateStopped:
				close(m.done)
				return
			case vz.VirtualMachineStateError:
				m.mu.Lock()
				m.err = errors.New("virtual machine entered error state")
				m.mu.Unlock()
				close(m.done)
				return
			}
		}
	}()
	return m, nil
}

func configure(cfg *vz.VirtualMachineConfiguration, spec vmm.Spec, in, out *os.File) error {
	serial, err := vz.NewFileHandleSerialPortAttachment(in, out)
	if err != nil {
		return err
	}
	console, err := vz.NewVirtioConsoleDeviceSerialPortConfiguration(serial)
	if err != nil {
		return err
	}
	cfg.SetSerialPortsVirtualMachineConfiguration([]*vz.VirtioConsoleDeviceSerialPortConfiguration{console})

	disk, err := vz.NewDiskImageStorageDeviceAttachment(spec.Rootfs, false)
	if err != nil {
		return fmt.Errorf("rootfs: %w", err)
	}
	blk, err := vz.NewVirtioBlockDeviceConfiguration(disk)
	if err != nil {
		return err
	}
	cfg.SetStorageDevicesVirtualMachineConfiguration([]vz.StorageDeviceConfiguration{blk})

	entropy, err := vz.NewVirtioEntropyDeviceConfiguration()
	if err != nil {
		return err
	}
	cfg.SetEntropyDevicesVirtualMachineConfiguration([]*vz.VirtioEntropyDeviceConfiguration{entropy})

	sock, err := vz.NewVirtioSocketDeviceConfiguration()
	if err != nil {
		return err
	}
	cfg.SetSocketDevicesVirtualMachineConfiguration([]vz.SocketDeviceConfiguration{sock})

	var shares []vz.DirectorySharingDeviceConfiguration
	for _, sh := range spec.Shares {
		dir, err := vz.NewSharedDirectory(sh.HostPath, sh.ReadOnly)
		if err != nil {
			return fmt.Errorf("share %s: %w", sh.HostPath, err)
		}
		single, err := vz.NewSingleDirectoryShare(dir)
		if err != nil {
			return err
		}
		fs, err := vz.NewVirtioFileSystemDeviceConfiguration(sh.Tag)
		if err != nil {
			return err
		}
		fs.SetDirectoryShare(single)
		shares = append(shares, fs)
	}
	cfg.SetDirectorySharingDevicesVirtualMachineConfiguration(shares)
	return nil
}

type machine struct {
	vm   *vz.VirtualMachine
	done chan struct{}
	mu   sync.Mutex
	err  error
}

func (m *machine) socket() (*vz.VirtioSocketDevice, error) {
	devs := m.vm.SocketDevices()
	if len(devs) == 0 {
		return nil, errors.New("VM has no vsock device")
	}
	return devs[0], nil
}

func (m *machine) DialGuest(ctx context.Context, port uint32) (net.Conn, error) {
	dev, err := m.socket()
	if err != nil {
		return nil, err
	}
	return dev.Connect(port)
}

func (m *machine) ListenHost(port uint32) (net.Listener, error) {
	dev, err := m.socket()
	if err != nil {
		return nil, err
	}
	return dev.Listen(port)
}

func (m *machine) Done() <-chan struct{} { return m.done }

func (m *machine) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

func (m *machine) Kill() error {
	if !m.vm.CanStop() {
		return nil
	}
	return m.vm.Stop()
}

//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	rootDevice = "/dev/vda"
	newRoot    = "/newroot"
)

// runStage0 runs from the initramfs. It mounts the sandbox disk, moves the
// agent into it, and replaces itself with the agent running from the real
// root. It never returns: on failure it powers the VM off, so the daemon
// sees the VM exit and points the user at console.log.
func runStage0() {
	if err := switchRoot(); err != nil {
		logf("boot failed: %v", err)
		unix.Sync()
		unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
		select {}
	}
	err := unix.Exec(agentPath, []string{agentPath, "init"}, os.Environ())
	logf("boot failed: exec %s: %v", agentPath, err)
	unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	select {}
}

func switchRoot() error {
	steps := []struct {
		what string
		fn   func() error
	}{
		{"mount /dev", func() error { return unix.Mount("devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID, "mode=0755") }},
		{"wait for " + rootDevice, func() error { return waitForFile(rootDevice, 5*time.Second) }},
		{"mount root", func() error { return unix.Mount(rootDevice, newRoot, "ext4", 0, "") }},
		{"mount /run", func() error {
			if err := os.MkdirAll(newRoot+"/run", 0o755); err != nil {
				return err
			}
			return unix.Mount("tmpfs", newRoot+"/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755")
		}},
		{"install agent", func() error { return copyExecutable("/init", newRoot+agentPath) }},
		{"move /dev", func() error {
			if err := os.MkdirAll(newRoot+"/dev", 0o755); err != nil {
				return err
			}
			return unix.Mount("/dev", newRoot+"/dev", "", unix.MS_MOVE, "")
		}},
		// The initramfs copy is no longer needed; release its memory.
		{"free initramfs", func() error { return os.Remove("/init") }},
		{"switch root", func() error {
			if err := unix.Chdir(newRoot); err != nil {
				return err
			}
			if err := unix.Mount(".", "/", "", unix.MS_MOVE, ""); err != nil {
				return err
			}
			if err := unix.Chroot("."); err != nil {
				return err
			}
			return unix.Chdir("/")
		}},
	}
	for _, s := range steps {
		if err := s.fn(); err != nil {
			return fmt.Errorf("%s: %w", s.what, err)
		}
	}
	return nil
}

func waitForFile(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not appear within %s", path, timeout)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func copyExecutable(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

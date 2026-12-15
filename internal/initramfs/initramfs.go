// Package initramfs builds the boot archive that carries the guest agent.
//
// The agent is not stored in sandbox images. Every boot hands the kernel a
// fresh initramfs containing the host's current agent as /init, so images
// stay plain OCI filesystems and guests never run a stale agent.
package initramfs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Build writes an initramfs containing agentPath as /init into dir and
// returns its path. The file name embeds the agent's hash, so concurrent or
// repeated builds of the same agent are idempotent and a new agent never
// overwrites an archive a running VM may still be reading.
func Build(agentPath, dir string) (string, error) {
	agent, err := os.ReadFile(agentPath)
	if err != nil {
		return "", fmt.Errorf("guest agent: %w (run `make agent`)", err)
	}
	sum := sha256.Sum256(agent)
	out := filepath.Join(dir, "initramfs-"+hex.EncodeToString(sum[:8])+".cpio")
	if _, err := os.Stat(out); err == nil {
		return out, nil
	}

	var buf bytes.Buffer
	w := &writer{w: &buf}
	w.dir("dev", 0o755)
	// The kernel opens /dev/console for init's stdio before devtmpfs exists.
	w.charDev("dev/console", 0o600, 5, 1)
	w.dir("newroot", 0o755)
	w.file("init", 0o755, agent)
	w.trailer()
	if w.err != nil {
		return "", w.err
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".initramfs-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return out, os.Rename(tmp.Name(), out)
}

const (
	modeDir  = 0o040000
	modeReg  = 0o100000
	modeChar = 0o020000
)

// writer emits the "newc" cpio format the kernel unpacks.
type writer struct {
	w   io.Writer
	ino uint32
	err error
}

func (w *writer) dir(name string, perm uint32) {
	w.entry(name, modeDir|perm, 2, 0, 0, nil)
}

func (w *writer) file(name string, perm uint32, data []byte) {
	w.entry(name, modeReg|perm, 1, 0, 0, data)
}

func (w *writer) charDev(name string, perm uint32, major, minor uint32) {
	w.entry(name, modeChar|perm, 1, major, minor, nil)
}

func (w *writer) trailer() {
	w.entry("TRAILER!!!", 0, 1, 0, 0, nil)
}

func (w *writer) entry(name string, mode, nlink, rmajor, rminor uint32, data []byte) {
	if w.err != nil {
		return
	}
	w.ino++
	hdr := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		w.ino, mode, 0, 0, nlink, 0, len(data), 0, 0, rmajor, rminor, len(name)+1, 0)
	w.write([]byte(hdr))
	w.write(append([]byte(name), 0))
	w.pad(len(hdr) + len(name) + 1)
	w.write(data)
	w.pad(len(data))
}

func (w *writer) pad(n int) {
	if rem := n % 4; rem != 0 {
		w.write(make([]byte, 4-rem))
	}
}

func (w *writer) write(b []byte) {
	if w.err == nil && len(b) > 0 {
		_, w.err = w.w.Write(b)
	}
}

package initramfs

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

type entry struct {
	name           string
	mode           uint32
	rmajor, rminor uint32
	data           []byte
}

// parse reads a newc archive back, checking alignment as it goes.
func parse(t *testing.T, b []byte) []entry {
	t.Helper()
	var out []entry
	off := 0
	field := func(i int) uint32 {
		v, err := strconv.ParseUint(string(b[off+6+8*i:off+14+8*i]), 16, 32)
		if err != nil {
			t.Fatalf("bad header field at %d: %v", off, err)
		}
		return uint32(v)
	}
	align := func(n int) int { return (n + 3) &^ 3 }
	for {
		if string(b[off:off+6]) != "070701" {
			t.Fatalf("bad magic at offset %d", off)
		}
		e := entry{mode: field(1), rmajor: field(9), rminor: field(10)}
		size, nameLen := int(field(6)), int(field(11))
		e.name = string(b[off+110 : off+110+nameLen-1])
		off = align(off + 110 + nameLen)
		e.data = b[off : off+size]
		off = align(off + size)
		if e.name == "TRAILER!!!" {
			if off != len(b) {
				t.Fatalf("%d trailing bytes after trailer", len(b)-off)
			}
			return out
		}
		out = append(out, e)
	}
}

func TestBuild(t *testing.T) {
	dir := t.TempDir()
	agent := filepath.Join(dir, "agent")
	payload := []byte("\x7fELF odd-length payload") // exercises padding
	if err := os.WriteFile(agent, payload, 0o755); err != nil {
		t.Fatal(err)
	}

	path, err := Build(agent, filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]entry{}
	for _, e := range parse(t, b) {
		got[e.name] = e
	}

	if e := got["init"]; e.mode != modeReg|0o755 || !bytes.Equal(e.data, payload) {
		t.Errorf("init = mode %o, %q", e.mode, e.data)
	}
	if e := got["dev/console"]; e.mode != modeChar|0o600 || e.rmajor != 5 || e.rminor != 1 {
		t.Errorf("dev/console = mode %o, %d:%d", e.mode, e.rmajor, e.rminor)
	}
	for _, d := range []string{"dev", "newroot"} {
		if got[d].mode != modeDir|0o755 {
			t.Errorf("%s mode = %o", d, got[d].mode)
		}
	}

	// Same agent: same archive. Changed agent: new archive, old one kept.
	again, err := Build(agent, filepath.Join(dir, "out"))
	if err != nil || again != path {
		t.Fatalf("rebuild of identical agent = %q, %v; want %q", again, err, path)
	}
	os.WriteFile(agent, append(payload, '!'), 0o755)
	changed, err := Build(agent, filepath.Join(dir, "out"))
	if err != nil || changed == path {
		t.Fatalf("changed agent produced %q, %v", changed, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Error("old archive was removed while a VM might still use it")
	}
}

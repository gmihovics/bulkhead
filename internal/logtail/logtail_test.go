package logtail

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTail(t *testing.T) {
	long := strings.Repeat("x", 100<<10) // spans scan chunks
	for _, tc := range []struct {
		content string
		n       int
		want    string
	}{
		{"a\nb\nc\n", 2, "b\nc\n"},
		{"a\nb\nc\n", 1, "c\n"},
		{"a\nb\nc\n", 3, "a\nb\nc\n"},
		{"a\nb\nc\n", 9, "a\nb\nc\n"},
		{"a\nb\nc\n", 0, "a\nb\nc\n"},
		{"a\nb\nc", 1, "c"},
		{"a\nb\nc", 2, "b\nc"},
		{"\n\n", 1, "\n"},
		{"", 5, ""},
		{"a\n" + long + "\nb\n", 2, long + "\nb\n"},
	} {
		path := filepath.Join(t.TempDir(), "log")
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := Tail(f, tc.n, &out); err != nil {
			t.Fatal(err)
		}
		f.Close()
		if out.String() != tc.want {
			t.Errorf("Tail(%.20q, %d) = %.40q, want %.40q", tc.content, tc.n, out.String(), tc.want)
		}
	}
}

func TestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	if b, err := File(path, 10, 0); err != nil || b != nil {
		t.Errorf("missing file = %q, %v; want empty, no error", b, err)
	}
	if err := os.WriteFile(path, []byte("aaaa\nbbbb\ncccc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A byte limit keeps only whole lines.
	for max, want := range map[int64]string{10: "bbbb\ncccc\n", 9: "cccc\n", 12: "bbbb\ncccc\n", 4: ""} {
		if b, _ := File(path, 0, max); string(b) != want {
			t.Errorf("File(max %d) = %q, want %q", max, b, want)
		}
	}
	if b, _ := File(path, 2, 0); string(b) != "bbbb\ncccc\n" {
		t.Errorf("File(2 lines) = %q", b)
	}
}

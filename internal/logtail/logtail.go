// Package logtail reads the end of log files and follows them.
package logtail

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"
)

// Tail copies the last n lines of f (all if n <= 0) to w and leaves f at
// its end.
func Tail(f *os.File, n int, w io.Writer) error {
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	start := int64(0)
	if n > 0 {
		// Scan back for the n-th newline before the last line; a newline
		// ending the file does not start another line.
		const chunk = 64 << 10
		buf := make([]byte, chunk)
		seen := 0
	scan:
		for pos := end; pos > 0; {
			size := min(int64(chunk), pos)
			pos -= size
			if _, err := f.ReadAt(buf[:size], pos); err != nil {
				return err
			}
			for i := size - 1; i >= 0; i-- {
				if buf[i] == '\n' && pos+i != end-1 {
					if seen++; seen == n {
						start = pos + i + 1
						break scan
					}
				}
			}
		}
	}
	_, err = io.Copy(w, io.NewSectionReader(f, start, end-start))
	return err
}

// File returns the last n lines of the file at path (all if n <= 0), at
// most max bytes of them. A missing file is empty, not an error.
func File(path string, n int, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf limitedBuffer
	buf.max = max
	if err := Tail(f, n, &buf); err != nil {
		return nil, err
	}
	return buf.b, nil
}

// limitedBuffer keeps the last max bytes written to it, cut at a line start.
type limitedBuffer struct {
	b   []byte
	max int64
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.b = append(l.b, p...)
	if over := int64(len(l.b)) - l.max; l.max > 0 && over > 0 {
		cut := l.b[over:]
		if l.b[over-1] != '\n' { // mid-line: drop the partial line
			if i := bytes.IndexByte(cut, '\n'); i >= 0 {
				cut = cut[i+1:]
			} else {
				cut = nil
			}
		}
		l.b = append(l.b[:0], cut...)
	}
	return len(p), nil
}

// Follow prints what is appended to the log until ctx is done. If the
// log is replaced (rotated at a daemon start) it continues in the new one.
func Follow(ctx context.Context, path string, f *os.File, w io.Writer) error {
	for {
		if _, err := io.Copy(w, f); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(250 * time.Millisecond):
		}
		cur, err := f.Stat()
		if err != nil {
			return err
		}
		if fi, err := os.Stat(path); err == nil && !os.SameFile(cur, fi) {
			io.Copy(w, f) // the rest of the old file
			nf, err := os.Open(path)
			if err != nil {
				return err
			}
			f.Close()
			f = nf
		}
	}
}

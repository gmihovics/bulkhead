// Package egresslog reads the per-sandbox proxy log (JSON lines written by
// the egress proxy) into decisions the CLI can show.
package egresslog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"time"

	"github.com/gmihovics/bulkhead/internal/logtail"
)

type Decision string

const (
	Allowed Decision = "allowed"
	Denied  Decision = "denied"
	Revoked Decision = "revoked"
	Failed  Decision = "failed"
	Policy  Decision = "policy"
)

type Entry struct {
	Time     time.Time `json:"time"`
	Decision Decision  `json:"decision"`
	Host     string    `json:"host"`
	Detail   string    `json:"detail"` // mode for allowed, reason or error otherwise
}

type record struct {
	Time   time.Time `json:"time"`
	Msg    string    `json:"msg"`
	Host   string    `json:"host"`
	Mode   string    `json:"mode"`
	Method string    `json:"method"`
	Reason string    `json:"reason"`
	Err    string    `json:"err"`
	Allow  []string  `json:"allow"`
}

// Parse converts one log line. ok is false for lines that are not egress
// decisions (malformed or unrelated messages).
func Parse(line []byte) (e Entry, ok bool) {
	var r record
	if json.Unmarshal(line, &r) != nil {
		return Entry{}, false
	}
	e = Entry{Time: r.Time, Host: r.Host}
	switch r.Msg {
	case "egress":
		e.Decision, e.Detail = Allowed, r.Mode
		if r.Method != "" {
			e.Detail += " " + r.Method
		}
	case "egress denied":
		e.Decision, e.Detail = Denied, r.Reason
	case "egress revoked":
		e.Decision, e.Detail = Revoked, r.Reason
	case "egress dial failed", "upstream error":
		e.Decision, e.Detail = Failed, r.Err
	case "policy updated":
		e.Decision = Policy
		b, _ := json.Marshal(r.Allow)
		e.Detail = "allow=" + string(b)
	default:
		return Entry{}, false
	}
	return e, true
}

// Last returns the decisions among the last n lines of the log at path.
func Last(path string, n int) ([]Entry, error) {
	b, err := logtail.File(path, n, 8<<20)
	if err != nil {
		return nil, err
	}
	out := []Entry{}
	_, err = scan(bytes.NewReader(b), func(e Entry) { out = append(out, e) })
	return out, err
}

// Read returns every decision in the log at path. A missing log (a sandbox
// that never started) is not an error.
func Read(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	_, err = scan(f, func(e Entry) { out = append(out, e) })
	return out, err
}

// scan reads complete lines from r and returns the bytes consumed, so a
// follower can resume after a partially written last line.
func scan(r io.Reader, fn func(Entry)) (int64, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var n int64
	for {
		line, err := br.ReadBytes('\n')
		if err == io.EOF {
			return n, nil // an unterminated line is retried on the next pass
		}
		if err != nil {
			return n, err
		}
		n += int64(len(line))
		if e, ok := Parse(line); ok {
			fn(e)
		}
	}
}

// Follow calls fn for each decision appended to path until ctx ends. With
// fromStart it first replays the existing log.
func Follow(ctx context.Context, path string, fromStart bool, fn func(Entry)) error {
	var offset int64
	if !fromStart {
		var err error
		if offset, err = endOfLastLine(path); err != nil {
			return err
		}
	}
	tick := time.NewTicker(300 * time.Millisecond)
	defer tick.Stop()
	for {
		if f, err := os.Open(path); err == nil {
			if st, err := f.Stat(); err == nil && st.Size() < offset {
				offset = 0 // log was replaced
			}
			if _, err := f.Seek(offset, io.SeekStart); err == nil {
				n, err := scan(f, fn)
				offset += n
				if err != nil {
					f.Close()
					return err
				}
			}
			f.Close()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// endOfLastLine returns the offset just past the last newline in path, so a
// follower that starts while a line is being written still reads all of it.
func endOfLastLine(path string) (int64, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	const window = 64 << 10 // longer than any log line
	start := max(st.Size()-window, 0)
	buf := make([]byte, st.Size()-start)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return 0, err
	}
	if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
		return start + int64(i) + 1, nil
	}
	return start, nil
}

type Denial struct {
	Host  string
	Count int
	Last  time.Time
}

// Denials groups denied requests by host, most frequent first.
func Denials(entries []Entry) []Denial {
	byHost := map[string]*Denial{}
	for _, e := range entries {
		if e.Decision != Denied {
			continue
		}
		d := byHost[e.Host]
		if d == nil {
			d = &Denial{Host: e.Host}
			byHost[e.Host] = d
		}
		d.Count++
		if e.Time.After(d.Last) {
			d.Last = e.Time
		}
	}
	out := make([]Denial, 0, len(byHost))
	for _, d := range byHost {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Host < out[j].Host
	})
	return out
}

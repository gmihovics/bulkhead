package egresslog

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const sample = `{"time":"2026-12-15T10:00:00Z","level":"INFO","msg":"egress","sandbox":"s","host":"a.com","mode":"tunnel"}
{"time":"2026-12-15T10:00:01Z","level":"WARN","msg":"egress denied","sandbox":"s","host":"b.com","reason":"host not in allowlist"}
not json
{"time":"2026-12-15T10:00:02Z","level":"WARN","msg":"egress denied","sandbox":"s","host":"c.com","reason":"host not in allowlist"}
{"time":"2026-12-15T10:00:03Z","level":"WARN","msg":"egress denied","sandbox":"s","host":"b.com","reason":"host not in allowlist"}
{"time":"2026-12-15T10:00:04Z","level":"INFO","msg":"policy updated","sandbox":"s","allow":["a.com","b.com"]}
{"time":"2026-12-15T10:00:05Z","level":"WARN","msg":"egress revoked","sandbox":"s","host":"a.com","reason":"host removed from allowlist"}
{"time":"2026-12-15T10:00:06Z","level":"DEBUG","msg":"something else"}
`

func TestReadAndDenials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.log")
	os.WriteFile(path, []byte(sample), 0o600)
	entries, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []Decision{Allowed, Denied, Denied, Denied, Policy, Revoked}
	if len(entries) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(entries), len(want), entries)
	}
	for i, d := range want {
		if entries[i].Decision != d {
			t.Errorf("entry %d = %s, want %s", i, entries[i].Decision, d)
		}
	}
	if entries[4].Detail != `allow=["a.com","b.com"]` {
		t.Errorf("policy detail = %q", entries[4].Detail)
	}

	ds := Denials(entries)
	if len(ds) != 2 || ds[0].Host != "b.com" || ds[0].Count != 2 || ds[1].Host != "c.com" {
		t.Fatalf("denials = %+v", ds)
	}
	if !ds[0].Last.Equal(time.Date(2026, 12, 15, 10, 0, 3, 0, time.UTC)) {
		t.Errorf("last = %v", ds[0].Last)
	}

	if entries, err := Read(filepath.Join(t.TempDir(), "absent.log")); err != nil || entries != nil {
		t.Errorf("missing log = %v, %v", entries, err)
	}
}

func TestFollowSeesAppendsAndPartialLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.log")
	os.WriteFile(path, []byte(sample), 0o600)

	var mu sync.Mutex
	var got []Entry
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Follow(ctx, path, false, func(e Entry) { mu.Lock(); got = append(got, e); mu.Unlock() })
	}()

	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	line := `{"time":"2026-12-15T11:00:00Z","msg":"egress denied","host":"new.com","reason":"x"}` + "\n"
	f.WriteString(line[:30]) // a partial write must not be lost or misparsed
	time.Sleep(700 * time.Millisecond)
	f.WriteString(line[30:])
	f.Close()

	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Host != "new.com" || got[0].Decision != Denied {
		t.Fatalf("followed entries = %+v (existing log must be skipped without fromStart)", got)
	}
}

package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/store"
)

func TestShares(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{store: st, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := st.SaveSandbox(store.Sandbox{Name: "box"}); err != nil {
		t.Fatal(err)
	}

	created, err := d.CreateShare(api.ShareRequest{Sandbox: "box", Label: "pair session"})
	if err != nil {
		t.Fatal(err)
	}
	if life := created.ExpiresAt.Sub(created.CreatedAt); life != defaultShareLifetime {
		t.Errorf("default lifetime %s", life)
	}
	got, err := d.CheckShare(created.Token)
	if err != nil || got.ID != created.ID || got.Sandbox != "box" {
		t.Fatalf("CheckShare = %+v, %v", got, err)
	}
	// Only the token's hash is on disk.
	b, _ := os.ReadFile(d.sharesPath())
	if strings.Contains(string(b), created.Token) {
		t.Error("the token itself must not be stored")
	}
	if st, _ := os.Stat(d.sharesPath()); st.Mode().Perm() != 0o600 {
		t.Errorf("shares.json mode %o", st.Mode().Perm())
	}

	for _, tc := range []api.ShareRequest{
		{Sandbox: "nope"},
		{Sandbox: "box", Expires: "8 hours"},
		{Sandbox: "box", Expires: "-1h"},
		{Sandbox: "box", Expires: "200h"},
	} {
		if _, err := d.CreateShare(tc); err == nil {
			t.Errorf("CreateShare(%+v) must fail", tc)
		}
	}
	for _, bad := range []string{"", "x", created.Token + "x"} {
		if _, err := d.CheckShare(bad); !errors.Is(err, ErrShareInvalid) || statusFor(err) != 403 {
			t.Errorf("CheckShare(%q) = %v", bad, err)
		}
	}

	// Expired shares open nothing and are dropped.
	short, _ := d.CreateShare(api.ShareRequest{Sandbox: "box", Expires: "1ms"})
	time.Sleep(5 * time.Millisecond)
	if _, err := d.CheckShare(short.Token); !errors.Is(err, ErrShareInvalid) {
		t.Errorf("expired share: %v", err)
	}
	if list, _ := d.Shares(); len(list) != 1 {
		t.Errorf("Shares = %+v, want only the live one", list)
	}

	if err := d.RevokeShare(created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CheckShare(created.Token); !errors.Is(err, ErrShareInvalid) {
		t.Errorf("revoked share: %v", err)
	}
	if err := d.RevokeShare(created.ID); statusFor(err) != 404 {
		t.Errorf("revoke twice: %v", err)
	}

	// Removing the sandbox ends its shares.
	again, _ := d.CreateShare(api.ShareRequest{Sandbox: "box"})
	if err := d.Remove(context.Background(), "box", true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CheckShare(again.Token); !errors.Is(err, ErrShareInvalid) {
		t.Errorf("share of a removed sandbox: %v", err)
	}
}

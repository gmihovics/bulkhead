package daemon

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/store"
)

const (
	defaultShareLifetime = 8 * time.Hour
	maxShareLifetime     = 7 * 24 * time.Hour
)

// ErrShareInvalid means a token opens no share: unknown, revoked or
// expired. Callers do not learn which.
var ErrShareInvalid = fmt.Errorf("%w: this share link is not valid (revoked, expired or mistyped)", ErrForbidden)

// storedShare is a share as kept on disk: the token only as its SHA-256,
// so a copy of the state directory opens nothing.
type storedShare struct {
	api.Share
	TokenHash string `json:"tokenHash"`
}

func (d *Daemon) sharesPath() string { return filepath.Join(d.store.Root, "shares.json") }

// loadShares reads the shares, dropping expired ones. Callers hold d.mu.
func (d *Daemon) loadShares() ([]storedShare, error) {
	b, err := os.ReadFile(d.sharesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var shares []storedShare
	if err := json.Unmarshal(b, &shares); err != nil {
		return nil, fmt.Errorf("%s: %w", d.sharesPath(), err)
	}
	now := time.Now()
	return slices.DeleteFunc(shares, func(s storedShare) bool { return !now.Before(s.ExpiresAt) }), nil
}

func (d *Daemon) saveShares(shares []storedShare) error {
	if shares == nil {
		shares = []storedShare{}
	}
	b, err := json.MarshalIndent(shares, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.sharesPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.sharesPath())
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// CreateShare gives whoever holds the returned token access to one
// sandbox, until it expires or is revoked.
func (d *Daemon) CreateShare(req api.ShareRequest) (api.ShareCreated, error) {
	if _, err := d.store.GetSandbox(req.Sandbox); err != nil {
		return api.ShareCreated{}, err
	}
	life := defaultShareLifetime
	if req.Expires != "" {
		var err error
		if life, err = time.ParseDuration(req.Expires); err != nil || life <= 0 {
			return api.ShareCreated{}, fmt.Errorf("%w: expires must be a duration like 8h", ErrInvalid)
		}
	}
	if life > maxShareLifetime {
		return api.ShareCreated{}, fmt.Errorf("%w: shares last at most %s", ErrInvalid, maxShareLifetime)
	}
	if len(req.Label) > 100 {
		return api.ShareCreated{}, fmt.Errorf("%w: label too long", ErrInvalid)
	}
	token, err := randomString(32)
	if err != nil {
		return api.ShareCreated{}, err
	}
	id, err := randomString(6)
	if err != nil {
		return api.ShareCreated{}, err
	}
	now := time.Now().UTC()
	s := storedShare{
		Share:     api.Share{ID: id, Sandbox: req.Sandbox, Label: req.Label, CreatedAt: now, ExpiresAt: now.Add(life)},
		TokenHash: hashToken(token),
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	shares, err := d.loadShares()
	if err != nil {
		return api.ShareCreated{}, err
	}
	if err := d.saveShares(append(shares, s)); err != nil {
		return api.ShareCreated{}, err
	}
	d.log.Info("share created", "id", id, "sandbox", req.Sandbox, "expires", s.ExpiresAt)
	return api.ShareCreated{Share: s.Share, Token: token}, nil
}

// Shares lists the shares that have not expired.
func (d *Daemon) Shares() ([]api.Share, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	shares, err := d.loadShares()
	if err != nil {
		return nil, err
	}
	out := make([]api.Share, 0, len(shares))
	for _, s := range shares {
		out = append(out, s.Share)
	}
	return out, nil
}

// RevokeShare ends a share; bulkhead-web closes its open terminals at its
// next check.
func (d *Daemon) RevokeShare(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	shares, err := d.loadShares()
	if err != nil {
		return err
	}
	n := len(shares)
	shares = slices.DeleteFunc(shares, func(s storedShare) bool { return s.ID == id })
	if len(shares) == n {
		return fmt.Errorf("share %q: %w", id, store.ErrNotFound)
	}
	d.log.Info("share revoked", "id", id)
	return d.saveShares(shares)
}

// CheckShare returns the share a token opens.
func (d *Daemon) CheckShare(token string) (api.Share, error) {
	if token == "" {
		return api.Share{}, ErrShareInvalid
	}
	h := hashToken(token)
	d.mu.Lock()
	defer d.mu.Unlock()
	shares, err := d.loadShares()
	if err != nil {
		return api.Share{}, err
	}
	for _, s := range shares {
		if s.TokenHash == h {
			return s.Share, nil
		}
	}
	return api.Share{}, ErrShareInvalid
}

// revokeSharesOf ends the shares of a removed sandbox. Callers hold d.mu.
func (d *Daemon) revokeSharesOf(sandbox string) error {
	shares, err := d.loadShares()
	if err != nil {
		return err
	}
	n := len(shares)
	shares = slices.DeleteFunc(shares, func(s storedShare) bool { return s.Sandbox == sandbox })
	if len(shares) == n {
		return nil
	}
	return d.saveShares(shares)
}

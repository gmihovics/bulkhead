package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/store"
)

// Imported shares are sandboxes others shared with you, saved from their
// links. imports.json is owner-only; it holds the tokens, which grant
// access to someone else's sandbox until it expires or they revoke it.

func (d *Daemon) importsPath() string { return filepath.Join(d.store.Root, "imports.json") }

// loadImports reads them, dropping expired ones. Callers hold d.mu.
func (d *Daemon) loadImports() ([]api.ImportedShare, error) {
	b, err := os.ReadFile(d.importsPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []api.ImportedShare
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", d.importsPath(), err)
	}
	now := time.Now()
	return slices.DeleteFunc(list, func(s api.ImportedShare) bool { return !now.Before(s.ExpiresAt) }), nil
}

func (d *Daemon) saveImports(list []api.ImportedShare) error {
	if list == nil {
		list = []api.ImportedShare{}
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.importsPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.importsPath())
}

// AddImport saves a share someone gave you. The caller (bulkhead-web or
// the CLI) has checked it with the owner's listener, which supplied the
// sandbox, label and expiry. Importing the same link again updates it.
func (d *Daemon) AddImport(s api.ImportedShare) (api.ImportedShare, error) {
	if u, err := url.Parse(s.Base); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || s.Token == "" {
		return api.ImportedShare{}, fmt.Errorf("%w: base must be like https://host, with a token", ErrInvalid)
	}
	if s.Sandbox == "" || len(s.Sandbox) > 63 || len(s.Label) > 100 {
		return api.ImportedShare{}, fmt.Errorf("%w: sandbox name or label", ErrInvalid)
	}
	if !time.Now().Before(s.ExpiresAt) {
		return api.ImportedShare{}, fmt.Errorf("%w: this share has expired", ErrInvalid)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	list, err := d.loadImports()
	if err != nil {
		return api.ImportedShare{}, err
	}
	s.Revoked = false
	s.ImportedAt = time.Now().UTC()
	if i := slices.IndexFunc(list, func(e api.ImportedShare) bool { return e.Base == s.Base && e.Token == s.Token }); i >= 0 {
		s.ID = list[i].ID
		list[i] = s
	} else {
		if s.ID, err = randomString(6); err != nil {
			return api.ImportedShare{}, err
		}
		list = append(list, s)
	}
	if err := d.saveImports(list); err != nil {
		return api.ImportedShare{}, err
	}
	d.log.Info("imported a share", "id", s.ID, "sandbox", s.Sandbox, "from", s.Base, "expires", s.ExpiresAt)
	s.Token = ""
	return s, nil
}

// Imports lists imported shares, without their tokens.
func (d *Daemon) Imports() ([]api.ImportedShare, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	list, err := d.loadImports()
	if err != nil {
		return nil, err
	}
	out := make([]api.ImportedShare, 0, len(list))
	for _, s := range list {
		s.Token = ""
		out = append(out, s)
	}
	return out, nil
}

// Import returns one imported share with its token, to connect with.
func (d *Daemon) Import(id string) (api.ImportedShare, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	list, err := d.loadImports()
	if err != nil {
		return api.ImportedShare{}, err
	}
	for _, s := range list {
		if s.ID == id {
			return s, nil
		}
	}
	return api.ImportedShare{}, fmt.Errorf("imported share %q: %w", id, store.ErrNotFound)
}

// UpdateImport records that the owner revoked an imported share.
func (d *Daemon) UpdateImport(id string, u api.ImportedShareUpdate) error {
	return d.editImports(func(list []api.ImportedShare) ([]api.ImportedShare, error) {
		i := slices.IndexFunc(list, func(s api.ImportedShare) bool { return s.ID == id })
		if i < 0 {
			return nil, fmt.Errorf("imported share %q: %w", id, store.ErrNotFound)
		}
		if u.Revoked && !list[i].Revoked {
			d.log.Info("an imported share was revoked by its owner", "id", id, "sandbox", list[i].Sandbox)
		}
		list[i].Revoked = u.Revoked
		return list, nil
	})
}

// RemoveImport forgets an imported share.
func (d *Daemon) RemoveImport(id string) error {
	return d.editImports(func(list []api.ImportedShare) ([]api.ImportedShare, error) {
		n := len(list)
		list = slices.DeleteFunc(list, func(s api.ImportedShare) bool { return s.ID == id })
		if len(list) == n {
			return nil, fmt.Errorf("imported share %q: %w", id, store.ErrNotFound)
		}
		return list, nil
	})
}

func (d *Daemon) editImports(fn func([]api.ImportedShare) ([]api.ImportedShare, error)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	list, err := d.loadImports()
	if err != nil {
		return err
	}
	if list, err = fn(list); err != nil {
		return err
	}
	return d.saveImports(list)
}

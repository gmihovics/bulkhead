package secrets

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"
)

// A KeySource produces the key-encryption key (KEK) that wraps the store's
// data key.
type KeySource interface {
	// ID names the source: "keychain", "keyfile" or "passphrase".
	ID() string
	// NewKey creates a KEK for a new wrapping, with any parameters needed to
	// derive it again (salts, keychain account names).
	NewKey() (kek, params []byte, err error)
	// Key derives the KEK from stored parameters.
	Key(params []byte) ([]byte, error)
}

// --- key file -----------------------------------------------------------

// KeyFile derives the KEK from a file of random bytes, for headless hosts:
// a service manager supplies the file (systemd credentials can keep it
// TPM-encrypted at rest; Kubernetes and Docker mount secrets as files).
//
// The file's path (never its contents) is recorded with the store, so a
// restarted daemon can unlock without being told again. Path overrides it,
// for when the file is mounted somewhere else.
type KeyFile struct{ Path string }

const minKeyFileBytes = 32

func (KeyFile) ID() string { return "keyfile" }

type keyFileParams struct {
	Salt []byte `json:"salt"`
	Path string `json:"path,omitempty"`
}

func (k KeyFile) NewKey() ([]byte, []byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	kek, err := k.derive(salt)
	if err != nil {
		return nil, nil, err
	}
	params, err := marshalParams(keyFileParams{Salt: salt, Path: k.Path})
	return kek, params, err
}

func (k KeyFile) Key(params []byte) ([]byte, error) {
	var p keyFileParams
	if err := unmarshalParams(params, &p); err != nil {
		return nil, err
	}
	if k.Path == "" {
		k.Path = p.Path
	}
	return k.derive(p.Salt)
}

func (k KeyFile) derive(salt []byte) ([]byte, error) {
	if k.Path == "" {
		return nil, errors.New("no key file configured")
	}
	st, err := os.Stat(k.Path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key file %s is readable by other users (mode %o); chmod 600 it", k.Path, st.Mode().Perm())
	}
	material, err := os.ReadFile(k.Path)
	if err != nil {
		return nil, err
	}
	if len(material) < minKeyFileBytes {
		return nil, fmt.Errorf("key file %s holds %d bytes; it needs at least %d random bytes", k.Path, len(material), minKeyFileBytes)
	}
	return hkdf.Key(sha256.New, material, salt, "bulkhead secret store key file", dekSize)
}

// CreateKeyFile writes a new key file of random bytes, refusing to replace
// an existing one.
func CreateKeyFile(path string) error {
	key := make([]byte, 64)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// --- passphrase ---------------------------------------------------------

// Passphrase derives the KEK from a passphrase with Argon2id, for hosts
// that are unlocked by hand after boot.
type Passphrase struct{ Value []byte }

func (Passphrase) ID() string { return "passphrase" }

type passphraseParams struct {
	Salt    []byte `json:"salt"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memoryKiB"`
	Threads uint8  `json:"threads"`
}

// MinPassphraseLength is enforced when a passphrase is set, not when one is
// used, so a policy change never locks anyone out.
const MinPassphraseLength = 12

func (p Passphrase) NewKey() ([]byte, []byte, error) {
	if len(p.Value) < MinPassphraseLength {
		return nil, nil, fmt.Errorf("passphrase must be at least %d characters", MinPassphraseLength)
	}
	params := passphraseParams{Time: 3, Memory: 64 * 1024, Threads: 4, Salt: make([]byte, 16)}
	if _, err := rand.Read(params.Salt); err != nil {
		return nil, nil, err
	}
	enc, err := marshalParams(params)
	if err != nil {
		return nil, nil, err
	}
	return p.derive(params), enc, nil
}

func (p Passphrase) Key(params []byte) ([]byte, error) {
	var pp passphraseParams
	if err := unmarshalParams(params, &pp); err != nil {
		return nil, err
	}
	return p.derive(pp), nil
}

func (p Passphrase) derive(pp passphraseParams) []byte {
	return argon2.IDKey(p.Value, pp.Salt, pp.Time, pp.Memory, pp.Threads, dekSize)
}

// --- keychain -----------------------------------------------------------

// Keychain keeps a random KEK in the OS keychain (macOS Keychain), which
// the OS unlocks with the user's login.
type Keychain struct{}

const keychainService = "dev.bulkhead.secret-store"

var errKeychainItemNotFound = errors.New("keychain item not found")

func (Keychain) ID() string { return "keychain" }

type keychainParams struct {
	Account string `json:"account"`
}

func (Keychain) NewKey() ([]byte, []byte, error) {
	kek := make([]byte, dekSize)
	if _, err := rand.Read(kek); err != nil {
		return nil, nil, err
	}
	acct := make([]byte, 8)
	if _, err := rand.Read(acct); err != nil {
		return nil, nil, err
	}
	account := "store-" + hex.EncodeToString(acct)
	if err := keychainSet(keychainService, account, kek); err != nil {
		return nil, nil, err
	}
	params, err := marshalParams(keychainParams{Account: account})
	return kek, params, err
}

func (Keychain) Key(params []byte) ([]byte, error) {
	var p keychainParams
	if err := unmarshalParams(params, &p); err != nil {
		return nil, err
	}
	return keychainGet(keychainService, p.Account)
}

// KeychainSupported reports whether this platform has a keychain backend.
func KeychainSupported() bool { return keychainSupported }

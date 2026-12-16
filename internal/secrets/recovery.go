package secrets

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strings"
)

// A recovery key is a machine-generated unlock method for when the
// everyday one is gone: a new machine (the keychain item is this-device-only
// and never migrates), a reset keychain, a lost key file. Unlike a
// passphrase it has enough entropy (160 bits) that guessing it offline is
// out of reach, so it needs no slow key derivation.
//
// Format: 20 random bytes and a 2-byte checksum, base32 in groups of four,
// e.g. "ABCD-EFGH-...". The checksum turns typos into a clear error instead
// of a failed unlock.
const (
	recoveryKeyBytes  = 20
	recoveryCheckSize = 2
)

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

var (
	ErrRecoveryKeyMalformed = errors.New("not a recovery key: expected groups like ABCD-EFGH-…")
	ErrRecoveryKeyChecksum  = errors.New("recovery key checksum does not match; check it for typos")
)

// GenerateRecoveryKey returns a new random recovery key in display form.
func GenerateRecoveryKey() (string, error) {
	raw := make([]byte, recoveryKeyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	enc := recoveryEncoding.EncodeToString(append(raw, sum[:recoveryCheckSize]...))
	var groups []string
	for i := 0; i < len(enc); i += 4 {
		groups = append(groups, enc[i:min(i+4, len(enc))])
	}
	return strings.Join(groups, "-"), nil
}

// parseRecoveryKey validates a recovery key typed or pasted in any case,
// with or without dashes and spaces, and returns its random bytes.
func parseRecoveryKey(s string) ([]byte, error) {
	norm := strings.Map(func(r rune) rune {
		switch {
		case r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r':
			return -1
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, s)
	b, err := recoveryEncoding.DecodeString(norm)
	if err != nil || len(b) != recoveryKeyBytes+recoveryCheckSize {
		return nil, ErrRecoveryKeyMalformed
	}
	raw, check := b[:recoveryKeyBytes], b[recoveryKeyBytes:]
	sum := sha256.Sum256(raw)
	if !bytes.Equal(check, sum[:recoveryCheckSize]) {
		return nil, ErrRecoveryKeyChecksum
	}
	return raw, nil
}

// RecoveryKey unlocks the store with a recovery key.
type RecoveryKey struct{ Value string }

func (RecoveryKey) ID() string { return "recovery-key" }

type recoveryParams struct {
	Salt []byte `json:"salt"`
}

func (k RecoveryKey) NewKey() ([]byte, []byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	kek, err := k.derive(salt)
	if err != nil {
		return nil, nil, err
	}
	params, err := marshalParams(recoveryParams{Salt: salt})
	return kek, params, err
}

func (k RecoveryKey) Key(params []byte) ([]byte, error) {
	var p recoveryParams
	if err := unmarshalParams(params, &p); err != nil {
		return nil, err
	}
	return k.derive(p.Salt)
}

func (k RecoveryKey) derive(salt []byte) ([]byte, error) {
	raw, err := parseRecoveryKey(k.Value)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, raw, salt, "bulkhead secret store recovery key", dekSize)
}

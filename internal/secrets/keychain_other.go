//go:build !darwin

package secrets

import "errors"

// No keychain backend yet outside macOS; Linux hosts use a key file or a
// passphrase. (The Secret Service keyring is a possible later addition.)
const keychainSupported = false

var errNoKeychain = errors.New("the keychain unlock method is only available on macOS; use a key file or a passphrase")

func keychainSet(service, account string, data []byte) error { return errNoKeychain }
func keychainGet(service, account string) ([]byte, error)    { return nil, errNoKeychain }
func keychainDelete(service, account string) error           { return errNoKeychain }

package supervisor

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// loadTrustedCAs reads every certificate from the given PEM files and
// returns each one re-encoded on its own. Non-CA certificates are rejected:
// trust anchors handed to a guest must be able to sign, and a leaf here is
// almost certainly a configuration mistake.
func loadTrustedCAs(root string, paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			p = filepath.Join(root, p)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("guestTrustedCAs: %w", err)
		}
		n := 0
		for {
			var block *pem.Block
			block, data = pem.Decode(data)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("guestTrustedCAs: %s: %w", p, err)
			}
			if !cert.IsCA {
				return nil, fmt.Errorf("guestTrustedCAs: %s: %q is not a CA certificate", p, cert.Subject)
			}
			out = append(out, string(pem.EncodeToMemory(block)))
			n++
		}
		if n == 0 {
			return nil, fmt.Errorf("guestTrustedCAs: %s: %w", p, errors.New("no certificates found"))
		}
	}
	return out, nil
}

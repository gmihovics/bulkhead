//go:build e2e

package e2e

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// guestProxyCA is the proxy CA certificate the guest trusts: the first in
// /etc/bulkhead/ca.pem.
func guestProxyCA(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(mustSh(t, name, "cat /etc/bulkhead/ca.pem")))
	if block == nil {
		t.Fatal("no certificate in the guest's /etc/bulkhead/ca.pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// Guests trust the proxy CA only for credential hosts, and its key is
// never written to disk.
func TestScopedProxyCA(t *testing.T) {
	name := sandbox(t, "")
	mustCLI(t, "start", name)

	ca := guestProxyCA(t, name)
	if !ca.PermittedDNSDomainsCritical {
		t.Error("name constraints must be critical")
	}
	cfg, err := testStore.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, r := range cfg.Credentials {
		want = append(want, r.Host)
	}
	slices.Sort(want)
	want = slices.Compact(want)
	if !slices.Equal(ca.PermittedDNSDomains, want) {
		t.Errorf("CA permits %v, want the credential hosts %v", ca.PermittedDNSDomains, want)
	}

	// No CA private key anywhere in the state directory.
	filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(d.Name(), "key") && strings.HasSuffix(d.Name(), ".pem") {
			t.Errorf("key material on disk: %s", p)
		}
		return nil
	})

	// A credential defined while it runs: the guest gets a reissued CA.
	t.Cleanup(func() { cli(t, "", "credential", "rm", "--force", "e2e-ca-scope") })
	mustCLI(t, "credential", "add", "e2e-ca-scope", "--host", "example.org", "--secret", "e2e-ca-scope")
	eventually(t, 20, func() error {
		if c := guestProxyCA(t, name); !slices.Contains(c.PermittedDNSDomains, "example.org") {
			time.Sleep(500 * time.Millisecond)
			return fmt.Errorf("guest CA permits %v; want example.org added", c.PermittedDNSDomains)
		}
		return nil
	})
	// And the system trust store follows (curl uses it).
	if out := mustSh(t, name, "grep -c 'BEGIN CERTIFICATE' /etc/ssl/certs/ca-certificates.crt"); strings.TrimSpace(out) == "0" {
		t.Error("system bundle is empty")
	}
}

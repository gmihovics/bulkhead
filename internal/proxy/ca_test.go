package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

// verify checks a leaf the way a guest would: against the CA certificate
// it trusts, with the CA's name constraints applied.
func verify(t *testing.T, ca *CA, trusted []byte, host string) error {
	t.Helper()
	leaf, err := ca.CertFor(host)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(trusted)
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	_, err = leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool, CurrentTime: time.Now()})
	return err
}

func TestScopedCA(t *testing.T) {
	ca, err := NewScopedCA([]string{"API.GitHub.com", "10.1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	trusted := ca.CertPEM()
	for _, host := range []string{"api.github.com", "uploads.api.github.com", "10.1.2.3"} {
		if err := verify(t, ca, trusted, host); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	// The proxy will not issue outside the scope...
	for _, host := range []string{"github.com", "evil.example", "api.github.com.evil.example", "10.1.2.4"} {
		if _, err := ca.CertFor(host); err == nil || !strings.Contains(err.Error(), "outside") {
			t.Errorf("CertFor(%s) = %v, want refusal", host, err)
		}
	}
	// ...and a guest would reject such a leaf even if the key were used to
	// sign one: the constraints are in the certificate it trusts.
	block, _ := pem.Decode(trusted)
	root, _ := x509.ParseCertificate(block.Bytes)
	if !root.PermittedDNSDomainsCritical || len(root.PermittedIPRanges) != 1 {
		t.Errorf("constraints: critical=%v dns=%v ip=%v", root.PermittedDNSDomainsCritical, root.PermittedDNSDomains, root.PermittedIPRanges)
	}
	rogue := &CA{key: ca.key, cert: ca.cert, certPEM: ca.certPEM, scope: []string{"evil.example"}, cache: map[string]*tls.Certificate{}}
	if err := verify(t, rogue, trusted, "evil.example"); err == nil {
		t.Error("a leaf for a host outside the constraints must not verify")
	}
}

func TestEmptyScopeTrustsNothing(t *testing.T) {
	ca, err := NewScopedCA(nil)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(ca.CertPEM())
	root, _ := x509.ParseCertificate(block.Bytes)
	if len(root.PermittedDNSDomains) == 0 || len(root.PermittedIPRanges) == 0 {
		t.Fatalf("an empty scope must still constrain every name type: %v %v", root.PermittedDNSDomains, root.PermittedIPRanges)
	}
	rogue := &CA{key: ca.key, cert: ca.cert, certPEM: ca.certPEM, scope: []string{"example.com", "1.2.3.4"}, cache: map[string]*tls.Certificate{}}
	for _, host := range []string{"example.com", "1.2.3.4"} {
		if err := verify(t, rogue, ca.CertPEM(), host); err == nil {
			t.Errorf("%s verified under an empty scope", host)
		}
	}
}

func TestRescope(t *testing.T) {
	ca, err := NewScopedCA([]string{"a.example"})
	if err != nil {
		t.Fatal(err)
	}
	old := ca.CertPEM()
	if changed, _ := ca.Rescope([]string{"A.example"}); changed {
		t.Error("same scope must not reissue")
	}
	changed, err := ca.Rescope([]string{"a.example", "b.example"})
	if err != nil || !changed {
		t.Fatalf("Rescope = %v, %v", changed, err)
	}
	if err := verify(t, ca, ca.CertPEM(), "b.example"); err != nil {
		t.Errorf("new host with the new certificate: %v", err)
	}
	// A guest still holding the old certificate keeps working for the old
	// hosts (same key) and gets nothing for the new ones.
	if err := verify(t, ca, old, "a.example"); err != nil {
		t.Errorf("old certificate, old host: %v", err)
	}
	if err := verify(t, ca, old, "b.example"); err == nil {
		t.Error("old certificate must not cover a host added later")
	}
}

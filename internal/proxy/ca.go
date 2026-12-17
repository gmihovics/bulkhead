package proxy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// CA issues leaf certificates for hosts whose traffic the proxy must
// terminate to inject credentials. Each sandbox has its own: the key is
// generated when its supervisor starts and only ever lives in memory, and
// the certificate guests trust carries name constraints, so it is valid
// only for the hosts credentials are defined for. A guest therefore never
// trusts the proxy for any other name.
type CA struct {
	key crypto.Signer

	mu      sync.Mutex
	cert    *x509.Certificate
	certPEM []byte
	scope   []string // canonical hosts the certificate permits
	cache   map[string]*tls.Certificate
}

// NewScopedCA creates a CA, with a fresh key, valid only for hosts (and
// their subdomains, as X.509 name constraints go). No hosts: valid for
// nothing.
func NewScopedCA(hosts []string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	c := &CA{key: key}
	if _, err := c.Rescope(hosts); err != nil {
		return nil, err
	}
	return c, nil
}

// Rescope reissues the CA certificate, with the same key, for a new set of
// hosts, and reports whether it changed. Guests must be given the new
// certificate (CertPEM) to trust it for added hosts.
func (c *CA) Rescope(hosts []string) (bool, error) {
	scope := canonicalScope(hosts)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && slices.Equal(scope, c.scope) {
		return false, nil
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "bulkhead egress proxy CA (this sandbox's credential hosts only)"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		// Critical, so a client that cannot apply the constraints rejects
		// the certificate instead of ignoring them.
		PermittedDNSDomainsCritical: true,
	}
	for _, h := range scope {
		if ip := net.ParseIP(h); ip != nil {
			bits := 8 * len(ip.To16())
			if v4 := ip.To4(); v4 != nil {
				ip, bits = v4, 32
			}
			tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		} else {
			tmpl.PermittedDNSDomains = append(tmpl.PermittedDNSDomains, h)
		}
	}
	// A name type without permitted subtrees is unconstrained, so each
	// type gets at least one that matches nothing real.
	if len(tmpl.PermittedDNSDomains) == 0 {
		tmpl.PermittedDNSDomains = []string{"invalid"} // RFC 6761
	}
	if len(tmpl.PermittedIPRanges) == 0 {
		tmpl.PermittedIPRanges = []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(32, 32)}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, c.key.Public(), c.key)
	if err != nil {
		return false, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return false, err
	}
	c.cert = cert
	c.certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	c.scope = scope
	c.cache = map[string]*tls.Certificate{}
	return true, nil
}

func canonicalScope(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h = normalizeHost(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// permits reports whether host is within the certificate's constraints.
func (c *CA) permits(host string) bool {
	for _, s := range c.scope {
		if host == s || strings.HasSuffix(host, "."+s) && net.ParseIP(s) == nil {
			return true
		}
	}
	return false
}

// RetireGlobalCA removes the single CA earlier versions shared between all
// sandboxes, from dir. Its key is deleted; its certificate is kept as
// legacy-ca.pem so supervisors can tell guests to stop trusting it.
func RetireGlobalCA(dir string) error {
	if err := os.Remove(filepath.Join(dir, "ca-key.pem")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	err := os.Rename(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "legacy-ca.pem"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// LegacyCACert is the retired global CA certificate, if any.
func LegacyCACert(dir string) string {
	for _, f := range []string{"legacy-ca.pem", "ca.pem"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			return string(b)
		}
	}
	return ""
}

// CertPEM is the CA certificate guests trust.
func (c *CA) CertPEM() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.certPEM
}

func (c *CA) Pool() *x509.CertPool {
	c.mu.Lock()
	defer c.mu.Unlock()
	pool := x509.NewCertPool()
	pool.AddCert(c.cert)
	return pool
}

// CertFor returns a leaf certificate for host, cached until near expiry. It
// refuses hosts outside the CA's scope: guests would reject them anyway.
func (c *CA) CertFor(host string) (*tls.Certificate, error) {
	host = normalizeHost(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.permits(host) {
		return nil, fmt.Errorf("%s is outside this sandbox's CA scope (no credential is defined for it)", host)
	}
	if cert, ok := c.cache[host]; ok && time.Until(cert.Leaf.NotAfter) > 24*time.Hour {
		return cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 0, 30),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key, Leaf: leaf}
	c.cache[host] = cert
	return cert, nil
}

func randomSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return n
}

package supervisor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func certPEM(t *testing.T, cn string, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadTrustedCAs(t *testing.T) {
	dir := t.TempDir()
	root, inter := certPEM(t, "root", true), certPEM(t, "intermediate", true)
	bundle := writeFile(t, dir, "bundle.pem", root+"# comment between certs\n"+inter)
	single := writeFile(t, dir, "single.pem", certPEM(t, "other", true))

	// Absolute path plus a path relative to the store root.
	got, err := loadTrustedCAs(dir, []string{bundle, filepath.Base(single)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d certs, want 3 (bundle split + single)", len(got))
	}
	if got[0] != root || got[1] != inter {
		t.Error("bundle certificates not returned individually and in order")
	}

	if got, err := loadTrustedCAs(dir, nil); err != nil || len(got) != 0 {
		t.Errorf("no paths: got %v, %v", got, err)
	}
}

func TestLoadTrustedCAsErrors(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"leaf certificate": writeFile(t, dir, "leaf.pem", certPEM(t, "server", false)),
		"no certificates":  writeFile(t, dir, "empty.pem", "not a pem file\n"),
		"missing file":     filepath.Join(dir, "absent.pem"),
	}
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadTrustedCAs(dir, []string{path})
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), "guestTrustedCAs") {
				t.Errorf("error should name the config key: %v", err)
			}
		})
	}
}

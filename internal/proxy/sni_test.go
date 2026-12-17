package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a log sink safe to read while the proxy writes to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// sniHarness runs a TLS upstream and a proxy that inspects the upstream's
// port as it would 443.
type sniHarness struct {
	proxyAddr string
	port      string
	log       *syncBuffer
}

func newSNIHarness(t *testing.T, opts ...func(*Proxy)) *sniHarness {
	t.Helper()
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "upstream ok")
	}))
	t.Cleanup(upstream.Close)
	_, port, _ := net.SplitHostPort(upstream.Listener.Addr().String())

	logs := &syncBuffer{}
	p := New(Policy{Allow: []string{"localhost", "127.0.0.1"}, AllowPrivate: true}, nil, nil,
		slog.New(slog.NewTextHandler(logs, nil)))
	p.tlsPorts = map[string]bool{port: true}
	for _, o := range opts {
		o(p)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go p.Serve(ctx, l)
	return &sniHarness{proxyAddr: l.Addr().String(), port: port, log: logs}
}

// connect opens a CONNECT tunnel to host on the upstream's port.
func (h *sniHarness) connect(t *testing.T, host string) net.Conn {
	t.Helper()
	return openTunnel(t, h.proxyAddr, net.JoinHostPort(host, h.port))
}

// tlsGET performs a TLS handshake with the given server name (none if
// empty) and one HTTP request, returning the response body.
func tlsGET(conn net.Conn, serverName string) (string, error) {
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	tc := tls.Client(conn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		return "", err
	}
	io.WriteString(tc, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestSNIMatchingHostPasses(t *testing.T) {
	h := newSNIHarness(t)
	body, err := tlsGET(h.connect(t, "localhost"), "LocalHost.")
	if err != nil || body != "upstream ok" {
		t.Fatalf("matching SNI: %q, %v", body, err)
	}
}

func TestSNIAbsentPasses(t *testing.T) {
	h := newSNIHarness(t)
	body, err := tlsGET(h.connect(t, "127.0.0.1"), "") // clients omit SNI for IPs
	if err != nil || body != "upstream ok" {
		t.Fatalf("no SNI: %q, %v", body, err)
	}
}

func TestSNIMismatchIsRefused(t *testing.T) {
	h := newSNIHarness(t)
	if _, err := tlsGET(h.connect(t, "localhost"), "evil.example"); err == nil {
		t.Fatal("a tunnel whose SNI names another host must not complete")
	}
	if !strings.Contains(h.log.String(), `TLS server name \"evil.example\" does not match`) {
		t.Errorf("denial not logged with its reason:\n%s", h.log.String())
	}
}

func TestSNINonTLSIsRefused(t *testing.T) {
	h := newSNIHarness(t)
	conn := h.connect(t, "localhost")
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("plain text on an inspected port should be closed, read %d bytes, %v", n, err)
	}
}

func TestSNISilentClientTimesOut(t *testing.T) {
	h := newSNIHarness(t, func(p *Proxy) { p.helloTimeout = 200 * time.Millisecond })
	conn := h.connect(t, "localhost")
	start := time.Now()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("a client that never sends a hello should be cut off: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("cut off after %s, want about the hello timeout", elapsed)
	}
}

// Inside an intercepted (credentialed) session the proxy reads each request;
// a Host header naming another site would front it through this host.
func TestInterceptRejectsMismatchedHost(t *testing.T) {
	ca, err := NewScopedCA([]string{"127.0.0.1", "api.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	reached := make(chan string, 4)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached <- r.Host
	}))
	defer upstream.Close()

	creds := []Credential{{Host: "api.example.test", Header: "x-api-key", Value: func() (string, error) { return "secret", nil }}}
	p := New(Policy{Allow: []string{"api.example.test"}, AllowPrivate: true}, ca, creds, slog.New(slog.DiscardHandler))
	pool := x509.NewCertPool()
	pool.AddCert(upstream.Certificate())
	upstreamAddr := upstream.Listener.Addr().String()
	p.Transport.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: "example.com"}
	p.Transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return p.dialer.DialContext(ctx, network, upstreamAddr)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Serve(ctx, l)

	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: l.Addr().String()}),
		TLSClientConfig: &tls.Config{RootCAs: ca.Pool()},
	}}
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/", nil)
	req.Host = "evil.example"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("fronted Host header: status %d, want 421", resp.StatusCode)
	}
	select {
	case h := <-reached:
		t.Errorf("fronted request reached the upstream (Host %q)", h)
	default:
	}

	// The matching Host still works, with or without a port.
	for _, host := range []string{"api.example.test", "api.example.test:443"} {
		req, _ = http.NewRequest(http.MethodGet, "https://api.example.test/", nil)
		req.Host = host
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("Host %q: status %d", host, resp.StatusCode)
		}
	}
}

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPolicyAllowsHost(t *testing.T) {
	p := Policy{Allow: []string{"api.anthropic.com", "*.githubusercontent.com"}}
	cases := map[string]bool{
		"api.anthropic.com":                  true,
		"API.Anthropic.com.":                 true,
		"evil-api.anthropic.com":             false,
		"raw.githubusercontent.com":          true,
		"githubusercontent.com":              false,
		"githubusercontent.com.attacker.com": false,
		"example.com":                        false,
	}
	for host, want := range cases {
		if got := p.AllowsHost(host); got != want {
			t.Errorf("AllowsHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestPolicyAllowsAddr(t *testing.T) {
	p := Policy{}
	blocked := []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "::1", "fd00:ec2::254", "100.100.100.200", "::ffff:127.0.0.1"}
	for _, a := range blocked {
		if p.AllowsAddr(netip.MustParseAddr(a)) {
			t.Errorf("AllowsAddr(%s) = true, want false", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !p.AllowsAddr(netip.MustParseAddr(a)) {
			t.Errorf("AllowsAddr(%s) = false, want true", a)
		}
	}
}

type harness struct {
	upstream *httptest.Server
	client   *http.Client
	gotKey   chan string
}

func newHarness(t *testing.T, policy Policy, creds []Credential) *harness {
	t.Helper()
	h := &harness{gotKey: make(chan string, 1)}
	h.upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.gotKey <- r.Header.Get("x-api-key")
		io.WriteString(w, "hello")
	}))
	t.Cleanup(h.upstream.Close)

	ca, err := NewScopedCA([]string{"127.0.0.1", "api.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	p := New(policy, ca, creds, slog.New(slog.DiscardHandler))
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(h.upstream.Certificate())
	p.Transport.TLSClientConfig = &tls.Config{RootCAs: upstreamPool}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go p.Serve(ctx, l)

	clientPool := ca.Pool()
	clientPool.AddCert(h.upstream.Certificate())
	proxyURL := &url.URL{Scheme: "http", Host: l.Addr().String()}
	h.client = &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientPool},
	}}
	return h
}

func TestTunnelPassesThroughUntouched(t *testing.T) {
	creds := []Credential{{Host: "127.0.0.1", Header: "x-api-key", Value: func() (string, error) { return "secret", nil }}}
	// The upstream listens on a random port, not 443, so the proxy must tunnel
	// rather than intercept even though a credential rule matches the host.
	h := newHarness(t, Policy{Allow: []string{"127.0.0.1"}, AllowPrivate: true}, creds)
	resp, err := h.client.Get(h.upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := <-h.gotKey; got != "" {
		t.Fatalf("tunnel mode leaked a credential header: %q", got)
	}
}

func TestInterceptOnConnect(t *testing.T) {
	ca, err := NewScopedCA([]string{"127.0.0.1", "api.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	gotKey := make(chan string, 1)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey <- r.Header.Get("x-api-key")
		io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	creds := []Credential{{Host: "api.example.test", Header: "x-api-key", Value: func() (string, error) { return "secret", nil }}}
	p := New(Policy{Allow: []string{"api.example.test"}, AllowPrivate: true}, ca, creds, slog.New(slog.DiscardHandler))
	pool := x509.NewCertPool()
	pool.AddCert(upstream.Certificate())
	// Route the intercepted host to the local upstream.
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
	resp, err := client.Get("https://api.example.test/v1/messages")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
	if got := <-gotKey; got != "secret" {
		t.Fatalf("upstream saw x-api-key %q, want injected secret", got)
	}
}

func TestNormalizeHostPattern(t *testing.T) {
	ok := map[string]string{
		"GitHub.com":      "github.com",
		"api.github.com.": "api.github.com",
		"*.Example.com":   "*.example.com",
		" pypi.org ":      "pypi.org",
		"169.254.169.254": "169.254.169.254",
		"2606:4700::1111": "2606:4700::1111",
		"my_host.local":   "my_host.local",
	}
	for in, want := range ok {
		if got, err := NormalizeHostPattern(in); err != nil || got != want {
			t.Errorf("NormalizeHostPattern(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"", "https://github.com", "github.com/", "github.com:443", "*", "*.com",
		"api.*.com", "*.1.2.3.4", "-bad.com", "a..b", "user@host.com", "white space.com",
	} {
		if got, err := NormalizeHostPattern(bad); err == nil {
			t.Errorf("NormalizeHostPattern(%q) = %q, want error", bad, got)
		}
	}
}

func TestPolicyNormalizeDedupes(t *testing.T) {
	p, err := Policy{Allow: []string{"A.com", "a.com.", "b.com"}, AllowAll: true}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Allow) != 2 || p.Allow[0] != "a.com" || p.Allow[1] != "b.com" || !p.AllowAll {
		t.Errorf("Normalize = %+v", p)
	}
}

// openTunnel issues CONNECT through the proxy and returns the raw stream.
func openTunnel(t *testing.T, proxyAddr, target string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT %s: %v %v", target, resp, err)
	}
	return c
}

func TestSetPolicyCutsRevokedTunnels(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c) // hold the connection open
		}
	}()
	_, port, _ := net.SplitHostPort(upstream.Addr().String())

	p := New(Policy{Allow: []string{"127.0.0.1", "localhost"}, AllowPrivate: true}, nil, nil, slog.New(slog.DiscardHandler))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Serve(ctx, l)

	revoked := openTunnel(t, l.Addr().String(), "127.0.0.1:"+port)
	kept := openTunnel(t, l.Addr().String(), "localhost:"+port)

	p.SetPolicy(Policy{Allow: []string{"localhost"}, AllowPrivate: true})

	revoked.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := revoked.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Errorf("tunnel to revoked host still open: %v", err)
	}
	kept.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := kept.Read(make([]byte, 1)); !isTimeout(err) {
		t.Errorf("tunnel to still-allowed host was cut: %v", err)
	}

	// New requests see the new policy too.
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "CONNECT 127.0.0.1:"+port+" HTTP/1.1\r\nHost: x\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("CONNECT after revoke: %v %v, want 403", resp, err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestDenyHint(t *testing.T) {
	p := New(Policy{}, nil, nil, slog.New(slog.DiscardHandler))
	p.DenyHint = func(host string) string { return "run: bulkhead policy allow box " + host }
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://blocked.example/", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "bulkhead policy allow box blocked.example") {
		t.Errorf("deny response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestSetCredentials(t *testing.T) {
	ca, err := NewScopedCA([]string{"127.0.0.1", "api.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	gotKey := make(chan string, 8)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey <- r.Header.Get("x-api-key")
	}))
	defer upstream.Close()

	cred := func(v string) []Credential {
		return []Credential{{Host: "api.example.test", Header: "x-api-key", Value: func() (string, error) { return v, nil }}}
	}
	p := New(Policy{Allow: []string{"api.example.test"}, AllowPrivate: true}, ca, cred("first"), slog.New(slog.DiscardHandler))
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
	get := func() string {
		t.Helper()
		resp, err := client.Get("https://api.example.test/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return <-gotKey
	}

	if got := get(); got != "first" {
		t.Fatalf("injected %q, want first", got)
	}
	// Rotation keeps the session (still intercepted) and applies per request.
	p.SetCredentials(cred("rotated"))
	if got := get(); got != "rotated" {
		t.Errorf("after rotation injected %q", got)
	}

	// Revocation cuts intercepted sessions.
	raw := openTunnel(t, l.Addr().String(), "api.example.test:443")
	p.SetCredentials(nil)
	raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := raw.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Errorf("intercepted session survived credential revocation: %v", err)
	}
}

// Model APIs stream responses (server-sent events). On intercepted hosts the
// proxy terminates TLS and relays each response; it must pass bytes on as
// they arrive, never wait for the whole body.
func TestInterceptStreamsResponses(t *testing.T) {
	ca, err := NewScopedCA([]string{"127.0.0.1", "api.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	const pause = 1500 * time.Millisecond
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(pause)
		io.WriteString(w, "data: second\n\n")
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
	start := time.Now()
	resp, err := client.Get("https://api.example.test/v1/messages")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	first, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); first != "data: first\n" || elapsed > pause/2 {
		t.Fatalf("first event %q arrived after %s; the proxy buffered the response (upstream pauses %s before the rest)", first, elapsed, pause)
	}
	rest, err := io.ReadAll(br)
	if err != nil || !strings.Contains(string(rest), "data: second") {
		t.Fatalf("rest of stream = %q, %v", rest, err)
	}
}

func TestDeniedHost(t *testing.T) {
	h := newHarness(t, Policy{Allow: []string{"only.example.com"}}, nil)
	_, err := h.client.Get(h.upstream.URL)
	if err == nil {
		t.Fatal("expected CONNECT to a non-allowlisted host to fail")
	}
}

func TestPrivateAddressBlocked(t *testing.T) {
	h := newHarness(t, Policy{AllowAll: true}, nil)
	_, err := h.client.Get(h.upstream.URL) // upstream is on 127.0.0.1
	if err == nil {
		t.Fatal("expected dial to loopback to be blocked")
	}
}

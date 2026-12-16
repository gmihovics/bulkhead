// Package proxy is the host-side egress proxy for a sandbox.
//
// The guest has no network device. Its only way out is this HTTP proxy,
// reached over vsock. The proxy:
//   - enforces a per-sandbox host allowlist on CONNECT and absolute-URI requests,
//   - re-checks the resolved IP at dial time, blocking private and metadata ranges,
//   - terminates TLS only for hosts with credential rules and injects the
//     secret header, so credentials never enter the guest,
//   - tunnels all other allowed TLS untouched.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gmihovics/bulkhead/internal/netutil"
)

// Credential is injected into HTTPS requests to Host. Value is resolved on
// the host at request time.
type Credential struct {
	Host   string
	Header string
	Value  func() (string, error)
}

type Proxy struct {
	policy atomic.Pointer[Policy]
	creds  atomic.Pointer[map[string][]Credential] // by normalized host
	ca     *CA
	log    *slog.Logger
	dialer *net.Dialer

	// DenyHint is appended to denial responses so the agent in the guest can
	// tell its user how to grant access.
	DenyHint func(host string) string

	// Transport is used for upstream HTTP requests; exported for tests that
	// need to trust a local upstream.
	Transport *http.Transport

	// tlsPorts are CONNECT ports whose tunnels must start with a TLS
	// ClientHello naming the CONNECT host (see checkSNI).
	tlsPorts     map[string]bool
	helloTimeout time.Duration

	mu       sync.Mutex
	sessions map[*session]struct{}
}

// session is an open CONNECT stream, tracked so policy and credential
// changes can cut it.
type session struct {
	host, port string
	intercept  bool // TLS terminated here to inject credentials
	conn       net.Conn
}

func New(policy Policy, ca *CA, creds []Credential, log *slog.Logger) *Proxy {
	p := &Proxy{
		ca:           ca,
		log:          log,
		sessions:     map[*session]struct{}{},
		tlsPorts:     map[string]bool{"443": true},
		helloTimeout: defaultHelloTimeout,
	}
	p.policy.Store(&policy)
	p.storeCredentials(creds)
	p.dialer = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second, Control: p.checkDialAddr}
	p.Transport = &http.Transport{
		DialContext:           p.dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 0, // agents stream long responses
	}
	return p
}

func (p *Proxy) Policy() Policy { return *p.policy.Load() }

// SetPolicy replaces the policy for new requests and closes open streams to
// hosts it no longer allows. Streams to hosts that stay allowed are kept.
// Address rules (AllowPrivate) apply to new connections only.
func (p *Proxy) SetPolicy(policy Policy) {
	p.policy.Store(&policy)
	p.log.Info("policy updated", "allowAll", policy.AllowAll, "allow", policy.Allow, "allowPrivate", policy.AllowPrivate)
	p.mu.Lock()
	defer p.mu.Unlock()
	for s := range p.sessions {
		if !policy.AllowsHost(s.host) {
			p.log.Warn("egress revoked", "host", s.host, "reason", "host removed from allowlist")
			s.conn.Close()
		}
	}
}

func (p *Proxy) storeCredentials(creds []Credential) {
	m := map[string][]Credential{}
	for _, c := range creds {
		h := normalizeHost(c.Host)
		m[h] = append(m[h], c)
	}
	p.creds.Store(&m)
}

func (p *Proxy) credentialsFor(host string) []Credential {
	return (*p.creds.Load())[normalizeHost(host)]
}

// SetCredentials replaces the injected credentials. Open streams whose mode
// would change are cut, so clients reconnect under the new rules: an
// intercepted stream whose host lost its credential, or a plain tunnel to a
// host that just gained one.
func (p *Proxy) SetCredentials(creds []Credential) {
	p.storeCredentials(creds)
	hosts := make([]string, 0, len(creds))
	for _, c := range creds {
		hosts = append(hosts, c.Host)
	}
	p.log.Info("credentials updated", "hosts", hosts)
	p.mu.Lock()
	defer p.mu.Unlock()
	for s := range p.sessions {
		if s.intercept != p.shouldIntercept(s.host, s.port) {
			p.log.Info("egress reset", "host", s.host, "reason", "credentials changed")
			s.conn.Close()
		}
	}
}

func (p *Proxy) shouldIntercept(host, port string) bool {
	return port == "443" && p.ca != nil && len(p.credentialsFor(host)) > 0
}

// track registers an open stream and returns a function that unregisters
// it. It reports false, having closed conn, if host was revoked between the
// policy check and registration.
func (p *Proxy) track(host, port string, intercept bool, conn net.Conn) (untrack func(), ok bool) {
	s := &session{host: host, port: port, intercept: intercept, conn: conn}
	p.mu.Lock()
	p.sessions[s] = struct{}{}
	p.mu.Unlock()
	untrack = func() {
		p.mu.Lock()
		delete(p.sessions, s)
		p.mu.Unlock()
	}
	if !p.Policy().AllowsHost(host) {
		conn.Close()
		untrack()
		return nil, false
	}
	return untrack, true
}

func (p *Proxy) checkDialAddr(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("proxy: unparseable dial address %q", address)
	}
	if !p.Policy().AllowsAddr(ap.Addr()) {
		return fmt.Errorf("proxy: address %s is not publicly routable", ap.Addr())
	}
	return nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.handleConnect(w, r)
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		p.handlePlainHTTP(w, r)
	default:
		http.Error(w, "bulkhead proxy: only CONNECT and absolute http:// requests are supported", http.StatusBadRequest)
	}
}

func (p *Proxy) deny(w http.ResponseWriter, host, reason string) {
	p.log.Warn("egress denied", "host", host, "reason", reason)
	msg := fmt.Sprintf("bulkhead: egress to %s blocked by sandbox policy (%s)\n", host, reason)
	if p.DenyHint != nil {
		msg += p.DenyHint(host) + "\n"
	}
	http.Error(w, msg, http.StatusForbidden)
}

func (p *Proxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Hostname()
	if !p.Policy().AllowsHost(host) {
		p.deny(w, host, "host not in allowlist")
		return
	}
	// Credentials are never injected over plaintext HTTP.
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Header.Del("Proxy-Authorization")
			pr.Out.Header.Del("Proxy-Connection")
		},
		Transport:     p.Transport,
		FlushInterval: -1,
		ErrorHandler:  p.upstreamError,
	}
	p.log.Info("egress", "method", r.Method, "host", host, "mode", "http")
	rp.ServeHTTP(w, r)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	if !p.Policy().AllowsHost(host) {
		p.deny(w, host, "host not in allowlist")
		return
	}
	intercept := p.shouldIntercept(host, port)

	var upstream net.Conn
	if !intercept {
		// Dial before acknowledging so the client sees a real error.
		upstream, err = p.dialer.DialContext(r.Context(), "tcp", r.Host)
		if err != nil {
			p.log.Warn("egress dial failed", "host", host, "err", err)
			http.Error(w, "bulkhead: upstream dial failed: "+err.Error(), http.StatusBadGateway)
			return
		}
	}

	client, err := hijack(w)
	if err != nil {
		if upstream != nil {
			upstream.Close()
		}
		p.log.Error("hijack failed", "err", err)
		return
	}
	untrack, ok := p.track(host, port, intercept, client)
	if !ok {
		if upstream != nil {
			upstream.Close()
		}
		p.log.Warn("egress denied", "host", host, "reason", "revoked while connecting")
		return
	}
	defer untrack()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		if upstream != nil {
			upstream.Close()
		}
		return
	}

	if intercept {
		p.log.Info("egress", "host", host, "mode", "intercept")
		p.intercept(client, host, r.Host)
		return
	}
	if p.tlsPorts[port] {
		checked, err := checkSNI(client, host, p.helloTimeout)
		if err != nil {
			p.log.Warn("egress denied", "host", host, "reason", err.Error())
			client.Close()
			upstream.Close()
			return
		}
		client = checked
	}
	p.log.Info("egress", "host", host, "mode", "tunnel")
	netutil.Splice(client, upstream)
}

func (p *Proxy) intercept(client net.Conn, host, target string) {
	tlsConn := tls.Server(client, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.ca.CertFor(host)
		},
	})
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = target
			// Looked up per request: a revoked credential is never sent,
			// even on a session that has not been cut yet.
			for _, c := range p.credentialsFor(host) {
				v, err := c.Value()
				if err != nil {
					p.log.Error("credential unavailable", "host", host, "header", c.Header, "err", err)
					continue
				}
				pr.Out.Header.Set(c.Header, v)
			}
		},
		Transport:     p.Transport,
		FlushInterval: -1,
		ErrorHandler:  p.upstreamError,
	}
	// Requests inside an intercepted session must be for the CONNECT host,
	// or a guest could front another site through a credentialed one.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqHost := hostOnly(r.Host); normalizeHost(reqHost) != normalizeHost(host) {
			p.log.Warn("egress denied", "host", host, "reason", fmt.Sprintf("Host header %q does not match CONNECT host", reqHost))
			http.Error(w, "bulkhead: Host header does not match the CONNECT host", http.StatusMisdirectedRequest)
			return
		}
		rp.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          slog.NewLogLogger(p.log.Handler(), slog.LevelDebug),
	}
	_ = srv.Serve(newOneConnListener(tlsConn))
}

func (p *Proxy) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	p.log.Warn("upstream error", "host", r.URL.Host, "err", err)
	w.WriteHeader(http.StatusBadGateway)
}

// hostOnly strips an optional port from a Host header value.
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func hijack(w http.ResponseWriter) (net.Conn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("response writer does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	return netutil.WrapBuffered(conn, rw.Reader), nil
}

// oneConnListener hands a single connection to http.Server and then blocks
// until that connection closes, so Serve returns once it is done.
type oneConnListener struct {
	conn      net.Conn
	once      sync.Once
	closeOnce sync.Once
	closed    chan struct{}
}

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{closed: make(chan struct{})}
	l.conn = &notifyCloseConn{Conn: c, onClose: func() { l.Close() }}
	return l
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type notifyCloseConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *notifyCloseConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(c.onClose)
	return err
}

// Serve runs the proxy on l until ctx is cancelled or l fails.
func (p *Proxy) Serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          slog.NewLogLogger(p.log.Handler(), slog.LevelDebug),
	}
	go func() { <-ctx.Done(); srv.Close() }()
	err := srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

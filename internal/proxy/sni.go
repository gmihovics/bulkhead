package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// defaultHelloTimeout bounds how long a tunnel on an inspected port waits
// for the client's TLS ClientHello. Without a bound, a client could wait out
// the check and then send a fronted hello.
const defaultHelloTimeout = 10 * time.Second

var errHelloRead = errors.New("client hello read")

// checkSNI reads the TLS ClientHello a guest sends at the start of a tunnel
// and rejects it if it names a different server than the CONNECT target,
// which would let a guest reach any site sharing a CDN with an allowed host
// (domain fronting). A hello without a server name is accepted: clients
// omit it when connecting to IP addresses.
//
// It returns the client connection to splice, which replays the bytes the
// check consumed.
func checkSNI(client net.Conn, connectHost string, timeout time.Duration) (net.Conn, error) {
	client.SetReadDeadline(time.Now().Add(timeout))
	defer client.SetReadDeadline(time.Time{})

	br := bufio.NewReader(client)
	first, err := br.Peek(1)
	if err != nil {
		return nil, fmt.Errorf("no TLS client hello: %w", err)
	}
	if first[0] != 0x16 { // TLS handshake record
		return nil, errors.New("not TLS: an inspected port only carries TLS")
	}

	var consumed bytes.Buffer
	hello, err := readClientHello(io.TeeReader(br, &consumed))
	if err != nil {
		return nil, fmt.Errorf("unreadable TLS client hello: %w", err)
	}
	if hello.ServerName != "" && normalizeHost(hello.ServerName) != normalizeHost(connectHost) {
		return nil, fmt.Errorf("TLS server name %q does not match CONNECT host %q", hello.ServerName, connectHost)
	}
	// Replay what the check read, then continue with the buffered reader.
	return &replayConn{Conn: client, r: io.MultiReader(&consumed, br)}, nil
}

// readClientHello parses a ClientHello without answering it.
func readClientHello(r io.Reader) (*tls.ClientHelloInfo, error) {
	var hello *tls.ClientHelloInfo
	err := tls.Server(readOnlyConn{r: r}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = &tls.ClientHelloInfo{ServerName: h.ServerName}
			return nil, errHelloRead // stop before replying
		},
	}).Handshake()
	if hello != nil {
		return hello, nil
	}
	return nil, err
}

// readOnlyConn feeds crypto/tls a reader; it never writes to the client.
type readOnlyConn struct{ r io.Reader }

func (c readOnlyConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error)        { return 0, io.ErrClosedPipe }
func (c readOnlyConn) Close() error                       { return nil }
func (c readOnlyConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c readOnlyConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c readOnlyConn) SetDeadline(t time.Time) error      { return nil }
func (c readOnlyConn) SetReadDeadline(t time.Time) error  { return nil }
func (c readOnlyConn) SetWriteDeadline(t time.Time) error { return nil }

// replayConn reads from r (consumed bytes, then the rest) and keeps the
// connection's other behaviour, including half-close for Splice.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *replayConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

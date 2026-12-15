// Package netutil holds small connection helpers shared by host and guest.
package netutil

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
)

// BufferedConn reads through r first, for connections whose initial bytes
// were consumed into a bufio.Reader (after an HTTP hijack or upgrade).
type BufferedConn struct {
	net.Conn
	R *bufio.Reader
}

func (b *BufferedConn) Read(p []byte) (int, error) { return b.R.Read(p) }

// WrapBuffered returns conn unchanged when r holds no buffered data.
func WrapBuffered(conn net.Conn, r *bufio.Reader) net.Conn {
	if r == nil || r.Buffered() == 0 {
		return conn
	}
	return &BufferedConn{Conn: conn, R: r}
}

// Upgrade sends req on conn and reads the response. On 101 Switching
// Protocols it returns the raw stream, including any bytes already
// buffered. Otherwise it returns the response, whose body is still readable
// from conn; the caller closes conn.
func Upgrade(conn net.Conn, req *http.Request, protocol string) (net.Conn, *http.Response, error) {
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", protocol)
	if err := req.Write(conn); err != nil {
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, resp, nil
	}
	return WrapBuffered(conn, br), resp, nil
}

// AcceptUpgrade hijacks an upgrade request and answers 101. The caller owns
// the returned stream.
func AcceptUpgrade(w http.ResponseWriter, protocol string) (net.Conn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("connection cannot be hijacked")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+protocol+"\r\n\r\n"); err != nil {
		conn.Close()
		return nil, err
	}
	return WrapBuffered(conn, rw.Reader), nil
}

// CloseWrite half-closes the underlying connection when it supports it.
func (b *BufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

type closeWriter interface{ CloseWrite() error }

// Splice copies in both directions and returns once both have stopped,
// with both connections closed.
//
// A clean EOF in one direction is passed on as a half-close (CloseWrite)
// and the other direction keeps flowing, as a TCP proxy should. Closing
// both ends at the first EOF instead would discard data the far side has
// not yet read: closing a socket with unread input resets it, and the reset
// can overtake data already sent. If a connection cannot half-close, or a
// copy fails, both ends are closed at once.
func Splice(a, b net.Conn) {
	var once sync.Once
	closeBoth := func() { a.Close(); b.Close() }
	done := make(chan bool, 2) // true: ended with a successful half-close
	pipe := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if cw, ok := dst.(closeWriter); ok && cw.CloseWrite() == nil {
				done <- true
				return
			}
		}
		done <- false
	}
	go pipe(a, b)
	go pipe(b, a)
	if halfClosed := <-done; !halfClosed {
		once.Do(closeBoth)
	}
	<-done
	once.Do(closeBoth)
}

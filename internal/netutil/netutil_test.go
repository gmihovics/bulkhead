package netutil

import (
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// unixPair returns two connected unix stream sockets; they support CloseWrite.
func unixPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); accepted <- c }()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	return c, <-accepted
}

// The exec protocol's shape: the far side sends its last bytes and
// half-closes while the near side is still writing. The near side must still
// receive every byte, then see EOF.
func TestSplicePropagatesHalfClose(t *testing.T) {
	client, proxyIn := unixPair(t)
	proxyOut, server := unixPair(t)
	spliced := make(chan struct{})
	go func() { Splice(proxyIn, proxyOut); close(spliced) }()

	server.Write([]byte("exit-frame"))
	server.(*net.UnixConn).CloseWrite()

	// The client keeps talking after the server's half-close.
	client.Write([]byte("late stdin"))
	got, err := io.ReadAll(client)
	if err != nil || string(got) != "exit-frame" {
		t.Fatalf("client read %q, %v", got, err)
	}
	late, err := io.ReadAll(io.LimitReader(server, 10))
	if err != nil || string(late) != "late stdin" {
		t.Fatalf("server read %q, %v (the other direction must keep flowing)", late, err)
	}

	client.Close()
	select {
	case <-spliced:
	case <-time.After(3 * time.Second):
		t.Fatal("Splice did not return after both directions ended")
	}
	if _, err := server.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("server after splice: %v, want EOF", err)
	}
}

// An error in one direction (here: a connection closed under the splice, as
// egress revocation does) tears both down immediately.
func TestSpliceClosesBothOnError(t *testing.T) {
	client, proxyIn := unixPair(t)
	proxyOut, server := unixPair(t)
	defer client.Close()
	defer server.Close()
	spliced := make(chan struct{})
	go func() { Splice(proxyIn, proxyOut); close(spliced) }()

	proxyIn.Close()
	select {
	case <-spliced:
	case <-time.After(3 * time.Second):
		t.Fatal("Splice kept running after one side was closed")
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := server.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("far side should see the teardown, got %v", err)
	}
}

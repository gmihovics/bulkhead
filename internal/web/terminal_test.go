package web

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/netutil"
	"github.com/gmihovics/bulkhead/internal/proto"
)

// execDaemon fakes the daemon's exec stream: a "shell" that echoes stdin
// upper-cased, reports resizes, and exits 3 on "exit".
func execDaemon(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bhw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sandboxes/{name}/exec", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("name") != "box" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"error":"sandbox \"` + r.PathValue("name") + `\" is not running"}`))
			return
		}
		conn, err := netutil.AcceptUpgrade(w, api.ExecUpgrade)
		if err != nil {
			return
		}
		defer conn.Close()
		var spec proto.ExecSpec
		if proto.ReadJSON(conn, &spec) != nil || !spec.TTY {
			return
		}
		fw := proto.NewFrameWriter(conn)
		fw.Write(proto.FrameStdout, []byte("size "+itoa(spec.Rows)+"x"+itoa(spec.Cols)+"\n"))
		for {
			typ, data, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			switch typ {
			case proto.FrameStdin:
				if strings.TrimSpace(string(data)) == "exit" {
					fw.Write(proto.FrameExit, proto.EncodeExit(3))
					return
				}
				fw.Write(proto.FrameStdout, []byte(strings.ToUpper(string(data))))
			case proto.FrameResize:
				rows, cols, _ := proto.DecodeResize(data)
				fw.Write(proto.FrameStdout, []byte("resized "+itoa(rows)+"x"+itoa(cols)+"\n"))
			}
		}
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return socket
}

func itoa(n uint16) string { return strconv.Itoa(int(n)) }

func dialTerminal(t *testing.T, srv *httptest.Server, path, token, origin string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	protocols := []string{terminalProtocol}
	if token != "" {
		protocols = append(protocols, tokenProtocolPrefix+token)
	}
	return websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+path, &websocket.DialOptions{HTTPHeader: h, Subprotocols: protocols})
}

func TestTerminal(t *testing.T) {
	socket := execDaemon(t)
	var srv *httptest.Server
	srv = httptest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	srv.Config.Handler = newHandler(socket, token, port, testAssets)
	origin := srv.URL // http://127.0.0.1:PORT

	// Refused: no token, wrong token, no Origin, another Origin.
	for _, tc := range []struct{ token, origin string }{{"", origin}, {"nope", origin}, {token, ""}, {token, "https://evil.example"}} {
		if c, resp, err := dialTerminal(t, srv, "/api/v1/sandboxes/box/terminal", tc.token, tc.origin); err == nil {
			c.CloseNow()
			t.Errorf("token %q origin %q: connected; want refused", tc.token, tc.origin)
		} else if resp == nil || (resp.StatusCode != 401 && resp.StatusCode != 403) {
			t.Errorf("token %q origin %q: %v", tc.token, tc.origin, err)
		}
	}
	// A sandbox that cannot run a shell: a plain HTTP error, no WebSocket.
	if _, resp, err := dialTerminal(t, srv, "/api/v1/sandboxes/stopped/terminal", token, origin); err == nil || resp.StatusCode != http.StatusConflict {
		t.Errorf("stopped sandbox: %v", err)
	}

	c, _, err := dialTerminal(t, srv, "/api/v1/sandboxes/box/terminal?rows=30&cols=100", token, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if c.Subprotocol() != terminalProtocol {
		t.Errorf("subprotocol %q: the token must not be echoed back", c.Subprotocol())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	read := func() (websocket.MessageType, string) {
		typ, b, err := c.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return typ, string(b)
	}
	if _, out := read(); out != "size 30x100\n" {
		t.Errorf("first output %q", out)
	}
	c.Write(ctx, websocket.MessageBinary, []byte("hello\n"))
	if typ, out := read(); typ != websocket.MessageBinary || out != "HELLO\n" {
		t.Errorf("echo: %v %q", typ, out)
	}
	c.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","rows":40,"cols":120}`))
	if _, out := read(); out != "resized 40x120\n" {
		t.Errorf("resize: %q", out)
	}
	c.Write(ctx, websocket.MessageBinary, []byte("exit\n"))
	typ, out := read()
	var m terminalMessage
	if typ != websocket.MessageText || json.Unmarshal([]byte(out), &m) != nil || m.Type != "exit" || m.Code != 3 {
		t.Errorf("exit message: %v %q", typ, out)
	}
}

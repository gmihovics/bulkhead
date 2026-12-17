package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/coder/websocket"

	"github.com/gmihovics/bulkhead/internal/client"
	"github.com/gmihovics/bulkhead/internal/proto"
)

const (
	// terminalProtocol is the WebSocket subprotocol the UI speaks.
	terminalProtocol = "bulkhead.v1"
	// tokenProtocolPrefix carries the token: browsers cannot set an
	// Authorization header on a WebSocket.
	tokenProtocolPrefix = "bulkhead.token."
)

// terminalMessage is a JSON text message. From the browser: resize. To the
// browser: exit (the shell ended) or error.
type terminalMessage struct {
	Type    string `json:"type"`
	Rows    uint16 `json:"rows,omitempty"`
	Cols    uint16 `json:"cols,omitempty"`
	Code    int32  `json:"code"`
	Message string `json:"message,omitempty"`
}

// wsToken returns the token offered as a WebSocket subprotocol.
func wsToken(r *http.Request) string {
	for _, field := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(field, ",") {
			if t, ok := strings.CutPrefix(strings.TrimSpace(p), tokenProtocolPrefix); ok {
				return t
			}
		}
	}
	return ""
}

func termSize(r *http.Request, key string, def, max int) uint16 {
	n, err := strconv.Atoi(r.URL.Query().Get(key))
	if err != nil || n < 1 || n > max {
		return uint16(def)
	}
	return uint16(n)
}

// terminal bridges a WebSocket to a login shell in the sandbox, through the
// daemon's exec stream: binary messages carry the terminal's bytes both
// ways, text messages carry resize (in) and exit or error (out).
func terminal(daemonSocket string) http.HandlerFunc {
	c := client.New(daemonSocket)
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		spec := proto.ExecSpec{TTY: true, Rows: termSize(r, "rows", 24, 500), Cols: termSize(r, "cols", 80, 1000)}
		// Open the shell first, so failures are plain HTTP errors.
		stream, err := c.Exec(r.Context(), name, spec, false)
		if err != nil {
			status := http.StatusBadGateway
			if !errors.Is(err, client.ErrDaemonDown) {
				status = http.StatusConflict
			}
			jsonError(w, status, err.Error())
			return
		}
		defer stream.Close()
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalProtocol}})
		if err != nil {
			return // Accept wrote the response
		}
		defer ws.CloseNow()
		ws.SetReadLimit(64 << 10)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		frames := proto.NewFrameWriter(stream)
		go func() {
			defer cancel()
			for {
				typ, data, err := ws.Read(ctx)
				if err != nil {
					stream.Close() // the browser went away: end the shell
					return
				}
				switch typ {
				case websocket.MessageBinary:
					if frames.Write(proto.FrameStdin, data) != nil {
						return
					}
				case websocket.MessageText:
					var m terminalMessage
					if json.Unmarshal(data, &m) == nil && m.Type == "resize" && m.Rows > 0 && m.Cols > 0 {
						frames.Write(proto.FrameResize, proto.EncodeResize(m.Rows, m.Cols))
					}
				}
			}
		}()

		send := func(m terminalMessage) {
			b, _ := json.Marshal(m)
			ws.Write(ctx, websocket.MessageText, b)
		}
		for {
			typ, data, err := proto.ReadFrame(stream)
			if err != nil {
				ws.Close(websocket.StatusNormalClosure, "")
				return
			}
			switch typ {
			case proto.FrameStdout, proto.FrameStderr:
				if ws.Write(ctx, websocket.MessageBinary, data) != nil {
					return
				}
			case proto.FrameExit:
				send(terminalMessage{Type: "exit", Code: int32(proto.DecodeExit(data))})
				ws.Close(websocket.StatusNormalClosure, "")
				return
			case proto.FrameError:
				send(terminalMessage{Type: "error", Message: string(data)})
				ws.Close(websocket.StatusNormalClosure, "")
				return
			}
		}
	}
}

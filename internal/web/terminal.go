package web

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/coder/websocket"

	"github.com/gmihovics/bulkhead/internal/client"
	"github.com/gmihovics/bulkhead/internal/proto"
)

const (
	// terminalProtocol is the WebSocket subprotocol of terminals.
	terminalProtocol = "bulkhead.v1"
	// terminalProtocolV2 adds "notice" messages (access ending soon). Only
	// clients that offer it get them: v1 clients end the session on any
	// message they do not know.
	terminalProtocolV2 = "bulkhead.v2"
	// tokenProtocolPrefix carries the token: browsers cannot set an
	// Authorization header on a WebSocket.
	tokenProtocolPrefix = "bulkhead.token."
)

// terminalMessage is a JSON text message. From the browser: resize. To the
// browser: exit (the shell ended), error, or (v2) notice, which leaves the
// session open.
type terminalMessage struct {
	Type    string `json:"type"`
	Rows    uint16 `json:"rows,omitempty"`
	Cols    uint16 `json:"cols,omitempty"`
	Code    int32  `json:"code"`
	Message string `json:"message,omitempty"`
}

// wsToken returns the token offered as a WebSocket subprotocol.
func wsToken(r *http.Request) string { return subprotocolValue(r, tokenProtocolPrefix) }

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
		bridgeTerminal(w, r, c, r.PathValue("name"), nil, time.Time{})
	}
}

// noticesBefore are how long before access ends a share terminal is told.
var noticesBefore = []time.Duration{10 * time.Minute, time.Minute}

// terminalProtocols are what terminals accept, newest first.
var terminalProtocols = []string{terminalProtocolV2, terminalProtocol}

// untilText says how long until access ends, to the nearest minute (the
// notices fire a moment before each mark).
func untilText(d time.Duration) string {
	switch m := int(math.Round(d.Minutes())); {
	case m > 1:
		return strconv.Itoa(m) + " minutes"
	case m == 1:
		return "1 minute"
	default:
		return strconv.Itoa(int(d.Seconds())) + " seconds"
	}
}

// stillAllowed, polled during a session, ends it when it returns an error
// (a revoked or expired share).
type stillAllowed func(context.Context) error

const recheckEvery = 5 * time.Second

// bridgeTerminal opens a shell and bridges it to a WebSocket. With a
// non-zero expires, v2 clients get notices as access is about to end.
func bridgeTerminal(w http.ResponseWriter, r *http.Request, c *client.Client, name string, allowed stillAllowed, expires time.Time) {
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
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: terminalProtocols})
	if err != nil {
		return // Accept wrote the response
	}
	defer ws.CloseNow()
	ws.SetReadLimit(64 << 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if allowed != nil {
		go func() {
			t := time.NewTicker(recheckEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := allowed(ctx); err != nil {
						b, _ := json.Marshal(terminalMessage{Type: "error", Message: err.Error()})
						ws.Write(ctx, websocket.MessageText, b)
						ws.Close(websocket.StatusPolicyViolation, "access ended")
						stream.Close()
						cancel()
						return
					}
				}
			}
		}()
	}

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
	if !expires.IsZero() && ws.Subprotocol() == terminalProtocolV2 {
		for _, before := range noticesBefore {
			at := time.Until(expires.Add(-before))
			if at <= 0 {
				continue
			}
			t := time.AfterFunc(at, func() {
				send(terminalMessage{Type: "notice", Message: "access to this sandbox ends in " + untilText(time.Until(expires)) + ", at " + expires.Local().Format("15:04")})
			})
			defer t.Stop()
		}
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

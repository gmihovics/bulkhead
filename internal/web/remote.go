package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/client"
)

// Remote shares: sandboxes others shared with the user, imported from
// their links. bulkhead-web talks to the owner's share listener on the
// browser's behalf, so the page never holds the token and the strict CSP
// (connect-src 'self') stays.

var remoteHTTP = &http.Client{
	Timeout: 30 * time.Second,
	// The share API never redirects; do not follow one elsewhere.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// errRevoked is what the user sees when the owner's listener refuses the
// token.
const errRevoked = "the owner revoked this share, or it expired"

func remoteGet(ctx context.Context, base, token, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/s/api/"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return remoteHTTP.Do(req)
}

type importRequest struct {
	Link string `json:"link"`
}

// remoteImport checks a share link with the owner's listener and saves it.
func remoteImport(c *client.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req importRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<14)).Decode(&req); err != nil {
			jsonError(w, http.StatusBadRequest, "send {\"link\": \"https://host/s/#share=...\"}")
			return
		}
		base, token, err := api.ParseShareLink(req.Link)
		if err != nil {
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		resp, err := remoteGet(r.Context(), base, token, "share")
		if err != nil {
			jsonError(w, http.StatusBadGateway, fmt.Sprintf("cannot reach %s: %v", base, err))
			return
		}
		defer resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusForbidden:
			jsonError(w, http.StatusBadRequest, "this share link is not valid (revoked, expired or not copied whole)")
			return
		case resp.StatusCode != http.StatusOK:
			jsonError(w, http.StatusBadGateway, fmt.Sprintf("%s answered %s; is it a Bulkhead share link?", base, resp.Status))
			return
		}
		var st ShareStatus
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&st); err != nil || st.Sandbox == "" {
			jsonError(w, http.StatusBadGateway, base+" did not answer like a Bulkhead share listener")
			return
		}
		saved, err := c.AddImport(r.Context(), api.ImportedShare{Base: base, Token: token, Sandbox: st.Sandbox, Label: st.Label, ExpiresAt: st.ExpiresAt})
		if err != nil {
			jsonError(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(saved)
	}
}

// remoteProxy serves an imported share's status, egress and console log
// from the owner's listener. A refusal marks the import revoked.
func remoteProxy(c *client.Client, path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		imp, err := c.Import(r.Context(), r.PathValue("id"))
		if err != nil {
			jsonError(w, http.StatusNotFound, err.Error())
			return
		}
		p := path
		if n, err := strconv.Atoi(r.URL.Query().Get("lines")); err == nil && n > 0 && n <= 10000 {
			p += "?lines=" + strconv.Itoa(n)
		}
		resp, err := remoteGet(r.Context(), imp.Base, imp.Token, p)
		if err != nil {
			jsonError(w, http.StatusBadGateway, fmt.Sprintf("cannot reach %s: %v", imp.Base, err))
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden {
			c.MarkImportRevoked(r.Context(), imp.ID)
			jsonError(w, http.StatusForbidden, errRevoked)
			return
		}
		ct := resp.Header.Get("Content-Type")
		if ct != "application/json" && !strings.HasPrefix(ct, "text/plain") {
			jsonError(w, http.StatusBadGateway, "unexpected answer from "+imp.Base)
			return
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, io.LimitReader(resp.Body, maxRemoteBody))
	}
}

const maxRemoteBody = 8 << 20

// remoteTerminal bridges the browser's WebSocket to the owner's share
// terminal, adding the token on the way.
func remoteTerminal(c *client.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		imp, err := c.Import(r.Context(), r.PathValue("id"))
		if err != nil {
			jsonError(w, http.StatusNotFound, err.Error())
			return
		}
		u := fmt.Sprintf("ws%s/s/api/terminal?rows=%d&cols=%d", strings.TrimPrefix(imp.Base, "http"),
			termSize(r, "rows", 24, 500), termSize(r, "cols", 80, 1000))
		dctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		// Offer the owner what the browser offered, so notices pass through.
		offer := []string{terminalProtocol, shareTokenPrefix + imp.Token}
		if offered(r, terminalProtocolV2) {
			offer = append([]string{terminalProtocolV2}, offer...)
		}
		remote, resp, err := websocket.Dial(dctx, u, &websocket.DialOptions{Subprotocols: offer})
		cancel()
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusForbidden {
				c.MarkImportRevoked(r.Context(), imp.ID)
				jsonError(w, http.StatusForbidden, errRevoked)
				return
			}
			jsonError(w, http.StatusBadGateway, fmt.Sprintf("cannot open a terminal at %s: %v", imp.Base, err))
			return
		}
		defer remote.CloseNow()
		remote.SetReadLimit(1 << 20)
		// The browser gets the version the owner chose.
		local, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{remote.Subprotocol()}})
		if err != nil {
			return
		}
		defer local.CloseNow()
		local.SetReadLimit(64 << 10)

		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		pipe := func(dst, src *websocket.Conn) {
			defer stop()
			for {
				typ, data, err := src.Read(ctx)
				if err != nil {
					var ce websocket.CloseError
					if errors.As(err, &ce) {
						dst.Close(ce.Code, ce.Reason)
					}
					return
				}
				if dst.Write(ctx, typ, data) != nil {
					return
				}
			}
		}
		go pipe(remote, local)
		pipe(local, remote)
	}
}

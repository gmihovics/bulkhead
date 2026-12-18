package web

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/client"
)

// SharePrefix is where the share listener serves: the UI at /s/, its API
// under /s/api/.
const SharePrefix = "/s/"

// shareTokenPrefix carries a share token as a WebSocket subprotocol.
const shareTokenPrefix = "bulkhead.share."

// ShareStatus is what a share holder sees of the sandbox.
type ShareStatus struct {
	Sandbox   string    `json:"sandbox"`
	State     api.State `json:"state"`
	Image     string    `json:"image"`
	Label     string    `json:"label,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ShareHandler serves shares: someone holding a share token sees one
// sandbox (status, egress and console logs) and can open a terminal in it.
// Nothing else is reachable: no other sandbox, no secrets, credentials,
// policy or daemon control.
//
// It is meant to be reached through a tunnel or overlay network, so hosts
// lists the Host names it answers to. Browsers are held to those names by
// Origin; clients without an Origin (the CLI) are fine, since a website
// cannot make a browser omit it. Every request is checked against the
// daemon, so a revoked share stops working at once, and open terminals are
// re-checked every few seconds.
func ShareHandler(daemonSocket string, hosts []string) http.Handler {
	return newShareHandler(daemonSocket, hosts, distAssets())
}

func distAssets() fs.FS {
	assets, _ := fs.Sub(dist, "dist")
	return assets
}

func newShareHandler(daemonSocket string, hosts []string, assets fs.FS) http.Handler {
	allowed := map[string]bool{}
	for _, h := range hosts {
		allowed[strings.ToLower(h)] = true
	}
	c := client.New(daemonSocket)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", daemonSocket)
		},
	}
	// relay sends a request to the daemon at path, for the share's sandbox.
	relay := func(w http.ResponseWriter, r *http.Request, path string) {
		(&httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL = &url.URL{Scheme: "http", Host: "bulkhead", Path: path, RawQuery: pr.In.URL.Query().Encode()}
				pr.Out.Host = "bulkhead"
				pr.Out.Header = http.Header{}
			},
			Transport:      transport,
			ModifyResponse: explainUnknownRoute,
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
				jsonError(w, http.StatusBadGateway, "the sandbox's host is not answering")
			},
		}).ServeHTTP(w, r)
	}
	static := staticHandler(assets)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")

		if !allowed[strings.ToLower(r.Host)] {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		if !strings.HasPrefix(r.URL.Path, SharePrefix+"api/") {
			if r.URL.Path == "/" || !strings.HasPrefix(r.URL.Path, SharePrefix) && !strings.HasPrefix(r.URL.Path, "/assets/") && r.URL.Path != "/third-party-licenses.txt" {
				http.Redirect(w, r, SharePrefix, http.StatusFound)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/" + strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, SharePrefix), "/")
			static.ServeHTTP(w, r2)
			return
		}

		h.Set("Cache-Control", "no-store")
		// A browser's Origin must name this host (whatever scheme the tunnel
		// presents to it). No Origin: not a browser.
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				jsonError(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
		}
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			token = subprotocolValue(r, shareTokenPrefix)
		}
		share, err := c.CheckShare(r.Context(), token)
		if err != nil {
			if errors.Is(err, client.ErrDaemonDown) {
				jsonError(w, http.StatusBadGateway, "the sandbox's host is not answering")
			} else {
				jsonError(w, http.StatusForbidden, "this share link is not valid (revoked, expired or mistyped)")
			}
			return
		}
		name := url.PathEscape(share.Sandbox)

		switch route := strings.TrimPrefix(r.URL.Path, SharePrefix+"api/"); {
		case route == "share" && r.Method == http.MethodGet:
			sb, err := c.Get(r.Context(), share.Sandbox)
			if err != nil {
				jsonError(w, http.StatusBadGateway, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(ShareStatus{Sandbox: sb.Name, State: sb.State, Image: sb.Image, Label: share.Label, ExpiresAt: share.ExpiresAt})
		case route == "egress" && r.Method == http.MethodGet:
			relay(w, r, "/v1/sandboxes/"+name+"/egress")
		case route == "logs/console" && r.Method == http.MethodGet:
			relay(w, r, "/v1/sandboxes/"+name+"/logs/console")
		case route == "terminal" && r.Method == http.MethodGet:
			bridgeTerminal(w, r, c, share.Sandbox, func(ctx context.Context) error {
				cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				if _, err := c.CheckShare(cctx, token); err != nil && !errors.Is(err, client.ErrDaemonDown) {
					return errors.New("this share was revoked or has expired")
				}
				return nil
			}, share.ExpiresAt)
		default:
			jsonError(w, http.StatusNotFound, "not available through a share")
		}
	})
}

// offered reports whether the client offered the WebSocket subprotocol p.
func offered(r *http.Request, p string) bool {
	for _, field := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, q := range strings.Split(field, ",") {
			if strings.TrimSpace(q) == p {
				return true
			}
		}
	}
	return false
}

// subprotocolValue returns the value after prefix among the WebSocket
// subprotocols the client offered.
func subprotocolValue(r *http.Request, prefix string) string {
	for _, field := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(field, ",") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(p), prefix); ok {
				return v
			}
		}
	}
	return ""
}

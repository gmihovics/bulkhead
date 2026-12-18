// Package web serves the browser UI and relays its API calls to the daemon.
//
// It holds no state and no privileges of its own: everything goes through
// the daemon's unix socket. Because a browser can be pointed at a local
// port by any website, every request must pass three checks:
//
//   - Host must name this server on loopback, which defeats DNS rebinding
//     (a hostile name resolving to 127.0.0.1).
//   - API calls need the bearer token printed at startup. It is not a
//     cookie, so other sites cannot make the browser send it.
//   - API calls with an Origin header must come from this server's origin.
//
// Only an allowlist of daemon routes is relayed. Exec is not relayed as
// such: the terminal route bridges a WebSocket to a login shell. Secret
// store setup and unlock method changes are relayed with the daemon's own
// rules (changes need the current recovery key); new recovery keys come
// from POST /api/secrets/recovery-key, generated here and kept nowhere. The daemon can be restarted
// and stopped, but not started: this server only talks to its socket.
package web

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/gmihovics/bulkhead/internal/client"
	"github.com/gmihovics/bulkhead/internal/secrets"
)

//go:embed all:dist
var dist embed.FS

// Routes are the daemon routes the UI may call, as ServeMux patterns
// relative to /api.
var Routes = []string{
	"GET /v1/daemon",
	"GET /v1/daemon/logs",
	"POST /v1/daemon/restart",
	"POST /v1/daemon/stop",
	"GET /v1/shares",
	"POST /v1/shares",
	"DELETE /v1/shares/{id}",
	"GET /v1/imports",
	"DELETE /v1/imports/{id}",
	"GET /v1/images",
	"GET /v1/sandboxes",
	"POST /v1/sandboxes",
	"GET /v1/sandboxes/{name}",
	"DELETE /v1/sandboxes/{name}",
	"POST /v1/sandboxes/{name}/start",
	"POST /v1/sandboxes/{name}/stop",
	"GET /v1/sandboxes/{name}/policy",
	"PATCH /v1/sandboxes/{name}/policy",
	"PATCH /v1/sandboxes/{name}/credentials",
	"GET /v1/sandboxes/{name}/egress",
	"GET /v1/sandboxes/{name}/logs/{log}",
	"GET /v1/secrets",
	"POST /v1/secrets/unlock",
	"POST /v1/secrets/lock",
	"POST /v1/secrets/init",
	"POST /v1/secrets/methods",
	"PUT /v1/secrets/{name}",
	"PATCH /v1/secrets/{name}/hosts",
	"DELETE /v1/secrets/{name}",
	"GET /v1/credentials",
	"POST /v1/credentials",
	"PUT /v1/credentials/{name}",
	"DELETE /v1/credentials/{name}",
}

// contentSecurityPolicy allows only this server's scripts and connections.
// Mantine sets inline style attributes, hence 'unsafe-inline' for styles.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Handler serves the UI on a loopback port and relays allowed API calls to
// the daemon socket. token authorizes API calls. shareURLs are where this
// bulkhead-web's share listener is reached, if it has one, for the UI to
// build share links with.
func Handler(daemonSocket, token string, port int, shareURLs []string) http.Handler {
	return newHandler(daemonSocket, token, port, distAssets(), shareURLs...)
}

// WebConfig tells the local UI about this bulkhead-web.
type WebConfig struct {
	// ShareURLs are where the share listener is reached; empty when
	// bulkhead-web was started without --share-addr.
	ShareURLs []string `json:"shareURLs"`
}

func newHandler(daemonSocket, token string, port int, assets fs.FS, shareURLs ...string) http.Handler {
	p := strconv.Itoa(port)
	hosts := map[string]bool{"127.0.0.1:" + p: true, "localhost:" + p: true, "[::1]:" + p: true}

	relay := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = "http", "bulkhead"
			r.Out.URL.Path = strings.TrimPrefix(r.In.URL.Path, "/api")
			r.Out.URL.RawPath = strings.TrimPrefix(r.In.URL.RawPath, "/api")
			r.Out.Host = "bulkhead"
			// The daemon needs none of the browser's headers.
			for _, h := range []string{"Authorization", "Cookie", "Origin", "Referer"} {
				r.Out.Header.Del(h)
			}
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", daemonSocket)
			},
		},
		ModifyResponse: explainUnknownRoute,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			jsonError(w, http.StatusBadGateway, "the bulkhead daemon is not running (start it: bulkhead daemon start)")
		},
	}

	api := http.NewServeMux()
	for _, route := range Routes {
		method, pattern, _ := strings.Cut(route, " ")
		api.Handle(method+" /api"+pattern, relay)
	}
	api.Handle("GET /api/v1/sandboxes/{name}/terminal", terminal(daemonSocket))
	daemonClient := client.New(daemonSocket)
	api.Handle("POST /api/remote/import", remoteImport(daemonClient))
	api.Handle("GET /api/remote/{id}/share", remoteProxy(daemonClient, "share"))
	api.Handle("GET /api/remote/{id}/egress", remoteProxy(daemonClient, "egress"))
	api.Handle("GET /api/remote/{id}/logs/console", remoteProxy(daemonClient, "logs/console"))
	api.Handle("GET /api/remote/{id}/terminal", remoteTerminal(daemonClient))
	// A fresh recovery key for the page to show once, then send with init or
	// a rotation. Generated by the same code as the CLI's; not kept.
	api.HandleFunc("POST /api/secrets/recovery-key", func(w http.ResponseWriter, _ *http.Request) {
		key, err := secrets.GenerateRecoveryKey()
		if err != nil {
			jsonError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"recoveryKey": key})
	})
	api.HandleFunc("GET /api/web/config", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(WebConfig{ShareURLs: append([]string{}, shareURLs...)})
	})
	api.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		jsonError(w, http.StatusNotFound, "not available in the web UI")
	})

	static := staticHandler(assets)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")

		if !hosts[r.Host] {
			http.Error(w, "unknown host; open the address bulkhead-web printed", http.StatusMisdirectedRequest)
			return
		}
		if r.URL.Path != "/api" && !strings.HasPrefix(r.URL.Path, "/api/") {
			static.ServeHTTP(w, r)
			return
		}
		h.Set("Cache-Control", "no-store")
		origin := r.Header.Get("Origin")
		if origin != "" && origin != "http://"+r.Host {
			jsonError(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			// Any site may open a WebSocket to any port, and browsers always
			// send Origin with one: require ours. The token comes as a
			// subprotocol.
			if origin == "" {
				jsonError(w, http.StatusForbidden, "WebSocket without Origin refused")
				return
			}
			got, ok = wsToken(r), true
		}
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			jsonError(w, http.StatusUnauthorized, "missing or wrong token; open the address bulkhead-web printed")
			return
		}
		api.ServeHTTP(w, r)
	})
}

// staticHandler serves the built UI, with index.html for unknown paths so
// the app can route them. Without a build it explains how to make one.
func staticHandler(assets fs.FS) http.Handler {
	files := http.FileServerFS(assets)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, err := fs.Stat(assets, "index.html"); err != nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("This bulkhead-web was built without its UI. Run `make web` and restart it.\n"))
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if strings.HasPrefix(name, "assets/") {
			// Content-hashed file names: safe to cache.
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
			if name != "" {
				if _, err := fs.Stat(assets, name); err != nil {
					r = r.Clone(r.Context())
					r.URL = &url.URL{Path: "/"}
				}
			}
		}
		files.ServeHTTP(w, r)
	})
}

// explainUnknownRoute rewrites the daemon's plain-text 404 for a route it
// does not have (API errors are JSON): the daemon is older than this
// bulkhead-web.
func explainUnknownRoute(resp *http.Response) error {
	if resp.StatusCode != http.StatusNotFound || strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return nil
	}
	resp.Body.Close()
	b, _ := json.Marshal(map[string]string{"error": "the daemon does not support this; it is older than bulkhead-web. Restart it: bulkhead daemon stop && bulkhead daemon start"})
	b = append(b, '\n')
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	resp.Header.Set("Content-Type", "application/json")
	return nil
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

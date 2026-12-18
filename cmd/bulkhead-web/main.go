// Command bulkhead-web serves the Bulkhead web UI on a loopback port. It
// talks only to the daemon's unix socket and has no state of its own.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/gmihovics/bulkhead/internal/store"
	"github.com/gmihovics/bulkhead/internal/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "bulkhead-web:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:7400", "loopback address to listen on (port 0 picks a free one)")
	open := flag.Bool("open", false, "open the UI in the default browser")
	shareAddr := flag.String("share-addr", "", "also serve shares (bulkhead share) on this address, e.g. 127.0.0.1:7401 for a tunnel to forward to")
	var shareHosts hostList
	flag.Var(&shareHosts, "share-host", "a host name shares are reached by, e.g. mac.tailnet.ts.net (repeatable; the listen address is always allowed)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: bulkhead-web [--addr 127.0.0.1:7400] [--open]\n\n"+
			"Serves the Bulkhead web UI on this machine only. It prints an address with a\n"+
			"one-time token; open that. It talks to the daemon of $BULKHEAD_HOME (default\n"+
			"~/.bulkhead), which must be running (bulkhead daemon start).\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() > 0 {
		flag.Usage()
		return errors.New("unexpected arguments")
	}

	listenAddr, err := loopbackAddr(*addr)
	if err != nil {
		return err
	}
	root, err := store.DefaultRoot()
	if err != nil {
		return err
	}
	socket := (&store.Store{Root: root}).SocketPath()

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	token := base64.RawURLEncoding.EncodeToString(b)

	l, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	port := l.Addr().(*net.TCPAddr).Port

	// The share listener, if any, is opened first: the UI builds share links
	// from where it is reached (tunnels present HTTPS; the listener itself
	// is plain HTTP).
	var sl net.Listener
	var shareURLs, hosts []string
	if *shareAddr != "" {
		if sl, err = net.Listen("tcp", *shareAddr); err != nil {
			return fmt.Errorf("--share-addr: %w", err)
		}
		sp := sl.Addr().(*net.TCPAddr).Port
		hosts = append([]string{sl.Addr().String(), fmt.Sprintf("localhost:%d", sp)}, shareHosts...)
		for _, h := range shareHosts {
			shareURLs = append(shareURLs, "https://"+h)
		}
		shareURLs = append(shareURLs, "http://"+sl.Addr().String())
	}
	srv := &http.Server{
		Handler:           web.Handler(socket, token, port, shareURLs),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// The token is in the fragment: browsers never send it to a server.
	host, _, _ := net.SplitHostPort(listenAddr)
	u := fmt.Sprintf("http://%s/#token=%s", net.JoinHostPort(host, fmt.Sprint(port)), token)
	fmt.Println(u)
	fmt.Fprintln(os.Stderr, "bulkhead-web: open the address above; it works until bulkhead-web stops. Ctrl-C to stop.")
	if *open {
		if err := openBrowser(u); err != nil {
			fmt.Fprintln(os.Stderr, "bulkhead-web: could not open a browser:", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	if sl != nil {
		ssrv := &http.Server{Handler: web.ShareHandler(socket, hosts), ReadHeaderTimeout: 10 * time.Second}
		fmt.Fprintf(os.Stderr, "bulkhead-web: serving shares on %s for %s\n", sl.Addr(), strings.Join(hosts, ", "))
		if ip := sl.Addr().(*net.TCPAddr).IP; !ip.IsLoopback() {
			fmt.Fprintln(os.Stderr, "bulkhead-web: note: the share listener is reachable from the network; share tokens still guard it")
		}
		go func() { <-ctx.Done(); ssrv.Close() }()
		go func() {
			if err := ssrv.Serve(sl); !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintln(os.Stderr, "bulkhead-web: share listener:", err)
			}
		}()
	}
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// hostList collects repeated --share-host flags.
type hostList []string

func (h *hostList) String() string { return strings.Join(*h, ",") }
func (h *hostList) Set(v string) error {
	if v == "" || strings.ContainsAny(v, "/ ") {
		return fmt.Errorf("%q: give a host name, optionally with a port, without scheme or path", v)
	}
	*h = append(*h, v)
	return nil
}

// loopbackAddr accepts only loopback listen addresses: the UI controls
// sandboxes and secrets, so it must not be reachable from the network.
func loopbackAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("--addr %q: %w", addr, err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("--addr %q: only loopback addresses (127.0.0.1, ::1) are allowed; the UI must not be reachable from the network", addr)
	}
	return net.JoinHostPort(host, port), nil
}

func openBrowser(u string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	return exec.Command(name, u).Start()
}

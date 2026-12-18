package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/coder/websocket"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/gmihovics/bulkhead/internal/api"
)

const defaultShareURL = "http://127.0.0.1:7401"

func shareCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "share",
		Short: "Let someone else see and use one sandbox",
		Long: "A share gives whoever holds its link one sandbox: its status, egress and\n" +
			"console logs, and a terminal. Nothing else: no other sandbox, secrets,\n" +
			"credentials, policy or daemon control. Shares expire (8h by default) and\n" +
			"can be revoked at any time, which also closes their open terminals.\n\n" +
			"bulkhead-web serves them with --share-addr; reach that through a tunnel or\n" +
			"overlay network and pass its address to `share create --url`. Open a link\n" +
			"in a browser, or from a terminal with `bulkhead connect LINK`.",
	}
	cmd.AddCommand(shareCreateCmd(), shareLsCmd(), shareRevokeCmd(), shareImportCmd(), shareImportsCmd(), shareForgetCmd())
	return cmd
}

func shareCreateCmd() *cobra.Command {
	var expires, label, base string
	cmd := &cobra.Command{
		Use:   "create SANDBOX",
		Short: "Create a share link (shown once)",
		Example: "  bulkhead share create box --label alice --expires 2h --url https://mac.tailnet.ts.net\n" +
			"  bulkhead connect 'https://mac.tailnet.ts.net/s/#share=...'",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			u, err := url.Parse(base)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("--url %q: give the address the share listener is reached at, like https://host", base)
			}
			c, err := newClient()
			if err != nil {
				return err
			}
			res, err := c.CreateShare(cmd.Context(), api.ShareRequest{Sandbox: args[0], Expires: expires, Label: label})
			if err != nil {
				return err
			}
			fmt.Printf("%s/s/#share=%s\n", strings.TrimSuffix(u.String(), "/"), res.Token)
			fmt.Fprintf(os.Stderr, "share %s for %s, until %s; this link is shown once. Revoke: bulkhead share revoke %s\n",
				res.ID, res.Sandbox, res.ExpiresAt.Local().Format(time.DateTime), res.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&expires, "expires", "", "how long it lasts, e.g. 2h (default 8h, at most 168h)")
	cmd.Flags().StringVar(&label, "label", "", "who it is for, as a reminder in share ls")
	cmd.Flags().StringVar(&base, "url", defaultShareURL, "where the share listener (bulkhead-web --share-addr) is reached")
	return cmd
}

func shareLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List shares that have not expired",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			list, err := c.Shares(cmd.Context())
			if err != nil {
				return err
			}
			if len(list) == 0 {
				fmt.Println("no shares")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSANDBOX\tLABEL\tEXPIRES")
			for _, s := range list {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.ID, s.Sandbox, orDash(s.Label), s.ExpiresAt.Local().Format(time.DateTime))
			}
			return tw.Flush()
		},
	}
}

func shareRevokeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "revoke ID...",
		Short: "End shares now (their open terminals close within seconds)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			var errs []error
			for _, id := range args {
				if err := c.RevokeShare(cmd.Context(), id); err != nil {
					errs = append(errs, err)
				} else {
					fmt.Printf("revoked %s\n", id)
				}
			}
			return errors.Join(errs...)
		},
	}
}

// shareLink splits a share link into the listener's base URL and token.
func shareLink(link string) (base *url.URL, token string, err error) {
	b, token, err := api.ParseShareLink(link)
	if err != nil {
		return nil, "", err
	}
	base, err = url.Parse(b)
	return base, token, err
}

func shareImportCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "import LINK",
		Short: "Save a sandbox someone shared with you (it shows in ls and the web UI)",
		Long: "Save a share link someone gave you, after checking it with their share\n" +
			"listener. It then shows in `bulkhead ls` and the web UI's sandbox list, and\n" +
			"`bulkhead connect NAME` opens it. It lasts until the share expires; if the\n" +
			"owner revokes it, it shows as revoked until then or until you forget it.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, token, err := shareLink(args[0])
			if err != nil {
				return err
			}
			st, err := fetchShareStatus(cmd.Context(), base, token)
			if err != nil {
				return err
			}
			c, err := newClient()
			if err != nil {
				return err
			}
			saved, err := c.AddImport(cmd.Context(), api.ImportedShare{Base: base.String(), Token: token, Sandbox: st.Sandbox, Label: st.Label, ExpiresAt: st.ExpiresAt})
			if err != nil {
				return err
			}
			fmt.Printf("imported %s from %s as %s, until %s; open it with: bulkhead connect %s\n",
				saved.Sandbox, base.Host, saved.ID, saved.ExpiresAt.Local().Format(time.DateTime), saved.ID)
			return nil
		},
	}
}

func shareImportsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "imports",
		Short: "List sandboxes shared with you",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			list, err := c.Imports(cmd.Context())
			if err != nil {
				return err
			}
			if len(list) == 0 {
				fmt.Println("nothing shared with you (bulkhead share import LINK)")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSANDBOX\tFROM\tLABEL\tEXPIRES\tSTATE")
			for _, s := range list {
				state := "shared"
				if s.Revoked {
					state = "revoked"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.Sandbox, strings.TrimPrefix(strings.TrimPrefix(s.Base, "https://"), "http://"),
					orDash(s.Label), s.ExpiresAt.Local().Format(time.DateTime), state)
			}
			return tw.Flush()
		},
	}
}

func shareForgetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "forget ID...",
		Short: "Remove sandboxes shared with you from this machine",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			var errs []error
			for _, id := range args {
				if err := c.RemoveImport(cmd.Context(), id); err != nil {
					errs = append(errs, err)
				} else {
					fmt.Printf("forgot %s\n", id)
				}
			}
			return errors.Join(errs...)
		},
	}
}

// resolveShare turns a share link, or the ID of an imported share, into a
// listener base and token.
func resolveShare(ctx context.Context, arg string) (base *url.URL, token, importID string, err error) {
	if strings.Contains(arg, "://") {
		base, token, err = shareLink(arg)
		return base, token, "", err
	}
	c, err := newClient()
	if err != nil {
		return nil, "", "", err
	}
	imp, err := c.Import(ctx, arg)
	if err != nil {
		return nil, "", "", fmt.Errorf("%s is neither a share link nor an imported share (bulkhead share imports): %w", arg, err)
	}
	base, err = url.Parse(imp.Base)
	return base, imp.Token, imp.ID, err
}

func connectCmd(a *app) *cobra.Command {
	var status bool
	cmd := &cobra.Command{
		Use:   "connect LINK|ID",
		Short: "Open a terminal in a sandbox someone shared with you",
		Long: "Open a terminal in a shared sandbox, from its share link (needs no daemon)\n" +
			"or the ID of one you imported (bulkhead share imports). The link carries\n" +
			"the access: keep it private, as you would a password.",
		Example: "  bulkhead connect 'https://mac.tailnet.ts.net/s/#share=...'\n" +
			"  bulkhead connect --status 'https://mac.tailnet.ts.net/s/#share=...'",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, token, importID, err := resolveShare(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if status {
				err = printShareStatus(cmd.Context(), base, token)
			} else {
				a.exitCode, err = connectTerminal(cmd.Context(), base, token)
			}
			if importID != "" && errors.Is(err, errShareRefused) {
				if c, cerr := newClient(); cerr == nil {
					c.MarkImportRevoked(cmd.Context(), importID)
				}
			}
			return err
		},
	}
	cmd.Flags().BoolVar(&status, "status", false, "show the shared sandbox's status instead of opening a terminal")
	return cmd
}

// shareStatus is what a share listener says about its sandbox.
type shareStatus struct {
	Sandbox   string    `json:"sandbox"`
	State     string    `json:"state"`
	Image     string    `json:"image"`
	Label     string    `json:"label"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// errShareRefused means the owner's listener refused the token: revoked,
// expired or wrong.
var errShareRefused = errors.New("this share link is not valid (revoked, expired or mistyped)")

func fetchShareStatus(ctx context.Context, base *url.URL, token string) (shareStatus, error) {
	var st shareStatus
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String()+"/s/api/share", nil)
	if err != nil {
		return st, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return st, errShareRefused
	}
	if resp.StatusCode != http.StatusOK {
		return st, shareError(resp)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&st); err != nil || st.Sandbox == "" {
		return st, fmt.Errorf("%s did not answer like a Bulkhead share listener", base.Host)
	}
	return st, nil
}

func printShareStatus(ctx context.Context, base *url.URL, token string) error {
	st, err := fetchShareStatus(ctx, base, token)
	if err != nil {
		return err
	}
	fmt.Printf("sandbox:  %s (%s)\nimage:    %s\nexpires:  %s\n", st.Sandbox, st.State, st.Image, st.ExpiresAt.Local().Format(time.DateTime))
	if st.Label != "" {
		fmt.Printf("label:    %s\n", st.Label)
	}
	return nil
}

func shareError(resp *http.Response) error {
	var e api.Error
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e) == nil && e.Error != "" {
		return errors.New(e.Error)
	}
	return fmt.Errorf("share listener answered %s", resp.Status)
}

// connectTerminal runs an interactive terminal over the share's WebSocket
// and returns the remote shell's exit code.
func connectTerminal(ctx context.Context, base *url.URL, token string) (int, error) {
	inFd, outFd := int(os.Stdin.Fd()), int(os.Stdout.Fd())
	if !term.IsTerminal(inFd) || !term.IsTerminal(outFd) {
		return 1, errors.New("connect needs a terminal")
	}
	cols, rows, err := term.GetSize(outFd)
	if err != nil {
		cols, rows = 80, 24
	}
	scheme := "ws"
	if base.Scheme == "https" {
		scheme = "wss"
	}
	wsURL := fmt.Sprintf("%s://%s/s/api/terminal?rows=%d&cols=%d", scheme, base.Host, rows, cols)
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	// v2: the listener also sends notices (access ending soon).
	ws, resp, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{Subprotocols: []string{"bulkhead.v2", "bulkhead.v1", "bulkhead.share." + token}})
	cancel()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return 1, errShareRefused
		}
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			return 1, shareError(resp)
		}
		return 1, err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 20)

	old, err := term.MakeRaw(inFd)
	if err != nil {
		return 1, err
	}
	defer term.Restore(inFd, old)

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	defer signal.Stop(winch)
	go func() {
		for range winch {
			if c, r, err := term.GetSize(outFd); err == nil {
				b, _ := json.Marshal(map[string]any{"type": "resize", "rows": r, "cols": c})
				ws.Write(ctx, websocket.MessageText, b)
			}
		}
	}()
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 && ws.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			term.Restore(inFd, old)
			return 1, errors.New("\r\nconnection closed")
		}
		if typ == websocket.MessageBinary {
			os.Stdout.Write(data)
			continue
		}
		var m struct {
			Type    string `json:"type"`
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if m.Type == "notice" {
			fmt.Fprintf(os.Stderr, "\r\n\x1b[33m[bulkhead] %s\x1b[0m\r\n", m.Message)
			continue
		}
		term.Restore(inFd, old)
		if m.Type == "exit" {
			return m.Code, nil
		}
		return 1, fmt.Errorf("\r\n%s", m.Message)
	}
}

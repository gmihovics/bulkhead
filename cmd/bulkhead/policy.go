package main

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/egresslog"
	"github.com/gmihovics/bulkhead/internal/proxy"
)

func policyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Inspect and change a sandbox's egress policy",
		Long: "Inspect and change which hosts a sandbox may reach.\n\n" +
			"Changes apply immediately to a running sandbox and persist across\n" +
			"restarts. Revoking a host also closes connections to it that are\n" +
			"already open.",
	}
	cmd.AddCommand(policyShowCmd(), policyAllowCmd(), policyRevokeCmd(), policySetCmd(), policyDeniedCmd(), policyLogCmd())
	return cmd
}

func policyShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show NAME",
		Short: "Show the egress policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			pol, err := c.Policy(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			printPolicy(pol)
			return nil
		},
	}
}

func printPolicy(pol proxy.Policy) {
	switch {
	case pol.AllowAll:
		fmt.Println("egress:        any public host (--allow-all)")
	case len(pol.Allow) == 0:
		fmt.Println("egress:        none")
	default:
		fmt.Println("egress:        allowlist")
	}
	fmt.Printf("private addrs: %s\n", map[bool]string{true: "allowed", false: "blocked"}[pol.AllowPrivate])
	if len(pol.Allow) > 0 {
		fmt.Println("allowlist:")
		for _, h := range pol.Allow {
			fmt.Println("  " + h)
		}
	}
}

func changePolicy(cmd *cobra.Command, name string, change api.PolicyChange) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	pol, err := c.UpdatePolicy(cmd.Context(), name, change)
	if err != nil {
		return err
	}
	printPolicy(pol)
	return nil
}

func policyAllowCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "allow NAME HOST...",
		Short:   "Allow egress to hosts (example.com, or *.example.com for subdomains)",
		Example: "  bulkhead policy allow claude-myapp pypi.org files.pythonhosted.org",
		Args:    cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return changePolicy(cmd, args[0], api.PolicyChange{Allow: args[1:]})
		},
	}
}

func policyRevokeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "revoke NAME HOST...",
		Short: "Remove hosts from the allowlist and close open connections to them",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return changePolicy(cmd, args[0], api.PolicyChange{Revoke: args[1:]})
		},
	}
}

func policySetCmd() *cobra.Command {
	var allowAll, allowPrivate bool
	cmd := &cobra.Command{
		Use:     "set NAME",
		Short:   "Change policy switches",
		Example: "  bulkhead policy set claude-myapp --allow-all=false",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var change api.PolicyChange
			if cmd.Flags().Changed("allow-all") {
				change.AllowAll = &allowAll
			}
			if cmd.Flags().Changed("allow-private") {
				change.AllowPrivate = &allowPrivate
			}
			if change.AllowAll == nil && change.AllowPrivate == nil {
				return fmt.Errorf("nothing to change: pass --allow-all or --allow-private")
			}
			return changePolicy(cmd, args[0], change)
		},
	}
	cmd.Flags().BoolVar(&allowAll, "allow-all", false, "allow egress to any public host")
	cmd.Flags().BoolVar(&allowPrivate, "allow-private", false, "allow private and link-local addresses (unsafe on cloud hosts)")
	return cmd
}

// proxyLogPath reads the log directly: the CLI and daemon share a host.
func proxyLogPath(name string) (string, error) {
	s, err := openStore()
	if err != nil {
		return "", err
	}
	if _, err := s.GetSandbox(name); err != nil {
		return "", err
	}
	return s.ProxyLogPath(name), nil
}

func policyDeniedCmd() *cobra.Command {
	var since time.Duration
	cmd := &cobra.Command{
		Use:   "denied NAME",
		Short: "Summarize blocked hosts and how to allow them",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			path, err := proxyLogPath(name)
			if err != nil {
				return err
			}
			entries, err := egresslog.Read(path)
			if err != nil {
				return err
			}
			if since > 0 {
				cutoff := time.Now().Add(-since)
				kept := entries[:0]
				for _, e := range entries {
					if e.Time.After(cutoff) {
						kept = append(kept, e)
					}
				}
				entries = kept
			}
			denials := egresslog.Denials(entries)
			if len(denials) == 0 {
				fmt.Println("no denied requests")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "HOST\tDENIED\tLAST")
			hosts := make([]string, 0, len(denials))
			for _, d := range denials {
				fmt.Fprintf(tw, "%s\t%d\t%s\n", d.Host, d.Count, d.Last.Local().Format(time.DateTime))
				hosts = append(hosts, d.Host)
			}
			tw.Flush()
			fmt.Printf("\nTo allow them:\n  bulkhead policy allow %s %s\n", name, strings.Join(hosts, " "))
			return nil
		},
	}
	cmd.Flags().DurationVar(&since, "since", 0, "only count denials newer than this (e.g. 1h)")
	return cmd
}

func policyLogCmd() *cobra.Command {
	var follow, deniedOnly bool
	cmd := &cobra.Command{
		Use:   "log NAME",
		Short: "Show egress decisions",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := proxyLogPath(args[0])
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			print := func(e egresslog.Entry) {
				if deniedOnly && e.Decision != egresslog.Denied && e.Decision != egresslog.Revoked {
					return
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Time.Local().Format(time.DateTime), e.Decision, orDash(e.Host), e.Detail)
				if follow {
					tw.Flush()
				}
			}
			if !follow {
				entries, err := egresslog.Read(path)
				if err != nil {
					return err
				}
				for _, e := range entries {
					print(e)
				}
				return tw.Flush()
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return egresslog.Follow(ctx, path, true, print)
		},
	}
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "keep printing new decisions")
	cmd.Flags().BoolVar(&deniedOnly, "denied", false, "only denied and revoked requests")
	return cmd
}

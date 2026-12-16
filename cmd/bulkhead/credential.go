package main

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/client"
)

func credentialCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "credential",
		Aliases: []string{"cred"},
		Short:   "Grant sandboxes access to host-held credentials",
		Long: "Credentials are defined in config.json; their values come from the\n" +
			"encrypted secret store (bulkhead secret) or the daemon's environment.\n" +
			"The egress proxy adds them to matching HTTPS\n" +
			"requests; the sandbox itself never sees the secret. Sandboxes get no\n" +
			"credentials unless granted, and changes apply immediately.",
	}
	cmd.AddCommand(credentialLsCmd(), credentialGrantCmd(), credentialRevokeCmd())
	return cmd
}

func credentialLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls [NAME]",
		Short: "List configured credentials, or those granted to a sandbox",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			all, err := c.Credentials(cmd.Context())
			if err != nil {
				return err
			}
			show := all
			if len(args) == 1 {
				sb, err := c.Get(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				show = nil
				for _, ci := range all {
					for _, g := range sb.Credentials {
						if ci.Name == g {
							show = append(show, ci)
						}
					}
				}
				if len(show) == 0 {
					fmt.Printf("%s has no credentials (grant with: bulkhead credential grant %s NAME)\n", args[0], args[0])
					return nil
				}
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tHOST\tHEADER\tVALUE FROM\tAVAILABLE")
			var problems []string
			for _, ci := range show {
				avail := "yes"
				if !ci.Available {
					avail = "no"
					if ci.Problem != "" {
						problems = append(problems, ci.Name+": "+ci.Problem)
					}
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", ci.Name, ci.Host, ci.Header, ci.Source, avail)
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			if len(problems) > 0 {
				fmt.Println()
				for _, p := range problems {
					fmt.Println(p)
				}
			}
			return nil
		},
	}
}

func credentialGrantCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "grant NAME CREDENTIAL...",
		Short:   "Grant credentials to a sandbox (also allows their hosts)",
		Example: "  bulkhead credential grant claude-myapp anthropic",
		Args:    cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return changeCredentials(cmd, args[0], api.CredentialChange{Grant: args[1:]})
		},
	}
}

func credentialRevokeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "revoke NAME CREDENTIAL...",
		Short: "Stop injecting credentials for a sandbox (hosts stay allowed)",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return changeCredentials(cmd, args[0], api.CredentialChange{Revoke: args[1:]})
		},
	}
}

func changeCredentials(cmd *cobra.Command, name string, change api.CredentialChange) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	res, err := c.UpdateCredentials(cmd.Context(), name, change)
	if err != nil {
		return err
	}
	printCredentialsResult(res)
	return nil
}

func printCredentialsResult(res api.CredentialsResult) {
	if len(res.Granted) == 0 {
		fmt.Println("granted: none")
	} else {
		fmt.Println("granted: " + strings.Join(res.Granted, ", "))
	}
	if len(res.AddedHosts) > 0 {
		fmt.Println("allowed: " + strings.Join(res.AddedHosts, ", ") + " (needed by the granted credentials)")
	}
	printWarnings(res.Warnings)
}

// warnUnavailable reports granted credentials whose secret the daemon lacks.
func warnUnavailable(cmd *cobra.Command, c *client.Client, granted []string) {
	all, err := c.Credentials(cmd.Context())
	if err != nil {
		return
	}
	for _, ci := range all {
		for _, g := range granted {
			if ci.Name == g && !ci.Available {
				fmt.Fprintf(os.Stderr, "warning: credential %s (%s) has no value yet; requests to %s will be sent without %s until it does\n",
					ci.Name, ci.Source, ci.Host, ci.Header)
			}
		}
	}
}

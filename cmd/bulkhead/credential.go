package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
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
		Long: "A credential tells the egress proxy to add a secret as a header on HTTPS\n" +
			"requests to one host; the sandbox itself never sees the secret. Sandboxes\n" +
			"get no credentials unless granted, and changes apply immediately.\n\n" +
			"Credentials live in config.json. add, edit and rm manage those whose value\n" +
			"comes from the secret store; a secret is only ever sent to the hosts it\n" +
			"was stored with, so a credential cannot redirect it. Credentials reading\n" +
			"the daemon's environment (valueEnv) are edited in config.json.",
	}
	cmd.AddCommand(credentialLsCmd(), credentialAddCmd(), credentialEditCmd(), credentialRmCmd(),
		credentialGrantCmd(), credentialRevokeCmd())
	return cmd
}

// specFlags are the definable fields of a credential.
type specFlags struct {
	host, header, secret, format string
	guestEnv                     []string
	clearGuestEnv                bool
}

func (f *specFlags) register(cmd *cobra.Command, defaults bool) {
	header := ""
	if defaults {
		header = "Authorization"
	}
	cmd.Flags().StringVar(&f.host, "host", "", "the one host to add it on, e.g. api.github.com")
	cmd.Flags().StringVar(&f.header, "header", header, "header to set")
	cmd.Flags().StringVar(&f.secret, "secret", "", "secret holding the value (default: the credential's name)")
	cmd.Flags().StringVar(&f.format, "format", "", `wraps the value, e.g. "Bearer %s"`)
	cmd.Flags().StringArrayVar(&f.guestEnv, "guest-env", nil, "KEY=VALUE set in sandboxes granted it: a placeholder so tools think a key exists (repeatable)")
}

// apply sets the changed flags on spec.
func (f *specFlags) apply(cmd *cobra.Command, spec *api.CredentialSpec) error {
	changed := cmd.Flags().Changed
	if changed("host") {
		spec.Host = f.host
	}
	if changed("header") || spec.Header == "" {
		spec.Header = f.header
	}
	if changed("secret") {
		spec.Secret = f.secret
	}
	if changed("format") {
		spec.Format = f.format
	}
	if f.clearGuestEnv {
		spec.GuestEnv = nil
	}
	for _, kv := range f.guestEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return fmt.Errorf("--guest-env %q: use KEY=VALUE", kv)
		}
		if spec.GuestEnv == nil {
			spec.GuestEnv = map[string]string{}
		}
		spec.GuestEnv[k] = v
	}
	return nil
}

func printCredential(res api.CredentialResult) {
	if ci := res.Credential; ci != nil {
		fmt.Printf("%s: %s on %s, from secret %s\n", ci.Name, ci.Header, ci.Host, ci.Secret)
		if !ci.Available {
			fmt.Printf("not available yet: %s\n", ci.Problem)
		}
	}
	printWarnings(res.Warnings)
}

func credentialAddCmd() *cobra.Command {
	var f specFlags
	cmd := &cobra.Command{
		Use:   "add NAME --host HOST",
		Short: "Define a credential backed by a secret",
		Example: "  bulkhead credential add github --host api.github.com --format \"Bearer %s\"\n" +
			"  bulkhead secret set github --host api.github.com\n" +
			"  bulkhead credential grant box github",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if f.host == "" {
				return errors.New("--host is required")
			}
			spec := api.CredentialSpec{Name: args[0], Secret: args[0]}
			if err := f.apply(cmd, &spec); err != nil {
				return err
			}
			c, err := newClient()
			if err != nil {
				return err
			}
			res, err := c.CreateCredential(cmd.Context(), spec)
			if err != nil {
				return err
			}
			printCredential(res)
			return nil
		},
	}
	f.register(cmd, true)
	return cmd
}

func credentialEditCmd() *cobra.Command {
	var f specFlags
	cmd := &cobra.Command{
		Use:   "edit NAME",
		Short: "Change a secret-backed credential (sandboxes granted it update at once)",
		Example: "  bulkhead credential edit github --format \"token %s\"\n" +
			"  bulkhead credential edit github --guest-env GH_TOKEN=placeholder",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			all, err := c.Credentials(cmd.Context())
			if err != nil {
				return err
			}
			i := slices.IndexFunc(all, func(ci api.CredentialInfo) bool { return ci.Name == args[0] })
			if i < 0 {
				return fmt.Errorf("no credential %q", args[0])
			}
			cur := all[i]
			if cur.ValueEnv != "" {
				return fmt.Errorf("%s reads $%s from the daemon's environment; edit it in config.json", cur.Name, cur.ValueEnv)
			}
			spec := api.CredentialSpec{Name: cur.Name, Host: cur.Host, Header: cur.Header, Secret: cur.Secret,
				Format: cur.Format, GuestEnv: cur.GuestEnv}
			if err := f.apply(cmd, &spec); err != nil {
				return err
			}
			res, err := c.ReplaceCredential(cmd.Context(), cur.Name, spec)
			if err != nil {
				return err
			}
			printCredential(res)
			return nil
		},
	}
	f.register(cmd, false)
	cmd.Flags().BoolVar(&f.clearGuestEnv, "clear-guest-env", false, "remove all guest-env variables (before adding any --guest-env)")
	return cmd
}

func credentialRmCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "rm NAME",
		Short: "Delete a credential (the secret it uses is kept)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			res, err := c.DeleteCredential(cmd.Context(), args[0], force)
			if err != nil {
				return err
			}
			fmt.Printf("deleted %s\n", args[0])
			if len(res.RevokedFrom) > 0 {
				fmt.Printf("revoked from %s\n", strings.Join(res.RevokedFrom, ", "))
			}
			printWarnings(res.Warnings)
			return nil
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "revoke it from sandboxes granted it first")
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

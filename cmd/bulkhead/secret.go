package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/client"
	"github.com/gmihovics/bulkhead/internal/secrets"
)

func secretCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secret",
		Short: "Manage the encrypted secret store",
		Long: "Secrets are encrypted at rest and can be written but never read back.\n" +
			"A credential uses one with \"secret\": \"NAME\" in config.json; only\n" +
			"sandboxes granted that credential receive its value, and only inside\n" +
			"the host-side proxy, never the sandbox itself.\n\n" +
			"The store is unlocked by the macOS Keychain, a key file (headless\n" +
			"hosts; set " + "BULKHEAD_KEY_FILE" + " or record its path at init), or a passphrase.",
	}
	cmd.AddCommand(secretLsCmd(), secretSetCmd(), secretRmCmd(), secretInitCmd(),
		secretUnlockCmd(), secretLockCmd(), secretAddMethodCmd(), secretRemoveMethodCmd())
	return cmd
}

type methodFlags struct {
	keychain   bool
	keyFile    string
	passphrase bool
}

func (f *methodFlags) register(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&f.keychain, "keychain", false, "the macOS Keychain (unlocks with your login)")
	cmd.Flags().StringVar(&f.keyFile, "key-file", "", "a key file of random bytes (created if missing), for headless hosts")
	cmd.Flags().BoolVar(&f.passphrase, "passphrase", false, "a passphrase you type to unlock")
}

// method builds the request, prompting for a passphrase (twice when new).
func (f *methodFlags) method(newPassphrase bool) (api.UnlockMethod, error) {
	m := api.UnlockMethod{Keychain: f.keychain}
	if f.keyFile != "" {
		path, err := filepath.Abs(f.keyFile)
		if err != nil {
			return m, err
		}
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) && newPassphrase {
			if err := secrets.CreateKeyFile(path); err != nil {
				return m, fmt.Errorf("create key file: %w", err)
			}
			fmt.Fprintf(os.Stderr, "created key file %s (keep it private and backed up)\n", path)
		}
		m.KeyFile = path
	}
	if f.passphrase {
		p, err := readSecretInput("Passphrase: ")
		if err != nil {
			return m, err
		}
		if newPassphrase {
			if len(p) < secrets.MinPassphraseLength {
				return m, fmt.Errorf("passphrase must be at least %d characters", secrets.MinPassphraseLength)
			}
			again, err := readSecretInput("Repeat passphrase: ")
			if err != nil {
				return m, err
			}
			if again != p {
				return m, errors.New("passphrases do not match")
			}
		}
		m.Passphrase = p
	}
	return m, nil
}

func (f *methodFlags) any() bool { return f.keychain || f.keyFile != "" || f.passphrase }

// readSecretInput reads a value without echo when stdin is a terminal;
// otherwise it reads all of stdin, dropping one trailing newline.
func readSecretInput(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	b, err := io.ReadAll(bufio.NewReader(io.LimitReader(os.Stdin, 1<<20)))
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), nil
}

func secretInitCmd() *cobra.Command {
	var f methodFlags
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up the secret store and how it unlocks",
		Long: "Set up the secret store. Choose one or more unlock methods; more than\n" +
			"one gives a backup way in. On macOS the default is the Keychain.",
		Example: "  bulkhead secret init                          # macOS: Keychain\n" +
			"  bulkhead secret init --keychain --passphrase   # with a backup passphrase\n" +
			"  bulkhead secret init --key-file /etc/bulkhead/key   # headless host",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			if !f.any() {
				if runtime.GOOS != "darwin" {
					return errors.New("choose an unlock method: --key-file PATH or --passphrase")
				}
				f.keychain = true
			}
			m, err := f.method(true)
			if err != nil {
				return err
			}
			if err := c.InitSecrets(cmd.Context(), m); err != nil {
				return err
			}
			fmt.Println("secret store initialized and unlocked")
			adviseBackup(cmd.Context(), c)
			return nil
		},
	}
	f.register(cmd)
	return cmd
}

// adviseBackup suggests a second unlock method when there is only one,
// since losing it (a keychain reset, a lost key file) loses every secret.
func adviseBackup(ctx context.Context, c *client.Client) {
	st, err := c.SecretsStatus(ctx)
	if err != nil || len(st.Methods) != 1 {
		return
	}
	fmt.Fprintf(os.Stderr, "note: %s is the only way to unlock the store; add a backup with\n"+
		"  bulkhead secret add-method --passphrase\n", st.Methods[0])
}

func secretSetCmd() *cobra.Command {
	var fromEnv string
	cmd := &cobra.Command{
		Use:   "set NAME",
		Short: "Store a secret (prompts without echo, or reads stdin)",
		Example: "  bulkhead secret set opencode-go\n" +
			"  bulkhead secret set opencode-go --from-env OPENCODE_API_KEY\n" +
			"  op read op://vault/item/key | bulkhead secret set opencode-go",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := secrets.ValidName(name); err != nil {
				return err
			}
			c, err := newClient()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			st, err := c.SecretsStatus(ctx)
			if err != nil {
				return err
			}
			if !st.Initialized {
				if !st.KeychainSupported {
					return errors.New("the secret store is not set up; run: bulkhead secret init --key-file PATH (or --passphrase)")
				}
				if err := c.InitSecrets(ctx, api.UnlockMethod{Keychain: true}); err != nil {
					return fmt.Errorf("set up the secret store: %w", err)
				}
				fmt.Fprintln(os.Stderr, "set up the secret store, unlocked by your macOS Keychain")
				adviseBackup(ctx, c)
			}

			var value string
			if fromEnv != "" {
				v, ok := os.LookupEnv(fromEnv)
				if !ok || v == "" {
					return fmt.Errorf("$%s is not set", fromEnv)
				}
				value = v
			} else if value, err = readSecretInput("Value for " + name + ": "); err != nil {
				return err
			}
			if value == "" {
				return errors.New("empty value; nothing stored")
			}
			if err := c.SetSecret(ctx, name, value); err != nil {
				return err
			}
			if used := usedBy(ctx, c, name); len(used) > 0 {
				fmt.Printf("saved %s (used by credential %s; running sandboxes updated)\n", name, strings.Join(used, ", "))
			} else {
				fmt.Printf("saved %s (not used yet: set \"secret\": %q on a credential in config.json)\n", name, name)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&fromEnv, "from-env", "", "read the value from this environment variable")
	return cmd
}

func usedBy(ctx context.Context, c *client.Client, name string) []string {
	st, err := c.SecretsStatus(ctx)
	if err != nil {
		return nil
	}
	for _, s := range st.Secrets {
		if s.Name == name {
			return s.UsedBy
		}
	}
	return nil
}

func secretRmCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rm NAME...",
		Short: "Delete secrets (sandboxes using them stop receiving the value)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			var errs []error
			for _, name := range args {
				if err := c.DeleteSecret(cmd.Context(), name); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", name, err))
				}
			}
			return errors.Join(errs...)
		},
	}
}

func secretLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "Show the store's state and secret names (never values)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			st, err := c.SecretsStatus(cmd.Context())
			if err != nil {
				return err
			}
			if !st.Initialized {
				fmt.Println("secret store: not set up (bulkhead secret init, or just bulkhead secret set NAME on macOS)")
				return nil
			}
			state := "unlocked"
			if st.Locked {
				state = "locked (bulkhead secret unlock)"
			}
			fmt.Printf("secret store: %s; unlock methods: %s\n\n", state, strings.Join(st.Methods, ", "))
			if len(st.Secrets) == 0 {
				fmt.Println("no secrets")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tUPDATED\tUSED BY")
			for _, s := range st.Secrets {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", s.Name, s.UpdatedAt.Local().Format(time.DateTime), orDash(strings.Join(s.UsedBy, ", ")))
			}
			return tw.Flush()
		},
	}
}

func secretUnlockCmd() *cobra.Command {
	var keyFile string
	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the store with a passphrase or key file",
		Long: "Unlock the store. The Keychain and key files unlock automatically when\n" +
			"the daemon starts; use this for a passphrase, or to point at a key file.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			f := methodFlags{keyFile: keyFile, passphrase: keyFile == ""}
			m, err := f.method(false)
			if err != nil {
				return err
			}
			if err := c.UnlockSecrets(cmd.Context(), m); err != nil {
				return err
			}
			fmt.Println("secret store unlocked")
			return nil
		},
	}
	cmd.Flags().StringVar(&keyFile, "key-file", "", "unlock with this key file instead of a passphrase")
	return cmd
}

func secretLockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Lock the store (running sandboxes keep the values they hold)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			if err := c.LockSecrets(cmd.Context()); err != nil {
				return err
			}
			fmt.Println("secret store locked")
			return nil
		},
	}
}

func secretAddMethodCmd() *cobra.Command {
	var f methodFlags
	cmd := &cobra.Command{
		Use:     "add-method",
		Short:   "Add a way to unlock the store (the store must be unlocked)",
		Example: "  bulkhead secret add-method --passphrase",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !f.any() {
				return errors.New("choose --keychain, --key-file PATH or --passphrase")
			}
			c, err := newClient()
			if err != nil {
				return err
			}
			m, err := f.method(true)
			if err != nil {
				return err
			}
			if err := c.AddUnlockMethod(cmd.Context(), m); err != nil {
				return err
			}
			fmt.Println("unlock method added")
			return nil
		},
	}
	f.register(cmd)
	return cmd
}

func secretRemoveMethodCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove-method keychain|keyfile|passphrase",
		Short: "Remove a way to unlock the store (not the last one)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			if err := c.RemoveUnlockMethod(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Printf("removed the %s unlock method\n", args[0])
			return nil
		},
	}
}

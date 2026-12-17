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
	"slices"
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
			"hosts; set " + "BULKHEAD_KEY_FILE" + " or record its path at init), or a passphrase.\n" +
			"A recovery key, created at init and shown once, opens the store if the\n" +
			"everyday method is lost or on a new machine, and is required to change\n" +
			"unlock methods later.",
	}
	cmd.AddCommand(secretLsCmd(), secretSetCmd(), secretRmCmd(), secretInitCmd(),
		secretHostsCmd(), secretUnlockCmd(), secretLockCmd(), secretRotateRecoveryKeyCmd(),
		secretAddMethodCmd(), secretRemoveMethodCmd())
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

var stdinLines = bufio.NewReader(os.Stdin)

// readSecretInput prompts for one value without echo on a terminal; from a
// pipe it reads one line, so several prompts can be answered in order.
func readSecretInput(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	line, err := stdinLines.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", fmt.Errorf("read %s from stdin: %w", strings.TrimSuffix(prompt, ": "), err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readSecretValue reads a secret's value: a prompt on a terminal, or all of
// stdin (values may span lines, like certificates).
func readSecretValue(prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return readSecretInput(prompt)
	}
	b, err := io.ReadAll(io.LimitReader(stdinLines, 1<<20))
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), nil
}

// printWarnings reports what a successful change could not do, such as
// updating a running sandbox.
func printWarnings(warnings []string) {
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "warning: "+w)
	}
}

func interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

// newRecoveryKey generates a recovery key and gets it to the user before
// anything is changed: shown on a terminal and confirmed by typing back its
// last group, or written where out says (a new 0600 file, or "-" for
// stdout, for piping into a vault). It returns a finish function to call
// once the change succeeded, and never writes the key to a log.
func newRecoveryKey(out string) (key string, finish func(ok bool) error, err error) {
	key, err = secrets.GenerateRecoveryKey()
	if err != nil {
		return "", nil, err
	}
	switch {
	case out == "-":
		return key, func(ok bool) error {
			if ok {
				fmt.Println(key)
			}
			return nil
		}, nil
	case out != "":
		f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return "", nil, fmt.Errorf("recovery key file: %w", err)
		}
		return key, func(ok bool) error {
			if !ok {
				f.Close()
				return os.Remove(out)
			}
			if _, err := fmt.Fprintln(f, key); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "recovery key written to %s; move it into a password manager or vault and delete the file\n", out)
			return nil
		}, nil
	case !interactive():
		return "", nil, errors.New("no terminal to show the recovery key on: pass --recovery-key-out FILE (or - for stdout), or --no-recovery-key")
	}
	groups := strings.Split(key, "-")
	fmt.Fprintf(os.Stderr, "\nRecovery key (shown once; it is not stored anywhere it can be shown again):\n\n    %s\n\n", key)
	fmt.Fprintln(os.Stderr, "It opens this secret store if the everyday unlock method is lost or on a new")
	fmt.Fprintln(os.Stderr, "machine, and is required to change unlock methods. Save it in a password")
	fmt.Fprintln(os.Stderr, "manager now, then clear this terminal's scrollback.")
	for tries := 0; ; tries++ {
		typed, err := readSecretInput("\nType its last group to confirm you saved it: ")
		if err != nil {
			return "", nil, err
		}
		if strings.EqualFold(strings.TrimSpace(typed), groups[len(groups)-1]) {
			break
		}
		if tries == 2 {
			return "", nil, errors.New("not confirmed; nothing was changed")
		}
		fmt.Fprintln(os.Stderr, "that does not match the last group")
	}
	return key, func(bool) error { return nil }, nil
}

// recoveryProof prompts for the current recovery key.
func recoveryProof() (string, error) {
	return readSecretInput("Current recovery key: ")
}

func secretInitCmd() *cobra.Command {
	var f methodFlags
	var noRecoveryKey bool
	var recoveryOut string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up the secret store and how it unlocks",
		Long: "Set up the secret store. Choose how it unlocks day to day; on macOS the\n" +
			"default is the Keychain. A recovery key is also created, shown once and\n" +
			"confirmed before anything is saved; it is required to change unlock\n" +
			"methods later. With --no-recovery-key the methods are fixed for good.\n\n" +
			"Without a terminal (scripts, provisioning), say where the key goes:\n" +
			"--recovery-key-out FILE writes a new 0600 file, and - writes it to\n" +
			"stdout to pipe into a vault. It is never written to a log.",
		Example: "  bulkhead secret init                          # macOS: Keychain + recovery key\n" +
			"  bulkhead secret init --key-file /etc/bulkhead/key --recovery-key-out - | vault kv put secret/bulkhead recovery=-",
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
			return runInit(cmd.Context(), c, &f, noRecoveryKey, recoveryOut)
		},
	}
	f.register(cmd)
	cmd.Flags().BoolVar(&noRecoveryKey, "no-recovery-key", false, "no recovery key; unlock methods can then never change")
	cmd.Flags().StringVar(&recoveryOut, "recovery-key-out", "", "write the recovery key to a new 0600 FILE, or - for stdout")
	cmd.MarkFlagsMutuallyExclusive("no-recovery-key", "recovery-key-out")
	return cmd
}

func runInit(ctx context.Context, c *client.Client, f *methodFlags, noRecoveryKey bool, recoveryOut string) error {
	m, err := f.method(true)
	if err != nil {
		return err
	}
	finish := func(bool) error { return nil }
	if !noRecoveryKey {
		if m.RecoveryKey, finish, err = newRecoveryKey(recoveryOut); err != nil {
			return err
		}
	}
	if err := c.InitSecrets(ctx, m); err != nil {
		finish(false)
		return err
	}
	if err := finish(true); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "secret store initialized and unlocked")
	if noRecoveryKey {
		fmt.Fprintln(os.Stderr, "note: without a recovery key, these unlock methods can never change, and\n"+
			"losing them loses every secret")
	}
	return nil
}

func secretSetCmd() *cobra.Command {
	var fromEnv string
	var hosts []string
	cmd := &cobra.Command{
		Use:   "set NAME",
		Short: "Store a secret and the hosts it may be sent to",
		Long: "Store a secret's value (prompted without echo, or read from stdin) and the\n" +
			"hosts it may be sent to. The proxy injects it only on those hosts, whatever\n" +
			"a credential says, so a changed credential cannot redirect it. Hosts change\n" +
			"only by setting the value again.\n\n" +
			"Without --host, a secret keeps its hosts, and a new one takes the hosts of\n" +
			"the credentials in config.json that name it.",
		Example: "  bulkhead secret set opencode-go\n" +
			"  bulkhead secret set opencode-go --host opencode.ai\n" +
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
				// First use on a Mac at a terminal: set the store up as
				// `secret init` would (Keychain + a confirmed recovery key).
				if !st.KeychainSupported || !interactive() {
					return errors.New("the secret store is not set up; run: bulkhead secret init")
				}
				fmt.Fprintln(os.Stderr, "Setting up the secret store, unlocked by your macOS Keychain.")
				if err := runInit(ctx, c, &methodFlags{keychain: true}, false, ""); err != nil {
					return fmt.Errorf("set up the secret store: %w", err)
				}
			}

			value, err := secretValue(name, fromEnv)
			if err != nil {
				return err
			}
			res, err := c.SetSecret(ctx, name, value, hosts)
			if err != nil {
				return err
			}
			fmt.Printf("saved %s, sent only to %s\n", name, strings.Join(res.Hosts, ", "))
			if used := usedBy(ctx, c, name); len(used) > 0 {
				fmt.Printf("used by credential %s\n", strings.Join(used, ", "))
			} else {
				fmt.Printf("not used yet: add a credential with \"secret\": %q in config.json\n", name)
			}
			printWarnings(res.Warnings)
			return nil
		},
	}
	cmd.Flags().StringVar(&fromEnv, "from-env", "", "read the value from this environment variable")
	cmd.Flags().StringSliceVar(&hosts, "host", nil, "hosts the secret may be sent to, replacing the current ones (repeat, or separate with commas)")
	return cmd
}

// secretValue reads a secret's value from an environment variable or the
// user (prompt, or stdin).
func secretValue(name, fromEnv string) (string, error) {
	if fromEnv != "" {
		v, ok := os.LookupEnv(fromEnv)
		if !ok || v == "" {
			return "", fmt.Errorf("$%s is not set", fromEnv)
		}
		return v, nil
	}
	v, err := readSecretValue("Value for " + name + ": ")
	if err != nil {
		return "", err
	}
	if v == "" {
		return "", errors.New("empty value; nothing stored")
	}
	return v, nil
}

func secretHostsCmd() *cobra.Command {
	var add, remove []string
	var fromEnv string
	cmd := &cobra.Command{
		Use:   "hosts NAME",
		Short: "Show, add or remove the hosts a secret may be sent to",
		Long: "Show, add or remove the hosts a secret may be sent to.\n\n" +
			"Adding a host asks for the secret's value: only someone who knows it may\n" +
			"widen where it goes. Removing one does not, since it can only narrow it;\n" +
			"the last host cannot be removed (delete the secret instead). Sandboxes\n" +
			"using it are updated at once.",
		Example: "  bulkhead secret hosts github\n" +
			"  bulkhead secret hosts github --add uploads.github.com,api.github.com\n" +
			"  bulkhead secret hosts github --remove uploads.github.com",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			c, err := newClient()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			st, err := c.SecretsStatus(ctx)
			if err != nil {
				return err
			}
			i := slices.IndexFunc(st.Secrets, func(s api.SecretInfo) bool { return s.Name == name })
			if i < 0 {
				return fmt.Errorf("no secret %q", name)
			}
			current := st.Secrets[i].Hosts
			var res api.SecretsResult
			switch {
			case len(add) > 0:
				// Widening: needs the value. Applies the removals too.
				hosts := slices.DeleteFunc(append(slices.Clone(current), add...), func(h string) bool {
					return slices.ContainsFunc(remove, func(r string) bool { return strings.EqualFold(r, h) })
				})
				if len(hosts) == 0 {
					return errors.New("that would leave no hosts")
				}
				value, err := secretValue(name, fromEnv)
				if err != nil {
					return err
				}
				if res, err = c.SetSecret(ctx, name, value, hosts); err != nil {
					return err
				}
			case len(remove) > 0:
				if res, err = c.RemoveSecretHosts(ctx, name, remove); err != nil {
					return err
				}
			default:
				if current == nil {
					fmt.Printf("%s has no hosts yet; add one with --add\n", name)
					return nil
				}
				fmt.Println(strings.Join(current, "\n"))
				return nil
			}
			fmt.Printf("%s is sent only to %s\n", name, strings.Join(res.Hosts, ", "))
			printWarnings(res.Warnings)
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&add, "add", nil, "hosts to add (repeat, or separate with commas); asks for the value")
	cmd.Flags().StringSliceVar(&remove, "remove", nil, "hosts to remove (repeat, or separate with commas)")
	cmd.Flags().StringVar(&fromEnv, "from-env", "", "with --add, read the value from this environment variable")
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
				res, err := c.DeleteSecret(cmd.Context(), name)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", name, err))
				}
				printWarnings(res.Warnings)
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
			fmt.Fprintln(tw, "NAME\tHOSTS\tUPDATED\tUSED BY")
			for _, s := range st.Secrets {
				hosts := strings.Join(s.Hosts, ", ")
				if s.Hosts == nil {
					hosts = "none (set it again with --host)"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.Name, hosts, s.UpdatedAt.Local().Format(time.DateTime), orDash(strings.Join(s.UsedBy, ", ")))
			}
			return tw.Flush()
		},
	}
}

func secretUnlockCmd() *cobra.Command {
	var keyFile string
	var recoveryKey bool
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
			var m api.UnlockMethod
			if recoveryKey {
				if m.RecoveryKey, err = readSecretInput("Recovery key: "); err != nil {
					return err
				}
			} else {
				f := methodFlags{keyFile: keyFile, passphrase: keyFile == ""}
				if m, err = f.method(false); err != nil {
					return err
				}
			}
			res, err := c.UnlockSecrets(cmd.Context(), m)
			if err != nil {
				return err
			}
			fmt.Println("secret store unlocked")
			printWarnings(res.Warnings)
			return nil
		},
	}
	cmd.Flags().StringVar(&keyFile, "key-file", "", "unlock with this key file instead of a passphrase")
	cmd.Flags().BoolVar(&recoveryKey, "recovery-key", false, "unlock with the recovery key (prompts)")
	cmd.MarkFlagsMutuallyExclusive("key-file", "recovery-key")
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

func secretRotateRecoveryKeyCmd() *cobra.Command {
	var recoveryOut string
	cmd := &cobra.Command{
		Use:   "rotate-recovery-key",
		Short: "Replace the recovery key (requires the current one)",
		Long: "Replace the recovery key: prove the current one, then a new one is shown\n" +
			"once and confirmed. The old key stops working.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			proof, err := recoveryProof()
			if err != nil {
				return err
			}
			key, finish, err := newRecoveryKey(recoveryOut)
			if err != nil {
				return err
			}
			err = c.ChangeUnlockMethods(cmd.Context(), api.MethodChange{RecoveryKey: proof, Add: api.UnlockMethod{RecoveryKey: key}})
			if ferr := finish(err == nil); err == nil {
				err = ferr
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "recovery key replaced; the old one no longer works")
			return nil
		},
	}
	cmd.Flags().StringVar(&recoveryOut, "recovery-key-out", "", "write the new key to a new 0600 FILE, or - for stdout")
	return cmd
}

func secretAddMethodCmd() *cobra.Command {
	var f methodFlags
	cmd := &cobra.Command{
		Use:   "add-method",
		Short: "Add or replace an unlock method (requires the recovery key)",
		Long: "Add or replace a way to unlock the store, for example this machine's\n" +
			"Keychain after moving the store to a new Mac. Proving the recovery key is\n" +
			"required, so access to this machine alone cannot add a way in.",
		Example: "  bulkhead secret add-method --keychain",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !f.any() {
				return errors.New("choose --keychain, --key-file PATH or --passphrase")
			}
			c, err := newClient()
			if err != nil {
				return err
			}
			proof, err := recoveryProof()
			if err != nil {
				return err
			}
			m, err := f.method(true)
			if err != nil {
				return err
			}
			if err := c.ChangeUnlockMethods(cmd.Context(), api.MethodChange{RecoveryKey: proof, Add: m}); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "unlock method set")
			return nil
		},
	}
	f.register(cmd)
	return cmd
}

func secretRemoveMethodCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove-method keychain|keyfile|passphrase|recovery-key",
		Short: "Remove an unlock method (requires the recovery key)",
		Long: "Remove an unlock method, proving the recovery key. The last method cannot\n" +
			"be removed. Removing the recovery key itself fixes the remaining methods\n" +
			"for good.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			proof, err := recoveryProof()
			if err != nil {
				return err
			}
			if err := c.ChangeUnlockMethods(cmd.Context(), api.MethodChange{RecoveryKey: proof, Remove: args[0]}); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "removed the %s unlock method\n", args[0])
			if args[0] == (secrets.RecoveryKey{}).ID() {
				fmt.Fprintln(os.Stderr, "note: without a recovery key, the remaining unlock methods can never change")
			}
			return nil
		},
	}
}

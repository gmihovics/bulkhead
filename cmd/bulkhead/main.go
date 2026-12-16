// bulkhead creates and runs microVM sandboxes for coding agents.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/gmihovics/bulkhead/internal/api"
	"github.com/gmihovics/bulkhead/internal/client"
	"github.com/gmihovics/bulkhead/internal/daemon"
	"github.com/gmihovics/bulkhead/internal/image"
	"github.com/gmihovics/bulkhead/internal/proxy"
	"github.com/gmihovics/bulkhead/internal/store"
	"github.com/gmihovics/bulkhead/internal/supervisor"
)

func main() {
	code, err := newRoot().execute()
	if err != nil {
		fmt.Fprintln(os.Stderr, "bulkhead:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

type app struct {
	root     *cobra.Command
	exitCode int
}

func (a *app) execute() (int, error) {
	err := a.root.Execute()
	return a.exitCode, err
}

func openStore() (*store.Store, error) {
	root, err := store.DefaultRoot()
	if err != nil {
		return nil, err
	}
	return store.Open(root)
}

func newClient() (*client.Client, error) {
	s, err := openStore()
	if err != nil {
		return nil, err
	}
	return client.New(s.SocketPath()), nil
}

func newRoot() *app {
	a := &app{}
	a.root = &cobra.Command{
		Use:           "bulkhead",
		Short:         "Run coding agents in isolated microVM sandboxes",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	a.root.AddCommand(
		daemonCmd(),
		imageCmd(),
		createCmd(),
		startCmd(),
		stopCmd(),
		rmCmd(),
		lsCmd(),
		execCmd(a),
		runCmd(a),
		policyCmd(),
		credentialCmd(),
		secretCmd(),
		superviseCmd(),
	)
	return a
}

func daemonCmd() *cobra.Command {
	var debug bool
	var agentPath string
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the sandbox daemon in the foreground",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			level := slog.LevelInfo
			if debug {
				level = slog.LevelDebug
			}
			log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
			s, err := openStore()
			if err != nil {
				return err
			}
			if agentPath == "" {
				if agentPath, err = defaultAgentPath(runtime.GOARCH); err != nil {
					return err
				}
			}
			d, err := daemon.New(s, log, agentPath)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			// Sandboxes have their own supervisors and keep running after
			// the daemon exits; `bulkhead stop` stops them.
			return d.Serve(ctx, s.SocketPath())
		},
	}
	cmd.Flags().BoolVar(&debug, "debug", false, "verbose logging")
	cmd.Flags().StringVar(&agentPath, "agent", "", "linux bulkhead-agent binary to boot guests with (default: next to bulkhead)")
	return cmd
}

// readSecretsFD reads the credential values the daemon passes to a new
// supervisor on an inherited pipe, then closes it.
func readSecretsFD() (map[string]string, error) {
	fd := os.Getenv(supervisor.SecretsFDEnv)
	if fd == "" {
		return nil, nil // started by hand: no credentials
	}
	os.Unsetenv(supervisor.SecretsFDEnv)
	n, err := strconv.Atoi(fd)
	if err != nil {
		return nil, fmt.Errorf("%s=%q: %w", supervisor.SecretsFDEnv, fd, err)
	}
	syscall.CloseOnExec(n)
	f := os.NewFile(uintptr(n), "secrets")
	defer f.Close()
	var values map[string]string
	if err := json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&values); err != nil {
		return nil, fmt.Errorf("read credential values from the daemon: %w", err)
	}
	return values, nil
}

// superviseCmd is started by the daemon, one per running sandbox.
func superviseCmd() *cobra.Command {
	var agentPath string
	cmd := &cobra.Command{
		Use:    "supervise NAME",
		Short:  "Run one sandbox (started by the daemon)",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			log := slog.New(slog.NewTextHandler(os.Stderr, nil)).With("sandbox", args[0])
			s, err := openStore()
			if err != nil {
				return err
			}
			var ready *os.File
			if fd := os.Getenv(supervisor.ReadyFDEnv); fd != "" {
				n, err := strconv.Atoi(fd)
				if err != nil {
					return fmt.Errorf("%s=%q: %w", supervisor.ReadyFDEnv, fd, err)
				}
				// Keep the pipe out of the hypervisor and other children, or
				// the daemon would not see EOF if we die before reporting.
				syscall.CloseOnExec(n)
				ready = os.NewFile(uintptr(n), "ready")
				os.Unsetenv(supervisor.ReadyFDEnv)
			}
			secretValues, err := readSecretsFD()
			if err != nil {
				return err
			}
			// SIGTERM shuts the guest down cleanly. The daemon starts us in
			// our own session, so a Ctrl-C at its terminal does not reach us.
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			opts := supervisor.Options{Store: s, Name: args[0], AgentPath: agentPath, Log: log, Secrets: secretValues}
			if ready != nil {
				opts.Ready = ready
			}
			return supervisor.Run(ctx, opts)
		},
	}
	cmd.Flags().StringVar(&agentPath, "agent", "", "linux bulkhead-agent binary")
	cmd.MarkFlagRequired("agent")
	return cmd
}

func imageCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "image", Short: "Manage sandbox images"}

	var arch string
	var size int
	build := &cobra.Command{
		Use:   "build NAME REF",
		Short: "Convert an OCI image into a sandbox image",
		Long: "Convert an OCI image into a bootable sandbox root filesystem.\n\n" +
			"REF is a registry reference (debian:bookworm) or docker://<image> to\n" +
			"use an image from the local Docker engine (e.g. one built from templates/).",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := openStore()
			if err != nil {
				return err
			}
			img, err := image.Build(cmd.Context(), s, image.BuildOptions{
				Name: args[0], Ref: args[1], SizeGiB: size, Arch: arch, Log: os.Stderr,
			})
			if err != nil {
				return err
			}
			fmt.Printf("built image %s from %s (%s)\n", img.Name, img.Ref, img.Digest)
			return nil
		},
	}
	build.Flags().StringVar(&arch, "arch", "", "guest architecture (default: host)")
	build.Flags().IntVar(&size, "size", 16, "root filesystem size in GiB (sparse)")

	ls := &cobra.Command{
		Use:   "ls",
		Short: "List sandbox images",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := openStore()
			if err != nil {
				return err
			}
			imgs, err := s.ListImages()
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tREF\tDIGEST\tCREATED")
			for _, img := range imgs {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", img.Name, img.Ref, shortDigest(img.Digest), img.CreatedAt.Local().Format(time.DateTime))
			}
			return tw.Flush()
		},
	}
	cmd.AddCommand(build, ls)
	return cmd
}

func defaultAgentPath(arch string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	return filepath.Join(filepath.Dir(exe), "bulkhead-agent-linux-"+arch), nil
}

type createFlags struct {
	image        string
	workspace    string
	cpus, memory int
	noDocker     bool
	allow        []string
	allowAll     bool
	allowPrivate bool
	user         string
	credentials  []string
}

func (f *createFlags) register(cmd *cobra.Command, requireImage bool) {
	if requireImage {
		cmd.Flags().StringVar(&f.image, "image", "", "sandbox image (see: bulkhead image ls)")
		cmd.MarkFlagRequired("image")
	}
	cmd.Flags().StringVarP(&f.workspace, "workspace", "w", "", "host directory to mount at the same path in the sandbox")
	cmd.Flags().IntVar(&f.cpus, "cpus", 0, "vCPUs (default 2)")
	cmd.Flags().IntVar(&f.memory, "memory", 0, "memory in MiB (default 4096)")
	cmd.Flags().BoolVar(&f.noDocker, "no-docker", false, "don't start dockerd in the sandbox")
	cmd.Flags().StringSliceVar(&f.allow, "allow", nil, "allow egress to host (repeatable; *.example.com for subdomains)")
	cmd.Flags().BoolVar(&f.allowAll, "allow-all", false, "allow egress to any public host")
	cmd.Flags().BoolVar(&f.allowPrivate, "allow-private", false, "allow egress to private and link-local addresses (unsafe on cloud hosts)")
	cmd.Flags().StringVarP(&f.user, "user", "u", "", "default user for exec (default root)")
	cmd.Flags().StringSliceVar(&f.credentials, "credential", nil, "grant a credential from config.json (repeatable; see: bulkhead credential ls)")
}

func (f *createFlags) request(name string) (api.CreateRequest, error) {
	ws := f.workspace
	if ws != "" {
		abs, err := filepath.Abs(ws)
		if err != nil {
			return api.CreateRequest{}, err
		}
		ws = abs
	}
	return api.CreateRequest{
		Name:        name,
		Image:       f.image,
		Workspace:   ws,
		CPUs:        f.cpus,
		MemoryMiB:   f.memory,
		Docker:      !f.noDocker,
		Policy:      proxy.Policy{AllowAll: f.allowAll, Allow: f.allow, AllowPrivate: f.allowPrivate},
		User:        f.user,
		Credentials: f.credentials,
	}, nil
}

func reportGrants(cmd *cobra.Command, c *client.Client, sb api.SandboxStatus) {
	if len(sb.Credentials) == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "granted credentials: %s\n", strings.Join(sb.Credentials, ", "))
	warnUnavailable(cmd, c, sb.Credentials)
}

func createCmd() *cobra.Command {
	var f createFlags
	cmd := &cobra.Command{
		Use:   "create NAME",
		Short: "Create a sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			req, err := f.request(args[0])
			if err != nil {
				return err
			}
			sb, err := c.Create(cmd.Context(), req)
			if err != nil {
				return err
			}
			fmt.Println(sb.Name)
			reportGrants(cmd, c, sb)
			return nil
		},
	}
	f.register(cmd, true)
	return cmd
}

func simpleCmd(use, short string, fn func(context.Context, *client.Client, string) error) *cobra.Command {
	return &cobra.Command{
		Use:   use + " NAME...",
		Short: short,
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			var errs []error
			for _, name := range args {
				if err := fn(cmd.Context(), c, name); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", name, err))
				}
			}
			return errors.Join(errs...)
		},
	}
}

func startCmd() *cobra.Command {
	return simpleCmd("start", "Boot sandboxes", func(ctx context.Context, c *client.Client, n string) error { return c.Start(ctx, n) })
}

func stopCmd() *cobra.Command {
	return simpleCmd("stop", "Shut down sandboxes", func(ctx context.Context, c *client.Client, n string) error { return c.Stop(ctx, n) })
}

func rmCmd() *cobra.Command {
	var force bool
	cmd := simpleCmd("rm", "Delete sandboxes and their disks", func(ctx context.Context, c *client.Client, n string) error {
		return c.Remove(ctx, n, force)
	})
	cmd.Flags().BoolVarP(&force, "force", "f", false, "stop running sandboxes first")
	return cmd
}

func lsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List sandboxes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			list, err := c.List(cmd.Context())
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tSTATE\tIMAGE\tWORKSPACE\tEGRESS\tCREDENTIALS")
			for _, sb := range list {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", sb.Name, sb.State, sb.Image, orDash(sb.Workspace),
					describePolicy(sb.Policy), orDash(strings.Join(sb.Credentials, ",")))
			}
			return tw.Flush()
		},
	}
}

func execCmd(a *app) *cobra.Command {
	var o execOptions
	cmd := &cobra.Command{
		Use:   "exec NAME [-- COMMAND [ARG...]]",
		Short: "Run a command (default: login shell) in a running sandbox",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// No daemon needed: exec goes straight to the sandbox's supervisor.
			o.argv = args[1:]
			code, err := runExec(cmd.Context(), args[0], o, false)
			a.exitCode = code
			return err
		},
	}
	o.register(cmd)
	return cmd
}

func runCmd(a *app) *cobra.Command {
	var f createFlags
	var o execOptions
	var name string
	cmd := &cobra.Command{
		Use:   "run IMAGE [-- COMMAND [ARG...]]",
		Short: "Create (if needed), start, and attach to a sandbox for the current directory",
		Long: "Create a sandbox for IMAGE with the current directory (or --workspace) mounted,\n" +
			"boot it, and run the image's default command or the given COMMAND.\n" +
			"Running it again in the same directory reattaches to the same sandbox.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}
			f.image = args[0]
			if f.workspace == "" {
				f.workspace = "."
			}
			req, err := f.request(name)
			if err != nil {
				return err
			}
			if req.Name == "" {
				req.Name = defaultSandboxName(f.image, req.Workspace)
			}
			ctx := cmd.Context()
			if _, err := c.Get(ctx, req.Name); err != nil {
				fmt.Fprintf(os.Stderr, "creating sandbox %s\n", req.Name)
				// Without --credential, grant what the image declares it needs.
				req.UseImageCredentials = len(req.Credentials) == 0
				sb, err := c.Create(ctx, req)
				if err != nil {
					return err
				}
				reportGrants(cmd, c, sb)
			}
			if err := c.Start(ctx, req.Name); err != nil {
				return err
			}
			o.argv = args[1:]
			code, err := runExec(ctx, req.Name, o, len(o.argv) == 0)
			a.exitCode = code
			return err
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "sandbox name (default: IMAGE-DIRNAME)")
	f.register(cmd, false)
	o.register(cmd)
	return cmd
}

var unsafeNameChars = regexp.MustCompile(`[^a-z0-9_.-]+`)

func defaultSandboxName(img, workspace string) string {
	base := unsafeNameChars.ReplaceAllString(strings.ToLower(filepath.Base(workspace)), "-")
	name := strings.Trim(img+"-"+base, "-.")
	if len(name) > 63 {
		name = name[:63]
	}
	return name
}

func describePolicy(p proxy.Policy) string {
	switch {
	case p.AllowAll:
		return "any public host"
	case len(p.Allow) == 0:
		return "none"
	default:
		return fmt.Sprintf("%d hosts", len(p.Allow))
	}
}

func shortDigest(d string) string {
	if _, hex, ok := strings.Cut(d, ":"); ok && len(hex) > 12 {
		return hex[:12]
	}
	return d
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

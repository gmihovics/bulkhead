package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gmihovics/bulkhead/internal/daemon"
	"github.com/gmihovics/bulkhead/internal/store"
)

// service describes the login service `daemon install` writes: the daemon
// of one state directory, run by launchd (macOS) or systemd (Linux).
type service struct {
	Exe  string // absolute path of bulkhead
	Home string // state directory
	// HomeSet records whether BULKHEAD_HOME was set; the default home
	// needs no variable.
	HomeSet bool
	Path    string // PATH for tools the daemon may run
	Log     string // daemon.log
}

// serviceName is "bulkhead" for the default home and "bulkhead-<hash>"
// for others, so several homes can each have one.
func serviceName(home string) string {
	def, err := defaultHome()
	if err == nil && filepath.Clean(home) == filepath.Clean(def) {
		return "bulkhead"
	}
	sum := sha256.Sum256([]byte(filepath.Clean(home)))
	return "bulkhead-" + hex.EncodeToString(sum[:4])
}

func defaultHome() (string, error) {
	prev, had := os.LookupEnv("BULKHEAD_HOME")
	os.Unsetenv("BULKHEAD_HOME")
	defer func() {
		if had {
			os.Setenv("BULKHEAD_HOME", prev)
		}
	}()
	return store.DefaultRoot()
}

func newService(s *store.Store) (service, error) {
	exe, err := os.Executable()
	if err != nil {
		return service{}, err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return service{}, err
	}
	_, homeSet := os.LookupEnv("BULKHEAD_HOME")
	return service{Exe: exe, Home: s.Root, HomeSet: homeSet, Path: os.Getenv("PATH"), Log: s.DaemonLog()}, nil
}

// env is the service's environment: no secrets, only what locates things.
func (sv service) env(manager string) [][2]string {
	env := [][2]string{{daemon.ServiceEnv, manager}, {"PATH", sv.Path}}
	if sv.HomeSet {
		env = append(env, [2]string{"BULKHEAD_HOME", sv.Home})
	}
	return env
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// launchdPlist is the launch agent for sv. The daemon is restarted if it
// exits with an error (a crash, or a restart handed to launchd), not after
// `daemon stop`. Supervisors run in their own sessions and are abandoned,
// so sandboxes survive the daemon stopping.
func (sv service) launchdPlist(label string) string {
	var env strings.Builder
	for _, kv := range sv.env("launchd") {
		fmt.Fprintf(&env, "\t\t<key>%s</key>\n\t\t<string>%s</string>\n", xmlEscape(kv[0]), xmlEscape(kv[1]))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>daemon</string>
		<string>run</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
%s	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>AbandonProcessGroup</key>
	<true/>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, xmlEscape(label), xmlEscape(sv.Exe), env.String(), xmlEscape(sv.Log), xmlEscape(sv.Log))
}

// systemdQuote quotes a word for a unit file.
func systemdQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "%", "%%")
	return `"` + s + `"`
}

// systemdUnit is the user unit for sv: restarted on failure (a crash, or a
// restart handed to systemd), not after `daemon stop`; KillMode=process
// leaves the supervisors, so sandboxes survive the daemon stopping.
func (sv service) systemdUnit() string {
	var env strings.Builder
	for _, kv := range sv.env("systemd") {
		fmt.Fprintf(&env, "Environment=%s\n", systemdQuote(kv[0]+"="+kv[1]))
	}
	return fmt.Sprintf(`[Unit]
Description=Bulkhead sandbox daemon (%s)

[Service]
ExecStart=%s daemon run
%sRestart=on-failure
KillMode=process
StandardOutput=append:%s
StandardError=append:%s

[Install]
WantedBy=default.target
`, sv.Home, systemdQuote(sv.Exe), env.String(), sv.Log, sv.Log)
}

func validServicePath(p string) error {
	if strings.ContainsAny(p, "\n\r\x00") {
		return fmt.Errorf("path %q cannot be used in a service definition", p)
	}
	return nil
}

func daemonInstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "install",
		Short: "Start the daemon at login (launchd on macOS, systemd on Linux)",
		Long: "Install a login service that runs this bulkhead's daemon for the current\n" +
			"state directory, and start it. The service manager restarts it if it\n" +
			"crashes, but not after `bulkhead daemon stop`. `daemon start` and\n" +
			"`daemon restart` keep working and go through the service.\n\n" +
			"The service does not inherit your shell's environment, so credentials\n" +
			"with valueEnv are unavailable to it; keep their values in the secret store.\n" +
			"Unlocking at login needs the Keychain (macOS) or a key file.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := openStore()
			if err != nil {
				return err
			}
			sv, err := newService(s)
			if err != nil {
				return err
			}
			for _, p := range []string{sv.Exe, sv.Home, sv.Path} {
				if err := validServicePath(p); err != nil {
					return err
				}
			}
			c, err := newClient()
			if err != nil {
				return err
			}
			// One daemon per home: hand over from a running one.
			if st, err := c.DaemonStatus(cmd.Context()); err == nil {
				fmt.Printf("stopping the running daemon (pid %d) so the service can take over\n", st.PID)
				if err := stopAndWait(cmd, c, st.PID); err != nil {
					return err
				}
			}
			where, err := installService(sv, serviceName(sv.Home))
			if err != nil {
				return err
			}
			if err := waitForDaemon(cmd, c); err != nil {
				return err
			}
			fmt.Printf("installed %s; the daemon now starts at login\n", where)
			if sv.HomeSet {
				fmt.Printf("for BULKHEAD_HOME=%s\n", sv.Home)
			}
			fmt.Println("note: credentials with valueEnv are unavailable to it; use the secret store")
			return nil
		},
	}
}

func daemonUninstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Stop starting the daemon at login (stops it too; sandboxes keep running)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := openStore()
			if err != nil {
				return err
			}
			where, err := uninstallService(serviceName(s.Root))
			if err != nil {
				return err
			}
			fmt.Printf("removed %s; start the daemon with bulkhead daemon start\n", where)
			return nil
		},
	}
}

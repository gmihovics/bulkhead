package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func launchdLabel(name string) string { return "dev." + strings.Replace(name, "-", ".", 1) + ".daemon" }

func launchdPath(name string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchdLabel(name)+".plist"), nil
}

func launchdDomain() string { return fmt.Sprintf("gui/%d", os.Getuid()) }

func launchctl(args ...string) error {
	out, err := exec.Command("launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installService(sv service, name string) (string, error) {
	path, err := launchdPath(name)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(sv.launchdPlist(launchdLabel(name))), 0o644); err != nil {
		return "", err
	}
	launchctl("bootout", launchdDomain()+"/"+launchdLabel(name)) // a previous install
	if err := launchctl("bootstrap", launchdDomain(), path); err != nil {
		return "", err
	}
	return path, nil
}

func uninstallService(name string) (string, error) {
	path, err := launchdPath(name)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "", errors.New("the daemon is not installed as a login service")
	}
	launchctl("bootout", launchdDomain()+"/"+launchdLabel(name))
	return path, os.Remove(path)
}

// serviceInstalled reports where the login service is defined, if it is.
func serviceInstalled(name string) (string, bool) {
	path, err := launchdPath(name)
	if err != nil {
		return "", false
	}
	_, err = os.Stat(path)
	return path, err == nil
}

// startService asks launchd to start the daemon now.
func startService(name string) error {
	return launchctl("kickstart", launchdDomain()+"/"+launchdLabel(name))
}

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func systemdPath(name string) (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "systemd", "user", name+".service"), nil
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", append([]string{"--user"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl --user %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installService(sv service, name string) (string, error) {
	path, err := systemdPath(name)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(sv.systemdUnit()), 0o644); err != nil {
		return "", err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return "", err
	}
	if err := systemctl("enable", "--now", name+".service"); err != nil {
		return "", err
	}
	return path, nil
}

func uninstallService(name string) (string, error) {
	path, err := systemdPath(name)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "", errors.New("the daemon is not installed as a login service")
	}
	systemctl("disable", "--now", name+".service")
	if err := os.Remove(path); err != nil {
		return "", err
	}
	return path, systemctl("daemon-reload")
}

func serviceInstalled(name string) (string, bool) {
	path, err := systemdPath(name)
	if err != nil {
		return "", false
	}
	_, err = os.Stat(path)
	return path, err == nil
}

func startService(name string) error { return systemctl("start", name+".service") }

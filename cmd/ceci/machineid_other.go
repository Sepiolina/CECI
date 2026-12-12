//go:build !windows

package main

import (
	"errors"
	"os"
	"strings"
)

// systemMachineID reads the systemd/D-Bus machine id.
func systemMachineID() (string, error) {
	for _, f := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) != "" {
			return string(b), nil
		}
	}
	return "", errors.New("no machine id in /etc/machine-id or /var/lib/dbus/machine-id; pass --machine-id")
}

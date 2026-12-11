//go:build !windows

package main

import (
	"context"
	"errors"
)

func runningAsService() bool { return false }

func runService(serveOpts) error { return errors.New("not a Windows service") }

func cmdService([]string) error {
	return errors.New("`ceci service` installs a Windows service. On Linux use install-service.sh " +
		"(systemd) from a cecipack release, deploy/install.sh, or pm2 with ecosystem.config.js")
}

func serviceDoctor(*doctor) {}

func runAgentService(string, func(ctx context.Context, ready func()) error) error {
	return errors.New("not a Windows service")
}

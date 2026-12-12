package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"ceci/internal/agent"
	"ceci/internal/app"
)

const agentUsage = `usage: ceci agent [--config agent.yaml] [--once]
       ceci agent --example > agent.yaml          write a commented settings file
       ceci agent --systemd [--config FILE]       print a systemd unit for it (Linux)
On Windows: ceci service install --agent --config agent.yaml`

// cmdAgent keeps this host's certificates from CECI up to date.
func cmdAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	cfgPath := fs.String("config", "agent.yaml", "agent settings")
	once := fs.Bool("once", false, "check once and exit (for cron or a test)")
	example := fs.Bool("example", false, "print a commented agent.yaml")
	systemd := fs.Bool("systemd", false, "print a systemd unit that runs the agent")
	level := fs.String("log-level", "info", "debug | info | warn | error")
	fs.Usage = func() { fmt.Fprintln(os.Stderr, agentUsage); fs.PrintDefaults() }
	if len(parseFlags(fs, args)) > 0 {
		return errors.New(agentUsage)
	}
	if *example {
		fmt.Print(agent.Example)
		return nil
	}
	abs, err := filepath.Abs(*cfgPath)
	if err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(abs)
	if err != nil {
		return err
	}
	if *systemd {
		exe, _ := os.Executable()
		fmt.Printf(systemdUnit, exe, abs, filepath.Dir(abs))
		return nil
	}
	a := agent.New(cfg, app.NewLogger(*level))
	a.Version = version
	if *once {
		return a.Once(context.Background())
	}
	if runningAsService() {
		return runAgentService(abs, a.Run)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return a.Run(ctx, nil)
}

const systemdUnit = `# Save as /etc/systemd/system/ceci-agent.service, then:
#   systemctl daemon-reload && systemctl enable --now ceci-agent
[Unit]
Description=CECI agent (keeps this host's certificates up to date)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%[1]s agent --config %[2]s
WorkingDirectory=%[3]s
Restart=always
RestartSec=5
# Runs as root so it can set file owners and run reload commands such as
# "systemctl reload nginx". Narrow this down if your setup allows.
NoNewPrivileges=true
ProtectSystem=full
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`

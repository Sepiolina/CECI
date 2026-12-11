//go:build windows

package main

import (
	"ceci/internal/agent"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"ceci/internal/config"
)

const serviceUsage = `usage: ceci service install|remove|start|stop|status [--name ceci]

  install  [--config FILE] [--env-file FILE] [--account NAME]
           register CECI as a Windows service that starts with the computer.
           Needs an administrator window. Running it again updates the service.
  remove   stop and unregister the service (your data folder is kept)
  start    start the service and wait until it is running
  stop     stop the service
  status   show whether it is installed and running

The service writes its log to ceci.log next to ceci.yaml.`

func runningAsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

func cmdService(args []string) error {
	fs := flag.NewFlagSet("service", flag.ExitOnError)
	name := fs.String("name", "ceci", "service name")
	cfgPath := fs.String("config", "", "config file (default: ceci.yaml next to ceci.exe)")
	envFile := fs.String("env-file", "", "settings file (default: .env next to the config, if present)")
	account := fs.String("account", "", `run as this account, e.g. "NT AUTHORITY\LocalService" (default: LocalSystem); it needs write access to the CECI folder`)
	agentMode := fs.Bool("agent", false, "install `ceci agent --config agent.yaml` instead of the server (default name ceci-agent)")
	pos := parseFlags(fs, args)
	if *agentMode && *name == "ceci" {
		*name = "ceci-agent"
	}
	if len(pos) != 1 {
		return errors.New(serviceUsage)
	}
	switch pos[0] {
	case "install":
		if *agentMode {
			return agentServiceInstall(*name, *cfgPath, *account)
		}
		return serviceInstall(*name, *cfgPath, *envFile, *account)
	case "remove", "uninstall":
		return serviceRemove(*name)
	case "start":
		return serviceStart(*name)
	case "stop":
		return serviceStop(*name)
	case "status":
		return serviceStatus(*name)
	}
	return errors.New(serviceUsage)
}

func connect() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, errors.New("Windows says no: this needs an administrator window " +
			"(right-click install-service.bat and choose \"Run as administrator\")")
	}
	return m, err
}

func openService(m *mgr.Mgr, name string) (*mgr.Service, error) {
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil, fmt.Errorf("the %q service is not installed (run `ceci service install` as administrator)", name)
	}
	return s, err
}

func serviceInstall(name, cfgPath, envFile, account string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return err
	}
	if cfgPath == "" {
		cfgPath = filepath.Join(filepath.Dir(exe), "ceci.yaml")
	}
	if cfgPath, err = filepath.Abs(cfgPath); err != nil {
		return err
	}
	if _, err := os.Stat(cfgPath); err != nil {
		return fmt.Errorf("settings file not found: %s", cfgPath)
	}
	if envFile == "" {
		if p := filepath.Join(filepath.Dir(cfgPath), ".env"); fileExists(p) {
			envFile = p
		}
	} else if envFile, err = filepath.Abs(envFile); err != nil {
		return err
	}
	// Check the settings the way the service will read them.
	if err := withDir(filepath.Dir(cfgPath), func() error {
		if envFile != "" {
			if err := loadEnvFile(envFile); err != nil {
				return err
			}
		}
		_, _, err := config.Load(cfgPath)
		return err
	}); err != nil {
		return err
	}

	args := []string{"serve", "--config", cfgPath}
	if envFile != "" {
		args = append(args, "--env-file", envFile)
	}
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	c := mgr.Config{
		DisplayName:      "CECI",
		Description:      "CECI: configs, key-value data and certificates for your apps. Folder: " + filepath.Dir(cfgPath),
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ServiceStartName: account,
	}
	s, err := m.OpenService(name)
	if err == nil {
		// Installed already: point it at this ceci.exe and these settings.
		defer s.Close()
		old, err := s.Config()
		if err != nil {
			return err
		}
		old.BinaryPathName = commandLine(exe, args)
		old.DisplayName, old.Description, old.StartType, old.DelayedAutoStart = c.DisplayName, c.Description, c.StartType, c.DelayedAutoStart
		if account != "" {
			old.ServiceStartName = account
		}
		if err := s.UpdateConfig(old); err != nil {
			return err
		}
		fmt.Printf("updated the %q service: %s\n", name, old.BinaryPathName)
	} else {
		if s, err = m.CreateService(name, exe, c, args...); err != nil {
			return fmt.Errorf("create service: %w", err)
		}
		defer s.Close()
		fmt.Printf("installed the %q service (starts with the computer)\n", name)
	}
	// Restart after a crash, like pm2 and systemd do.
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 24*60*60); err != nil {
		fmt.Println("note: could not set restart-on-failure:", err)
	}
	return nil
}

func serviceRemove(name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openService(m, name)
	if err != nil {
		return err
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if err := stopAndWait(s); err != nil {
			return err
		}
	}
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Printf("removed the %q service (the data folder was not touched)\n", name)
	return nil
}

func serviceStart(name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openService(m, name)
	if err != nil {
		return err
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State == svc.Running {
		fmt.Println("CECI is already running")
		return nil
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		switch st.State {
		case svc.Running:
			fmt.Println("CECI is running")
			return nil
		case svc.Stopped:
			return fmt.Errorf("CECI stopped right after starting; see ceci.log next to ceci.yaml (exit code %d)", st.ServiceSpecificExitCode)
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("CECI did not report running within 60 seconds; see ceci.log next to ceci.yaml")
}

func serviceStop(name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openService(m, name)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := stopAndWait(s); err != nil {
		return err
	}
	fmt.Println("CECI stopped")
	return nil
}

func stopAndWait(s *mgr.Service) error {
	st, err := s.Control(svc.Stop)
	if err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("stop: %w", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for st.State != svc.Stopped {
		if time.Now().After(deadline) {
			return errors.New("CECI did not stop within 30 seconds")
		}
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

// openReadOnly opens a service just to look at it, which needs no administrator rights.
func openReadOnly(name string) (*mgr.Service, func(), error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, nil, err
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		windows.CloseServiceHandle(h)
		return nil, nil, err
	}
	sh, err := windows.OpenService(h, n, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		windows.CloseServiceHandle(h)
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, nil, fmt.Errorf("the %q service is not installed (run `ceci service install` as administrator)", name)
		}
		return nil, nil, err
	}
	return &mgr.Service{Name: name, Handle: sh}, func() { windows.CloseServiceHandle(sh); windows.CloseServiceHandle(h) }, nil
}

var stateNames = map[svc.State]string{svc.Stopped: "stopped", svc.StartPending: "starting", svc.StopPending: "stopping",
	svc.Running: "running", svc.ContinuePending: "resuming", svc.PausePending: "pausing", svc.Paused: "paused"}

func serviceStatus(name string) error {
	s, closeFn, err := openReadOnly(name)
	if err != nil {
		return err
	}
	defer closeFn()
	st, err := s.Query()
	if err != nil {
		return err
	}
	c, _ := s.Config()
	fmt.Printf("service:  %s\nstate:    %s\ncommand:  %s\naccount:  %s\n", name, stateNames[st.State], c.BinaryPathName, orDefault(c.ServiceStartName, "LocalSystem"))
	return nil
}

// serviceDoctor adds the Windows service's state to `ceci doctor`.
func serviceDoctor(d *doctor) {
	s, closeFn, err := openReadOnly("ceci")
	if err != nil {
		d.info("Windows service", "not installed (install-service.bat starts CECI with the computer)")
		return
	}
	defer closeFn()
	st, err := s.Query()
	if err != nil {
		d.warn("Windows service", err.Error(), "")
		return
	}
	if st.State == svc.Running {
		d.ok("Windows service", "installed and running")
		return
	}
	d.warn("Windows service", "installed but "+stateNames[st.State], "run `ceci service start` in an administrator window, or restart the computer; ceci.log says why it stopped")
}

// ---- running as a service ----

type winService struct {
	o serveOpts
	// run replaces `ceci serve` (used by `ceci agent`).
	run func(ctx context.Context, ready func()) error
}

func (w *winService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending, WaitHint: 30000}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := w.o
	running := make(chan struct{})
	o.ready = func() { close(running) }
	done := make(chan error, 1)
	go func() {
		if w.run != nil {
			done <- w.run(ctx, o.ready)
			return
		}
		done <- serve(ctx, o)
	}()

	fail := func(err error) (bool, uint32) {
		fmt.Fprintln(os.Stderr, "error:", err)
		return true, 1
	}
	select {
	case <-running:
		status <- svc.Status{State: svc.Running, Accepts: accepts}
	case err := <-done:
		if err == nil {
			err = errors.New("stopped before it was ready")
		}
		return fail(err)
	}
	for {
		select {
		case err := <-done:
			if err != nil {
				return fail(err)
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 15000}
				cancel()
				if err := <-done; err != nil {
					return fail(err)
				}
				return false, 0
			}
		}
	}
}

// runService is `ceci serve` when Windows started it as a service: work in
// the settings folder (data_dir is relative to it) and log to ceci.log there.
func runService(o serveOpts) error {
	o.service = true
	if o.cfgPath != "" {
		abs, err := filepath.Abs(o.cfgPath)
		if err != nil {
			return err
		}
		o.cfgPath = abs
		if err := os.Chdir(filepath.Dir(abs)); err != nil {
			return err
		}
	} else if exe, err := os.Executable(); err == nil {
		_ = os.Chdir(filepath.Dir(exe))
	}
	logPath := "ceci.log"
	if st, err := os.Stat(logPath); err == nil && st.Size() > 10<<20 {
		_ = os.Rename(logPath, logPath+".old")
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		os.Stdout, os.Stderr = f, f
		_ = windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, windows.Handle(f.Fd()))
		_ = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd()))
	}
	return svc.Run("ceci", &winService{o: o})
}

// ---- helpers ----

func commandLine(exe string, args []string) string {
	parts := []string{syscall.EscapeArg(exe)}
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

func withDir(dir string, f func() error) error {
	old, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := os.Chdir(dir); err != nil {
		return err
	}
	defer os.Chdir(old)
	return f()
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// agentServiceInstall installs `ceci agent --config FILE` as a service.
func agentServiceInstall(name, cfgPath, account string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return err
	}
	if cfgPath == "" {
		cfgPath = filepath.Join(filepath.Dir(exe), "agent.yaml")
	}
	if cfgPath, err = filepath.Abs(cfgPath); err != nil {
		return err
	}
	if _, err := agent.LoadConfig(cfgPath); err != nil {
		return err
	}
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	args := []string{"agent", "--config", cfgPath}
	c := mgr.Config{DisplayName: "CECI agent", Description: "Keeps this computer's certificates from CECI up to date. Settings: " + cfgPath,
		StartType: mgr.StartAutomatic, DelayedAutoStart: true, ServiceStartName: account}
	s, err := m.OpenService(name)
	if err == nil {
		defer s.Close()
		old, err := s.Config()
		if err != nil {
			return err
		}
		old.BinaryPathName, old.DisplayName, old.Description = commandLine(exe, args), c.DisplayName, c.Description
		if err := s.UpdateConfig(old); err != nil {
			return err
		}
		fmt.Printf("updated the %q service: %s\n", name, old.BinaryPathName)
	} else {
		if s, err = m.CreateService(name, exe, c, args...); err != nil {
			return fmt.Errorf("create service: %w", err)
		}
		defer s.Close()
		fmt.Printf("installed the %q service (starts with the computer); start it with: ceci service start --name %s\n", name, name)
	}
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 24*60*60)
	return nil
}

// runAgentService is `ceci agent` started by Windows: log to ceci-agent.log
// next to the settings and report to the service manager.
func runAgentService(cfgPath string, run func(ctx context.Context, ready func()) error) error {
	if abs, err := filepath.Abs(cfgPath); err == nil {
		_ = os.Chdir(filepath.Dir(abs))
	}
	logPath := "ceci-agent.log"
	if st, err := os.Stat(logPath); err == nil && st.Size() > 10<<20 {
		_ = os.Rename(logPath, logPath+".old")
	}
	if f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		os.Stdout, os.Stderr = f, f
		_ = windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, windows.Handle(f.Fd()))
		_ = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd()))
	}
	return svc.Run("ceci-agent", &winService{run: run})
}

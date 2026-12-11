package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"ceci/internal/config"
)

// cmdHealth asks the running CECI on this machine whether it is ready. It
// exits 0 when /readyz answers 200, else 1. It is the Docker HEALTHCHECK:
// the image has no shell or curl.
func cmdHealth(args []string) error {
	fs := flag.NewFlagSet("health", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	timeout := fs.Duration("timeout", 3*time.Second, "how long to wait")
	parseFlags(fs, args)
	cfg, _, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", cfg.Listen, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "http"
	if cfg.TLS.Internal || cfg.TLS.CertFile != "" {
		scheme = "https"
	}
	// Only this machine is asked, so the certificate name is not checked.
	hc := &http.Client{Timeout: *timeout, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}} //nolint:gosec
	resp, err := hc.Get(scheme + "://" + net.JoinHostPort(host, port) + "/readyz")
	if err != nil {
		fmt.Fprintln(os.Stderr, "not ready:", err)
		return exitCode(1)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		fmt.Fprintln(os.Stderr, "not ready:", resp.Status)
		return exitCode(1)
	}
	fmt.Println("ready")
	return nil
}

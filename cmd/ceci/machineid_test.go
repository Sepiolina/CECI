package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ceci/internal/agent"
)

func TestMachineHash(t *testing.T) {
	a, err := machineHash("  4C4C4544-0042-3510-8051-B4C04F4E3332 ")
	if err != nil || len(a) != 64 {
		t.Fatal(a, err)
	}
	b, _ := machineHash("4c4c4544-0042-3510-8051-b4c04f4e3332")
	if a != b {
		t.Fatal("the machine id must be case- and space-insensitive")
	}
	if strings.Contains(a, "4c4c4544") {
		t.Fatal("the raw id leaks")
	}
	if c, _ := machineHash("another-machine-id"); c == a {
		t.Fatal("different ids, same hash")
	}
	if _, err := machineHash("short"); err == nil {
		t.Fatal("a too short id")
	}
}

func TestWriteAgentConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "agent.yaml")
	id := filepath.Join(dir, "tls dir")
	wrote, err := writeAgentConfig(path, "https://ceci.internal:8443", id)
	if err != nil || !wrote {
		t.Fatal(wrote, err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "identity: "+yamlQuote(id)) || yamlQuote(`C:\ProgramData\CECI`) != `"C:\\ProgramData\\CECI"` {
		t.Fatalf("agent.yaml:\n%s", b)
	}
	cfg, err := agent.LoadConfig(path)
	if err != nil || cfg.Identity != id || cfg.Server != "https://ceci.internal:8443" {
		t.Fatalf("the agent cannot load it: %+v %v", cfg, err)
	}
	os.WriteFile(path, []byte("mine"), 0o644)
	if wrote, err := writeAgentConfig(path, "x", "y"); err != nil || wrote {
		t.Fatal("an existing agent.yaml was replaced")
	}
	if b, _ := os.ReadFile(path); string(b) != "mine" {
		t.Fatal("changed")
	}
}

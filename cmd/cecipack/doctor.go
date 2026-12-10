package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"ceci/internal/pack"
)

var warnMark = lipgloss.NewStyle().Foreground(lipgloss.Color("214")).Render("!")

// cmdDoctor checks that this computer can make releases.
func cmdDoctor() error {
	fmt.Print(logo())
	fmt.Println()
	root, err := pack.FindRoot(".")
	if !environmentCheck(root, err, true) {
		return errors.New("fix the items marked ✗ above, then run `cecipack doctor` again")
	}
	fmt.Println(lipgloss.NewStyle().Foreground(okColor).Bold(true).Render("Ready to make releases.") + " Run " + bold.Render("cecipack") + " to start.")
	return nil
}

// environmentCheck prints what a build needs. full adds the details that
// `cecipack doctor` shows; the wizard only shows the essentials.
func environmentCheck(root string, rootErr error, full bool) bool {
	ok := true
	line := func(mark, text, hint string) {
		if mark == errMark {
			ok = false
		}
		if hint != "" {
			hint = "  " + faint.Render(hint)
		}
		fmt.Println("  " + mark + " " + text + hint)
	}
	fmt.Println(bold.Render("Checking this computer"))
	if rootErr != nil {
		line(errMark, "CECI source folder", "run cecipack inside the CECI folder (the one with go.mod)")
		fmt.Println()
		return false
	}
	line(okMark, "CECI source folder", sel(full, root, ""))

	if _, err := lookPath("go"); err != nil {
		line(errMark, "Go is installed", "get it from https://go.dev/dl")
	} else {
		v := ""
		if full {
			v = goVersion()
		}
		line(okMark, "Go is installed", v)
	}

	npm := "npm"
	if runtime.GOOS == "windows" {
		npm = "npm.cmd"
	}
	_, npmErr := lookPath(npm)
	dist := filepath.Join(root, "internal", "webui", "dist", "index.html")
	if _, err := os.Stat(dist); err == nil {
		line(okMark, "Web app is built", "")
	} else if npmErr == nil {
		line(okMark, "Node.js is installed (the web app is built on the first release)", "")
	} else {
		line(errMark, "Node.js is installed (to build the web app)", "get it from https://nodejs.org, or run `make web` once")
	}
	if !full {
		fmt.Println()
		return ok
	}

	if _, err := lookPath("git"); err != nil {
		line(warnMark, "git is not installed", "optional: releases are then named \"dev\" instead of a version")
	} else {
		line(okMark, "git is installed", "release version: "+gitVersion(root))
	}
	rel := filepath.Join(root, "release")
	if err := os.MkdirAll(rel, 0o755); err != nil {
		line(errMark, "Can write "+rel, err.Error())
	} else if f, err := os.CreateTemp(rel, ".check-*"); err != nil {
		line(errMark, "Can write "+rel, err.Error())
	} else {
		f.Close()
		os.Remove(f.Name())
		line(okMark, "Can write the release folder", rel)
	}
	if info, err := pack.ReadInfo(filepath.Join(rel, "CECI.zip")); err == nil {
		made := info.Made
		if t, err := time.Parse(time.RFC3339, made); err == nil {
			made = t.Local().Format("2006-01-02 15:04")
		}
		line(okMark, "Last release", fmt.Sprintf("%s/%s, %s, made %s", info.OS, info.Arch, runnerName(info.Runner), made))
	}
	line(okMark, "Can build for every target", "CECI needs no C compiler, so this computer can make Windows, Linux and macOS releases")
	fmt.Println()
	return ok
}

func goVersion() string {
	out, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func sel(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

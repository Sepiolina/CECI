// Command cecipack builds a ready-to-run CECI release (release/CECI.zip
// or CECI.tar.gz) for Windows, Linux or macOS, and tests it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ceci/internal/pack"
)

var version = "dev"

var lookPath = exec.LookPath

func usage() {
	fmt.Print(logo())
	fmt.Println(title.Render("cecipack") + faint.Render("  makes a ready-to-run CECI you can copy to any computer"))
	fmt.Println()
	fmt.Println(kv([][2]string{
		{"cecipack gui", "click through it in your browser (easiest)"},
		{"cecipack", "the same in the terminal"},
		{"cecipack build [flags]", "without questions (for scripts and CI)"},
		{"cecipack test FILE", "check a release; starts it if it was made for this computer"},
		{"cecipack doctor", "check that this computer can make releases"},
		{"cecipack version", "show the version"},
	}))
	fmt.Println()
	fmt.Println(faint.Render("Run `cecipack build -h` for every build flag."))
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	args := os.Args[1:]
	cmd := ""
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "", "cli":
		if !isTTY() {
			usage()
			err = errors.New("the questions need a terminal; use `cecipack build` with flags instead")
			break
		}
		err = wizard(ctx)
	case "gui":
		err = cmdGUI(ctx, args)
	case "start": // what build.bat and build.sh run
		if hasDesktop() {
			err = cmdGUI(ctx, args)
		} else {
			err = wizard(ctx)
		}
	case "build":
		err = cmdBuild(ctx, args)
	case "test":
		err = cmdTest(ctx, args)
	case "doctor", "check":
		err = cmdDoctor()
	case "version", "--version":
		fmt.Println("cecipack", version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if errors.Is(err, errQuit) {
		fmt.Println(faint.Render("Stopped. Nothing was built."))
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, errMark+" "+err.Error())
		os.Exit(1)
	}
}

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	*l = append(*l, splitList(v)...)
	return nil
}

func cmdBuild(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	from := fs.String("from", "", "start from saved answers (release/cecipack.yaml)")
	o := pack.Defaults()
	target := fs.String("target", "", "os/arch, e.g. windows/amd64, linux/arm64 (default: this computer)")
	runner := fs.String("runner", "", "script | pm2 | systemd (Linux) | service (Windows)")
	host := fs.String("host", "", "127.0.0.1 (this computer only) or 0.0.0.0 (others too)")
	addr := fs.String("address", "", "name or IP others use to reach CECI")
	port := fs.Int("port", 0, "web app port (default 8080)")
	mport := fs.Int("mtls-port", -1, "port for apps with certificates; 0 turns it off (default 8443)")
	https := fs.Bool("https", false, "serve the web app over HTTPS")
	prefilled := fs.Bool("prefilled", false, "create keys, admin, projects and apps now (the archive holds the keys)")
	admin := fs.String("admin", "", "admin user name (pre-filled)")
	var projects, apps, others, without listFlag
	fs.Var(&others, "also", "another name or IP people use to reach CECI, repeatable or comma separated")
	fs.Var(&without, "without", "optional feature to turn off, repeatable or comma separated: "+strings.Join(pack.FeatureNames(), ", "))
	fs.Var(&projects, "project", "project to create, repeatable or comma separated (pre-filled)")
	fs.Var(&apps, "app", "app to connect as name:project:env, repeatable (pre-filled)")
	out := fs.String("out", "", "file to write, .zip or .tar.gz (default release/CECI.tar.gz for Linux, release/CECI.zip otherwise)")
	binary := fs.String("binary", "", "use this ceci binary instead of compiling")
	test := fs.Bool("test", false, "test the release after building")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "cecipack build: build a release without questions.\n\nThe admin password for --prefilled comes from CECIPACK_PASSWORD (generated when unset).\n\nFlags:")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if *from != "" {
		var err error
		if o, err = pack.LoadAnswers(*from); err != nil {
			return err
		}
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *target != "" {
		o.OS, o.Arch, _ = strings.Cut(*target, "/")
	}
	if *runner != "" {
		o.Runner = *runner
	}
	if *host != "" {
		o.Host = *host
	}
	if *addr != "" {
		o.PublicHost = *addr
	}
	if *port != 0 {
		o.Port = *port
	}
	if *mport >= 0 {
		o.MTLSPort = *mport
	}
	if set["https"] {
		o.HTTPS = *https
	}
	if set["prefilled"] {
		o.Seed = *prefilled
	}
	if *admin != "" {
		o.Admin = *admin
	}
	if set["also"] {
		o.OtherHosts = others
	}
	if set["without"] {
		o.FeaturesOff = without
	}
	if len(projects) > 0 {
		o.Projects = projects
	}
	if len(apps) > 0 {
		o.Apps = nil
		for _, a := range apps {
			parts := strings.Split(a, ":")
			for len(parts) < 3 {
				parts = append(parts, "")
			}
			o.Apps = append(o.Apps, pack.App{Name: parts[0], Project: parts[1], Env: parts[2]})
		}
	}
	if *binary != "" {
		o.Binary = *binary
	}
	root, rootErr := pack.FindRoot(".")
	if *out != "" {
		o.Out = *out
	} else if *from == "" && rootErr == nil {
		o.Out = filepath.Join(root, "release", pack.ArchiveName(o.OS))
	}
	if o.Binary == "" && rootErr != nil {
		return rootErr
	}
	o.Password = os.Getenv("CECIPACK_PASSWORD")
	o.Version = gitVersion(root)
	if err := o.Validate(); err != nil {
		return err
	}
	fmt.Println(bold.Render("Building CECI for " + targetName(&o)))
	res, err := runBuild(func(p pack.Progress) (*pack.Result, error) {
		return (&pack.Builder{Root: root}).Build(ctx, o, p)
	})
	if err != nil {
		return err
	}
	printResult(res)
	if *test {
		if err := runTest(ctx, res.Archive, res.SecretsFile); err != nil {
			return err
		}
	}
	printNextSteps(&o, res)
	return nil
}

func cmdTest(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	secrets := fs.String("secrets", "", "secrets file of a pre-filled release (default: CECI-secrets.txt next to the release, when it exists)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "cecipack test [--secrets FILE] RELEASE (default: the newest in release/)\n\nChecks a release. If it was made for this computer it is started on free ports and used like a person would.")
		fs.PrintDefaults()
	}
	// Allow the file before or after the flags.
	var file string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		file, args = args[0], args[1:]
	}
	fs.Parse(args)
	if file == "" {
		file = fs.Arg(0)
	}
	if file == "" {
		file = lastRelease("release")
	}
	if *secrets == "" {
		guess := pack.ArchiveStem(file) + "-secrets.txt"
		if _, err := os.Stat(guess); err == nil {
			*secrets = guess
		}
	}
	return runTest(ctx, file, *secrets)
}

// lastRelease is the newest release in dir under a usual name.
func lastRelease(dir string) string {
	best := filepath.Join(dir, pack.ArchiveName(runtime.GOOS))
	var newest time.Time
	for _, goos := range []string{"linux", "windows"} {
		p := filepath.Join(dir, pack.ArchiveName(goos))
		if st, err := os.Stat(p); err == nil && st.ModTime().After(newest) {
			best, newest = p, st.ModTime()
		}
	}
	return best
}

// gitVersion describes the source checkout, e.g. "v0.3.0-4-gabc123".
func gitVersion(root string) string {
	if root == "" {
		return "dev"
	}
	out, err := exec.Command("git", "-C", root, "describe", "--tags", "--always", "--dirty").Output()
	if err != nil {
		return "dev"
	}
	return strings.TrimSpace(string(out))
}

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"

	"ceci/internal/config"
	"ceci/internal/pack"
)

var errQuit = errors.New("quit")

func form(groups ...*huh.Group) *huh.Form {
	return huh.NewForm(groups...).WithTheme(huh.ThemeCharm()).WithAccessible(os.Getenv("ACCESSIBLE") != "")
}

func run(f *huh.Form) error {
	if err := f.Run(); err != nil {
		if errors.Is(err, huh.ErrUserAborted) {
			return errQuit
		}
		return err
	}
	return nil
}

// wizard asks the questions, builds and tests the release.
func wizard(ctx context.Context) error {
	fmt.Print(logo())
	fmt.Println(title.Render("cecipack") + faint.Render("  makes a ready-to-run CECI you can copy to any computer"))
	fmt.Println()

	root, rootErr := pack.FindRoot(".")
	o := pack.Defaults()
	answers := filepath.Join("release", "cecipack.yaml")
	if rootErr == nil {
		answers = filepath.Join(root, "release", "cecipack.yaml")
	}
	if !environmentCheck(root, rootErr, false) {
		return errors.New("fix the items marked ✗ above, then run cecipack again")
	}

	reuse := false
	if prev, err := pack.LoadAnswers(answers); err == nil && prev.Validate() == nil {
		desc := fmt.Sprintf("%s · %s · %s", targetName(&prev), runnerName(prev.Runner), prev.URL())
		if err := run(form(huh.NewGroup(huh.NewConfirm().Title("Use your answers from last time?").Description(desc).
			Affirmative("Yes, same again").Negative("No, start over").Value(&reuse)))); err != nil {
			return err
		}
		if reuse {
			o = prev
		}
	}
	easy := false
	if !reuse {
		var err error
		if easy, err = askEasy(&o); err != nil {
			return err
		}
	}
	if !reuse && !easy {
		for _, ask := range []func(*pack.Options) error{askTarget, suggest, askRunner, askNetwork, askFeatures, askSecrets} {
			if err := ask(&o); err != nil {
				return err
			}
		}
	}

	for {
		o.PublicHost = strings.TrimSpace(o.PublicHost)
		if o.Out == "" {
			o.Out = filepath.Join(root, "release", pack.ArchiveName(o.OS))
		}
		if err := o.Validate(); err != nil {
			fmt.Println(errMark + " " + err.Error())
			if err := askChange(&o); err != nil {
				return err
			}
			continue
		}
		fmt.Println(box.Render(title.Render("Ready to build") + "\n\n" + summary(&o)))
		action := "build"
		if err := run(form(huh.NewGroup(huh.NewSelect[string]().Title("What now?").Options(
			huh.NewOption("Build it", "build"),
			huh.NewOption("Change something", "change"),
			huh.NewOption("Quit", "quit"),
		).Value(&action)))); err != nil {
			return err
		}
		if action == "quit" {
			return errQuit
		}
		if action == "build" {
			break
		}
		if err := askChange(&o); err != nil {
			return err
		}
	}

	o.Version = gitVersion(root)
	if o.Seed && o.Password == "" {
		fmt.Println(faint.Render("  A strong admin password will be generated."))
	}
	fmt.Println()
	fmt.Println(bold.Render("Building"))
	res, err := runBuild(func(p pack.Progress) (*pack.Result, error) {
		return (&pack.Builder{Root: root}).Build(ctx, o, p)
	})
	if err != nil {
		return err
	}
	printResult(res)

	test := true
	if err := run(form(huh.NewGroup(huh.NewConfirm().Title("Test the release now?").
		Description(testDescription(&o)).Affirmative("Yes, test it").Negative("Skip").Value(&test)))); err != nil {
		return err
	}
	if test {
		if err := runTest(ctx, res.Archive, res.SecretsFile); err != nil {
			return err
		}
	}
	printNextSteps(&o, res)
	return nil
}

func askTarget(o *pack.Options) error {
	cur := o.OS + "/" + o.Arch
	var opts []huh.Option[string]
	for _, t := range pack.Targets {
		label := t.Label
		if t.OS == runtime.GOOS && t.Arch == runtime.GOARCH {
			label += "  ← this computer"
		}
		opts = append(opts, huh.NewOption(label, t.OS+"/"+t.Arch))
	}
	if err := run(form(huh.NewGroup(huh.NewSelect[string]().Title("Where will CECI run?").
		Description("Pick the computer you will copy the release to.").Options(opts...).Value(&cur)))); err != nil {
		return err
	}
	was := o.OS
	o.OS, o.Arch, _ = strings.Cut(cur, "/")
	if base := filepath.Base(o.Out); o.OS != was && o.Out != "" && base == pack.ArchiveName(was) {
		o.Out = filepath.Join(filepath.Dir(o.Out), pack.ArchiveName(o.OS)) // the usual name follows the target
	}
	if (o.Runner == pack.RunSystemd && o.OS != "linux") || (o.Runner == pack.RunWinService && o.OS != "windows") {
		o.Runner = pack.RunScript
	}
	return nil
}

// suggest picks starting answers for a release that is made for another kind
// of computer: that is a server.
func suggest(o *pack.Options) error {
	if o.OS != runtime.GOOS {
		o.SuggestServer()
	}
	return nil
}

// askEasy asks where CECI will live and, for another computer, its address.
// Everything else gets a good answer. It reports false when the person wants
// to choose everything.
func askEasy(o *pack.Options) (bool, error) {
	place := pack.PlaceLinux
	if err := run(form(huh.NewGroup(huh.NewSelect[string]().Title("Where will CECI live?").
		Description("Move with the arrow keys, then press Enter. Not sure? Just press Enter.").Options(
		huh.NewOption("On a Linux server", pack.PlaceLinux),
		huh.NewOption("On this computer", pack.PlaceHere),
		huh.NewOption("On another Windows computer", pack.PlaceWindows),
		huh.NewOption("Let me choose everything", "all"),
	).Value(&place)))); err != nil {
		return false, err
	}
	if place == "all" {
		return false, nil
	}
	*o = pack.Easy(place)
	if place == pack.PlaceHere {
		return true, nil
	}
	return true, run(form(huh.NewGroup(huh.NewInput().Title("What is that computer's address?").
		Description("What you will type in the browser to open CECI. A name works too.").
		Placeholder("192.168.1.20").Value(&o.PublicHost).Validate(validAddress))))
}

func askRunner(o *pack.Options) error {
	start := "Open a terminal and run ./start.sh"
	if o.OS == "windows" {
		start = "Double-click start.bat"
	}
	opts := []huh.Option[string]{huh.NewOption("Start script: "+start+" (easiest)", pack.RunScript)}
	switch o.OS {
	case "linux":
		opts = append(opts, huh.NewOption("systemd service: starts with the computer (best for servers)", pack.RunSystemd))
	case "windows":
		opts = append(opts, huh.NewOption("Windows service: runs in the background, starts with the computer", pack.RunWinService))
	}
	opts = append(opts, huh.NewOption("pm2: if you already run Node.js apps with pm2", pack.RunPM2))
	return run(form(huh.NewGroup(huh.NewSelect[string]().Title("How should CECI keep running?").Options(opts...).Value(&o.Runner))))
}

func askNetwork(o *pack.Options) error {
	who := "local"
	if o.Host == "0.0.0.0" {
		who = "network"
	}
	if err := run(form(huh.NewGroup(huh.NewSelect[string]().Title("Who will open CECI?").Options(
		huh.NewOption("Only that computer itself (safest)", "local"),
		huh.NewOption("Other computers too (your network or the internet)", "network"),
	).Value(&who)))); err != nil {
		return err
	}
	port := strconv.Itoa(o.Port)
	if who == "local" {
		o.Host, o.PublicHost, o.HTTPS = "127.0.0.1", "localhost", false
		o.OtherHosts = nil
	} else {
		if o.Host != "0.0.0.0" {
			o.HTTPS = true // suggested default when others connect
		}
		o.Host = "0.0.0.0"
		if err := askAddress(o); err != nil {
			return err
		}
	}
	mtls := o.MTLSPort != 0
	mport := strconv.Itoa(max(o.MTLSPort, 8443))
	fields := []huh.Field{
		huh.NewInput().Title("Port for the web app").Description("8080 is fine unless something else uses it.").
			Value(&port).Validate(validPort),
	}
	if who == "network" {
		fields = append(fields, huh.NewConfirm().Title("Use HTTPS?").
			Description("Recommended when others connect. Browsers warn once until they trust CECI's own certificate.").
			Affirmative("Yes").Negative("No").Value(&o.HTTPS))
	}
	fields = append(fields, huh.NewConfirm().Title("Let apps connect with certificates (mTLS)?").
		Description("A second port where your apps sign in with a certificate instead of a token.").
		Affirmative("Yes").Negative("No").Value(&mtls))
	if err := run(form(huh.NewGroup(fields...))); err != nil {
		return err
	}
	o.Port, _ = strconv.Atoi(port)
	o.MTLSPort = 0
	if mtls {
		if err := run(form(huh.NewGroup(huh.NewInput().Title("Port for apps (mTLS)").Value(&mport).Validate(func(s string) error {
			if err := validPort(s); err != nil {
				return err
			}
			if s == strconv.Itoa(o.Port) {
				return errors.New("must differ from the web app port")
			}
			return nil
		})))); err != nil {
			return err
		}
		o.MTLSPort, _ = strconv.Atoi(mport)
	}
	return nil
}

func askAddress(o *pack.Options) error {
	here := o.OS == runtime.GOOS
	var opts []huh.Option[string]
	if here {
		for _, a := range localAddresses() {
			opts = append(opts, huh.NewOption(a+"  (this computer)", a))
		}
	}
	opts = append(opts, huh.NewOption("Type a name or IP address…", ""))
	choice := o.PublicHost
	if choice == "localhost" {
		choice = ""
		if len(opts) > 1 {
			choice = opts[0].Value
		}
	}
	desc := "How other computers reach it. It goes into links and into CECI's certificate."
	if !here {
		desc += " Use the address of the computer CECI will run on."
	}
	if err := run(form(huh.NewGroup(huh.NewSelect[string]().Title("Address of the CECI computer").Description(desc).
		Value(&choice).Options(opts...)))); err != nil {
		return err
	}
	if choice == "" {
		typed := o.PublicHost
		if typed == "localhost" {
			typed = ""
		}
		if err := run(form(huh.NewGroup(huh.NewInput().Title("Name or IP address").Placeholder("e.g. 192.168.1.20 or ceci.example.com").
			Value(&typed).Validate(validAddress)))); err != nil {
			return err
		}
		choice = strings.TrimSpace(typed)
	}
	o.PublicHost = choice
	others := strings.Join(o.OtherHosts, ", ")
	if err := run(form(huh.NewGroup(huh.NewInput().Title("Other names or addresses people use for it (optional)").
		Description("Separated by commas. Example: ceci.internal, 192.168.1.20\nThey go into CECI's certificate too. Passkeys work only at a name, not at an IP address.").
		Value(&others).Validate(func(s string) error {
		for _, h := range splitList(s) {
			if strings.ContainsAny(h, " /") || strings.Contains(h, ":") && net.ParseIP(h) == nil {
				return fmt.Errorf("%q: a name or IP address, without http:// or a port", h)
			}
		}
		return nil
	})))); err != nil {
		return err
	}
	o.OtherHosts = splitList(others)
	return nil
}

// askFeatures lets people leave out optional features. The answers become
// `features` in ceci.yaml.
func askFeatures(o *pack.Options) error {
	var on []string
	var opts []huh.Option[string]
	for _, f := range pack.FeatureNames() {
		opts = append(opts, huh.NewOption(config.Features[f], f))
		if !slices.Contains(o.FeaturesOff, f) {
			on = append(on, f)
		}
	}
	if err := run(form(huh.NewGroup(huh.NewMultiSelect[string]().Title("Which optional features do you want?").
		Description("Space or X changes one, Enter continues. Keep them all if you are not sure:\nyou can turn them off later in Settings → Features. One you leave out here\nis off until you change ceci.yaml.").
		Options(opts...).Value(&on)))); err != nil {
		return err
	}
	o.FeaturesOff = nil
	for _, f := range pack.FeatureNames() {
		if !slices.Contains(on, f) {
			o.FeaturesOff = append(o.FeaturesOff, f)
		}
	}
	return nil
}

func askSecrets(o *pack.Options) error {
	mode := "first"
	if o.Seed {
		mode = "prefilled"
	}
	if err := run(form(huh.NewGroup(huh.NewSelect[string]().Title("Keys and passwords").Options(
		huh.NewOption("Create them on the first start (recommended: the file holds no secrets)", "first"),
		huh.NewOption("Create them now (plug and play: the file holds the keys)", "prefilled"),
	).Value(&mode)))); err != nil {
		return err
	}
	o.Seed = mode == "prefilled"
	if !o.Seed {
		o.Projects, o.Apps, o.Password = nil, nil, ""
		return nil
	}
	fmt.Println(warnBox.Render(lipgloss.NewStyle().Foreground(warnCol).Bold(true).Render("Heads up") + "\n" +
		"This release will contain CECI's master key: anyone who has it can read everything.\n" +
		"Send it only to the computer it is for. The password goes in a separate file.\n" +
		"Never unpack it over a CECI you already use: it would replace your data."))
	projects := strings.Join(o.Projects, ", ")
	if err := run(form(huh.NewGroup(
		huh.NewInput().Title("Admin user name").Value(&o.Admin).Validate(func(s string) error {
			if s == "" {
				return errors.New("required")
			}
			return nil
		}),
		huh.NewInput().Title("Admin password").Description("Leave empty and a strong one is made for you.").
			EchoMode(huh.EchoModePassword).Value(&o.Password).Validate(func(s string) error {
			if s != "" && len(s) < 10 {
				return errors.New("at least 10 characters")
			}
			return nil
		}),
		huh.NewInput().Title("Projects to create (optional)").Description("Short names, separated by commas. Example: shop, blog").
			Value(&projects).Validate(func(s string) error {
			for _, p := range splitList(s) {
				if !validName(p) {
					return fmt.Errorf("%q: lowercase letters, digits and dashes", p)
				}
			}
			return nil
		}),
	))); err != nil {
		return err
	}
	o.Projects = splitList(projects)
	o.Apps = nil
	more := false
	if err := run(form(huh.NewGroup(huh.NewConfirm().Title("Connect an app now?").
		Description("It gets a token and a certificate, ready in the release.").Affirmative("Yes").Negative("No").Value(&more)))); err != nil {
		return err
	}
	for more {
		a := pack.App{Project: "default", Env: "prod"}
		projOpts := []huh.Option[string]{huh.NewOption("default", "default")}
		for _, p := range o.Projects {
			projOpts = append(projOpts, huh.NewOption(p, p))
		}
		if len(o.Projects) > 0 {
			a.Project = o.Projects[0]
		}
		if err := run(form(huh.NewGroup(
			huh.NewInput().Title("App name").Placeholder("e.g. shop-api").Value(&a.Name).Validate(func(s string) error {
				if !validName(s) {
					return errors.New("lowercase letters, digits and dashes")
				}
				for _, x := range o.Apps {
					if x.Name == s {
						return errors.New("already added")
					}
				}
				return nil
			}),
			huh.NewSelect[string]().Title("Project").Options(projOpts...).Value(&a.Project),
			huh.NewSelect[string]().Title("Environment").Options(huh.NewOptions("dev", "staging", "prod")...).Value(&a.Env),
			huh.NewConfirm().Title("Add another app?").Affirmative("Yes").Negative("No, that's all").Value(&more),
		))); err != nil {
			return err
		}
		o.Apps = append(o.Apps, a)
	}
	return nil
}

func askChange(o *pack.Options) error {
	what := "target"
	if err := run(form(huh.NewGroup(huh.NewSelect[string]().Title("What do you want to change?").Options(
		huh.NewOption("Where it runs", "target"),
		huh.NewOption("How it keeps running", "runner"),
		huh.NewOption("Who opens it, ports, HTTPS", "network"),
		huh.NewOption("Optional features", "features"),
		huh.NewOption("Keys, admin, projects, apps", "secrets"),
		huh.NewOption("Where to save it", "out"),
	).Value(&what)))); err != nil {
		return err
	}
	switch what {
	case "target":
		if err := askTarget(o); err != nil {
			return err
		}
		return askRunner(o)
	case "runner":
		return askRunner(o)
	case "network":
		return askNetwork(o)
	case "features":
		return askFeatures(o)
	case "secrets":
		return askSecrets(o)
	case "out":
		return run(form(huh.NewGroup(huh.NewInput().Title("Save as").Description("A name ending in .zip or .tar.gz").Value(&o.Out).Validate(func(s string) error {
			if l := strings.ToLower(s); !strings.HasSuffix(l, ".zip") && !strings.HasSuffix(l, ".tar.gz") {
				return errors.New("the name must end in .zip or .tar.gz")
			}
			return nil
		}))))
	}
	return nil
}

func summary(o *pack.Options) string {
	mt, web := "off", o.URL()
	if u := o.MTLSURL(); u != "" {
		mt = u
	}
	secrets := "created on the first start"
	if o.Seed {
		secrets = lipgloss.NewStyle().Foreground(warnCol).Render("created now (the file holds the keys)")
	}
	if len(o.OtherHosts) > 0 {
		web += faint.Render("  also " + strings.Join(o.OtherHosts, ", "))
	}
	rows := [][2]string{
		{"Runs on", targetName(o)},
		{"Keeps running with", runnerName(o.Runner)},
		{"Web app", web},
		{"Apps (mTLS)", mt},
		{"Features", featureSummary(o)},
		{"Keys and passwords", secrets},
	}
	if o.Seed {
		rows = append(rows, [2]string{"Admin", o.Admin})
		if len(o.Projects) > 0 {
			rows = append(rows, [2]string{"Projects", strings.Join(o.Projects, ", ")})
		}
		for _, a := range o.Apps {
			rows = append(rows, [2]string{"App", fmt.Sprintf("%s → %s / %s", a.Name, a.Project, a.Env)})
		}
	}
	rows = append(rows, [2]string{"Save as", o.Out})
	return kv(rows)
}

func featureSummary(o *pack.Options) string {
	if len(o.FeaturesOff) == 0 {
		return "all on"
	}
	var off []string
	for _, f := range o.FeaturesOff {
		off = append(off, config.Features[f])
	}
	return "off: " + strings.Join(off, ", ")
}

func printResult(res *pack.Result) {
	rows := [][2]string{
		{"File", fmt.Sprintf("%s  %s", res.Archive, faint.Render("("+pack.HumanSize(res.Size)+")"))},
		{"SHA-256", res.SHA256[:16] + "…  " + faint.Render("full value in "+filepath.Base(res.Archive)+".sha256")},
		{"Answers", res.Answers + "  " + faint.Render("(next time: cecipack build --from it)")},
	}
	if res.SecretsFile != "" {
		rows = append(rows, [2]string{"Secrets", lipgloss.NewStyle().Foreground(warnCol).Render(res.SecretsFile + "  keep it private")})
	}
	fmt.Println()
	fmt.Println(box.Render(lipgloss.NewStyle().Foreground(okColor).Bold(true).Render("✓ Your release is ready") + "\n\n" + kv(rows)))
}

func testDescription(o *pack.Options) string {
	if o.OS == runtime.GOOS && o.Arch == runtime.GOARCH {
		return "Starts it here on free ports, signs in, saves a config and stops it again. Takes a few seconds."
	}
	return "Checks the files. To start it for real, run `cecipack test` with this file on the " + targetName(o) + " computer."
}

func runTest(ctx context.Context, file, secrets string) error {
	fmt.Println()
	fmt.Println(bold.Render("Testing " + filepath.Base(file)))
	tr, err := pack.Test(ctx, file, secrets, printCheck)
	if err != nil {
		return err
	}
	fmt.Println()
	switch {
	case tr.Failed > 0:
		msg := fmt.Sprintf("%d check(s) failed.", tr.Failed)
		if tr.LogFile != "" {
			msg += " CECI's output: " + tr.LogFile
		}
		fmt.Println("  " + errMark + " " + msg)
		return errors.New("the release did not pass its test")
	case tr.Live:
		fmt.Println("  " + lipgloss.NewStyle().Foreground(okColor).Bold(true).Render("All good: the release starts and works."))
	default:
		fmt.Println("  " + lipgloss.NewStyle().Foreground(okColor).Bold(true).Render("The files are fine.") + faint.Render(" Start it on the target computer to finish the test."))
	}
	return nil
}

func printNextSteps(o *pack.Options, res *pack.Result) {
	var b strings.Builder
	b.WriteString(title.Render("Next steps") + "\n")
	placeholder := false
	for i, s := range nextSteps(o, res) {
		b.WriteString(fmt.Sprintf("\n%s  %s", lipgloss.NewStyle().Foreground(accent).Bold(true).Render(strconv.Itoa(i+1)), s.Text))
		if c := s.Command + s.Link; c != "" {
			b.WriteString("\n   " + bold.Render(c))
		}
		placeholder = placeholder || strings.Contains(s.Command, userPlaceholder+"@")
	}
	if placeholder {
		b.WriteString("\n\n" + userPlaceholder + " is your user name on the server.")
	}
	b.WriteString("\n\n" + faint.Render("Everything is explained again in CECI"+sep(o)+"START-HERE.txt"))
	fmt.Println()
	fmt.Println(box.Render(b.String()))
}

func sep(o *pack.Options) string {
	if o.OS == "windows" {
		return `\`
	}
	return "/"
}

func targetName(o *pack.Options) string {
	names := map[string]string{"windows": "Windows", "linux": "Linux", "darwin": "macOS"}
	return names[o.OS] + " (" + o.Arch + ")"
}

func runnerName(r string) string {
	return map[string]string{pack.RunScript: "start script", pack.RunPM2: "pm2", pack.RunSystemd: "systemd service", pack.RunWinService: "Windows service"}[r]
}

func validPort(s string) error {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("a number from 1 to 65535")
	}
	return nil
}

// validAddress accepts a host name or IPv4 address, as pack.Options does.
func validAddress(s string) error {
	s = strings.TrimSpace(s)
	o := pack.Defaults()
	o.PublicHost = s
	if s == "" || o.Validate() != nil {
		return errors.New("only a name or numbers like 192.168.1.20, without http:// or a port")
	}
	return nil
}

func validName(s string) bool {
	if s == "" || len(s) > 48 {
		return false
	}
	for i, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0) {
			return false
		}
	}
	return true
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// localAddresses lists this computer's IPv4 addresses (and its name) for the address question.
func localAddresses() []string {
	var out []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				out = append(out, ipn.IP.String())
			}
		}
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		out = append(out, strings.ToLower(h))
	}
	return out
}

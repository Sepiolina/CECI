package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"ceci/internal/config"
	"ceci/internal/pack"
)

//go:embed gui
var guiFiles embed.FS

// gui is the graphical helper: a page in the browser, served to this computer
// only. Every API call needs a random token that is in the address after '#',
// so other websites and other users cannot use it.
type gui struct {
	ctx   context.Context
	root  string
	token string
	quit  func()

	build func(context.Context, pack.Options, pack.Progress) (*pack.Result, error)
	test  func(context.Context, string, string, pack.Report) (*pack.TestResult, error)
	open  func(string) error

	mu     sync.Mutex
	job    job
	cancel context.CancelFunc
}

// job is the build that runs now or ran last.
type job struct {
	State string     `json:"state"` // "" | running | done | failed
	Steps []jobStep  `json:"steps"`
	Error string     `json:"error,omitempty"`
	File  string     `json:"file,omitempty"`
	Size  string     `json:"size,omitempty"`
	Tried bool       `json:"tried"` // the release was started, not only checked
	Next  []nextStep `json:"next,omitempty"`
}

type jobStep struct {
	Name string `json:"name"`
	Done bool   `json:"done"`
	OK   bool   `json:"ok"`
}

// choices are the answers the page sends: the part of pack.Options it asks for.
type choices struct {
	OS          string   `json:"os"`
	Arch        string   `json:"arch"`
	Runner      string   `json:"runner"`
	Network     bool     `json:"network"` // other computers may open it
	Address     string   `json:"address"`
	Others      string   `json:"others"` // comma separated
	HTTPS       bool     `json:"https"`
	Port        int      `json:"port"`
	MTLSPort    int      `json:"mtls_port"`
	FeaturesOff []string `json:"features_off"`
}

func choicesOf(o pack.Options) choices {
	c := choices{OS: o.OS, Arch: o.Arch, Runner: o.Runner, Network: o.Host != "127.0.0.1", Address: o.PublicHost,
		Others: strings.Join(o.OtherHosts, ", "), HTTPS: o.HTTPS, Port: o.Port, MTLSPort: o.MTLSPort, FeaturesOff: o.FeaturesOff}
	if c.FeaturesOff == nil {
		c.FeaturesOff = []string{}
	}
	return c
}

func (g *gui) options(c choices) (pack.Options, error) {
	o := pack.Defaults()
	o.OS, o.Arch, o.Runner, o.HTTPS, o.Port, o.MTLSPort, o.FeaturesOff = c.OS, c.Arch, c.Runner, c.HTTPS, c.Port, c.MTLSPort, c.FeaturesOff
	if c.Network {
		o.Host, o.PublicHost, o.OtherHosts = "0.0.0.0", strings.TrimSpace(c.Address), splitList(c.Others)
		if o.PublicHost == "" {
			return o, errors.New("Type the address of the computer first.")
		}
		if err := validAddress(o.PublicHost); err != nil {
			return o, errors.New("That address does not look right. Type only a name or numbers, like 192.168.1.20")
		}
	}
	o.Out = filepath.Join(g.root, "release", pack.ArchiveName(o.OS))
	o.Version = gitVersion(g.root)
	return o, o.Validate()
}

func cmdGUI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("gui", flag.ExitOnError)
	noOpen := fs.Bool("no-open", false, "only print the address, do not open the browser")
	fs.Parse(args)
	root, err := pack.FindRoot(".")
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	g := &gui{ctx: ctx, root: root, token: rand.Text(), quit: stop, test: pack.Test, open: openWithSystem,
		build: (&pack.Builder{Root: root}).Build}
	srv := &http.Server{Handler: g.handler(ln.Addr().String()), ReadHeaderTimeout: 10 * time.Second}
	url := "http://" + ln.Addr().String() + "/#" + g.token

	fmt.Print(logo())
	fmt.Println(title.Render("The CECI builder opens in your browser."))
	fmt.Println()
	fmt.Println("  Nothing opened? Copy this address into your browser:")
	fmt.Println("  " + url)
	fmt.Println()
	fmt.Println(faint.Render("  Keep this window open until you are done. Closing it stops the builder."))
	if !*noOpen {
		if err := openWithSystem(url); err != nil {
			fmt.Println("  " + warnMark + " the browser could not be opened: " + err.Error())
		}
	}
	go func() {
		<-ctx.Done()
		sc, c := context.WithTimeout(context.Background(), 2*time.Second)
		defer c()
		_ = srv.Shutdown(sc)
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	// A build that was still running removes its temporary files.
	for range 50 {
		if g.snapshot().State != "running" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Println("  Bye!")
	return nil
}

// openWithSystem opens an address or a folder the way a double-click does.
func openWithSystem(what string) error {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", what)
	case "darwin":
		c = exec.Command("open", what)
	default:
		c = exec.Command("xdg-open", what)
	}
	if err := c.Start(); err != nil {
		return err
	}
	go c.Wait()
	return nil
}

func (g *gui) handler(host string) http.Handler {
	files, _ := fs.Sub(guiFiles, "gui")
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(files))
	api := func(pattern string, fn func(*http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(g.token)) != 1 {
				http.Error(w, "wrong token", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			out, err := fn(r)
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				out = map[string]string{"error": err.Error()}
			}
			_ = json.NewEncoder(w).Encode(out)
		})
	}
	api("GET /api/start", func(*http.Request) (any, error) { return g.start(), nil })
	api("POST /api/check", func(r *http.Request) (any, error) {
		o, err := g.read(r)
		if err != nil {
			return nil, err
		}
		return map[string]string{"url": o.URL(), "target": targetName(&o)}, nil
	})
	api("POST /api/build", func(r *http.Request) (any, error) {
		o, err := g.read(r)
		if err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, g.run(o)
	})
	api("GET /api/job", func(*http.Request) (any, error) { return g.snapshot(), nil })
	api("POST /api/cancel", func(*http.Request) (any, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.cancel != nil {
			g.cancel()
		}
		return map[string]bool{"ok": true}, nil
	})
	api("POST /api/show", func(*http.Request) (any, error) {
		return map[string]bool{"ok": true}, g.open(filepath.Join(g.root, "release"))
	})
	api("POST /api/quit", func(*http.Request) (any, error) {
		time.AfterFunc(300*time.Millisecond, g.quit) // after the answer is sent
		return map[string]bool{"ok": true}, nil
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host { // another name that points here: DNS rebinding
			http.Error(w, "wrong address", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (g *gui) read(r *http.Request) (pack.Options, error) {
	var c choices
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		return pack.Options{}, err
	}
	return g.options(c)
}

// start is what the page needs to know before the first question.
func (g *gui) start() any {
	type feature struct {
		Name  string `json:"name"`
		Title string `json:"title"`
	}
	out := struct {
		System    string             `json:"system"`
		Problem   string             `json:"problem,omitempty"`
		Link      string             `json:"link,omitempty"`
		Places    map[string]choices `json:"places"`
		Last      *choices           `json:"last,omitempty"`
		LastURL   string             `json:"last_url,omitempty"`
		Features  []feature          `json:"features"`
		Addresses []string           `json:"addresses"`
	}{System: runtime.GOOS, Places: map[string]choices{}, Addresses: localAddresses()}
	if _, err := lookPath("go"); err != nil {
		out.Problem, out.Link = "Go is missing. Install it, then open the builder again.", "https://go.dev/dl"
	} else if _, err := lookPath(npmName()); err != nil && !pack.WebBuilt(g.root) {
		out.Problem, out.Link = "Node.js is missing. Install it, then open the builder again.", "https://nodejs.org"
	}
	for _, p := range []string{pack.PlaceHere, pack.PlaceLinux, pack.PlaceWindows} {
		out.Places[p] = choicesOf(pack.Easy(p))
	}
	for _, f := range pack.FeatureNames() {
		out.Features = append(out.Features, feature{f, config.Features[f]})
	}
	// A pre-filled release needs a password and care: only the terminal makes those.
	if o, err := pack.LoadAnswers(filepath.Join(g.root, "release", "cecipack.yaml")); err == nil && !o.Seed && o.Validate() == nil {
		c := choicesOf(o)
		out.Last, out.LastURL = &c, o.URL()
	}
	return out
}

func (g *gui) snapshot() job {
	g.mu.Lock()
	defer g.mu.Unlock()
	j := g.job
	j.Steps = append([]jobStep{}, j.Steps...)
	return j
}

// run builds and tests a release in the background.
func (g *gui) run(o pack.Options) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.job.State == "running" {
		return errors.New("A build is already running.")
	}
	ctx, cancel := context.WithCancel(g.ctx)
	g.job, g.cancel = job{State: "running"}, cancel
	update := func(fn func(*job)) {
		g.mu.Lock()
		defer g.mu.Unlock()
		fn(&g.job)
	}
	go func() {
		defer cancel()
		res, tried, err := g.buildAndTest(ctx, o, update)
		if ctx.Err() != nil {
			err = errors.New("You stopped it. Nothing is broken.")
		}
		update(func(j *job) {
			if err != nil {
				j.State, j.Error = "failed", err.Error()
				return
			}
			j.State, j.File, j.Size, j.Tried, j.Next = "done", res.Archive, pack.HumanSize(res.Size), tried, nextSteps(&o, res)
		})
	}()
	return nil
}

func (g *gui) buildAndTest(ctx context.Context, o pack.Options, update func(func(*job))) (*pack.Result, bool, error) {
	begin := func(name string) { update(func(j *job) { j.Steps = append(j.Steps, jobStep{Name: name}) }) }
	end := func(ok bool) {
		update(func(j *job) {
			if n := len(j.Steps); n > 0 {
				j.Steps[n-1].Done, j.Steps[n-1].OK = true, ok
			}
		})
	}
	res, err := g.build(ctx, o, func(s pack.Step, done bool, err error) {
		if done {
			end(err == nil)
		} else {
			begin(s.Name)
		}
	})
	if err != nil {
		return nil, false, err
	}
	begin("Test it")
	var bad []string
	tr, err := g.test(ctx, res.Archive, res.SecretsFile, func(c pack.Check) {
		if !c.OK {
			bad = append(bad, c.Name+": "+c.Detail)
		}
	})
	if err == nil && tr.Failed > 0 {
		if tr.LogFile != "" {
			bad = append(bad, "CECI's messages are in "+tr.LogFile)
		}
		err = errors.New(strings.Join(bad, "\n"))
	}
	end(err == nil)
	if err != nil {
		return nil, false, err
	}
	return res, tr.Live, nil
}

// hasDesktop guesses whether a browser can open on this computer.
func hasDesktop() bool {
	switch runtime.GOOS {
	case "windows", "darwin":
		return true
	}
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

func npmName() string {
	if runtime.GOOS == "windows" {
		return "npm.cmd"
	}
	return "npm"
}

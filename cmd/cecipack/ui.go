package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/term"

	"ceci/internal/pack"
)

var (
	accent  = lipgloss.AdaptiveColor{Light: "#4f46e5", Dark: "#818cf8"}
	okColor = lipgloss.AdaptiveColor{Light: "#15803d", Dark: "#4ade80"}
	errCol  = lipgloss.AdaptiveColor{Light: "#b91c1c", Dark: "#f87171"}
	warnCol = lipgloss.AdaptiveColor{Light: "#b45309", Dark: "#fbbf24"}
	faint   = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "#6b7280", Dark: "#9ca3af"})
	bold    = lipgloss.NewStyle().Bold(true)
	title   = lipgloss.NewStyle().Bold(true).Foreground(accent)
	okMark  = lipgloss.NewStyle().Foreground(okColor).Render("✓")
	errMark = lipgloss.NewStyle().Foreground(errCol).Render("✗")
	skip    = lipgloss.NewStyle().Foreground(warnCol).Render("–")
	box     = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(accent).Padding(0, 2)
	warnBox = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(warnCol).Padding(0, 2)
)

func isTTY() bool { return term.IsTerminal(os.Stdout.Fd()) && term.IsTerminal(os.Stdin.Fd()) }

func logo() string {
	letters := []string{
		" ██████ ███████  ██████ ██",
		"██      ██      ██      ██",
		"██      █████   ██      ██",
		"██      ██      ██      ██",
		" ██████ ███████  ██████ ██",
	}
	grad := []string{"#a5b4fc", "#818cf8", "#6366f1", "#4f46e5", "#4338ca"}
	var b strings.Builder
	for i, l := range letters {
		b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color(grad[i])).Render(l) + "\n")
	}
	return b.String()
}

// kv renders aligned "label  value" rows.
func kv(rows [][2]string) string {
	w := 0
	for _, r := range rows {
		w = max(w, lipgloss.Width(r[0]))
	}
	var b strings.Builder
	for i, r := range rows {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(faint.Render(r[0]+strings.Repeat(" ", w-lipgloss.Width(r[0]))) + "   " + r[1])
	}
	return b.String()
}

// ---- build progress ----

type stepMsg struct {
	step pack.Step
	done bool
	err  error
}
type buildDone struct {
	res *pack.Result
	err error
}

type stepRow struct {
	name, detail string
	err          error
}

type progressModel struct {
	spin    spinner.Model
	rows    []stepRow
	current string
	res     *pack.Result
	err     error
	quit    bool
}

func (m progressModel) Init() tea.Cmd { return m.spin.Tick }

func (m progressModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case stepMsg:
		if msg.done {
			m.rows = append(m.rows, stepRow{msg.step.Name, msg.step.Detail, msg.err})
			m.current = ""
		} else {
			m.current = msg.step.Name
		}
	case buildDone:
		m.res, m.err, m.quit = msg.res, msg.err, true
		return m, tea.Quit
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			m.err, m.quit = fmt.Errorf("cancelled"), true
			return m, tea.Quit
		}
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m progressModel) View() string {
	var b strings.Builder
	for _, r := range m.rows {
		b.WriteString(stepLine(r) + "\n")
	}
	if m.current != "" && !m.quit {
		b.WriteString("  " + m.spin.View() + " " + m.current + faint.Render(" …") + "\n")
	}
	return b.String()
}

func stepLine(r stepRow) string {
	if r.err != nil {
		return "  " + errMark + " " + r.name + "  " + lipgloss.NewStyle().Foreground(errCol).Render(r.err.Error())
	}
	return "  " + okMark + " " + r.name + "  " + faint.Render(r.detail)
}

// runBuild shows live progress in a terminal, plain lines otherwise.
func runBuild(run func(pack.Progress) (*pack.Result, error)) (*pack.Result, error) {
	if !isTTY() {
		return run(func(s pack.Step, done bool, err error) {
			if done {
				fmt.Println(stepLine(stepRow{s.Name, s.Detail, err}))
			}
		})
	}
	sp := spinner.New(spinner.WithSpinner(spinner.MiniDot), spinner.WithStyle(lipgloss.NewStyle().Foreground(accent)))
	p := tea.NewProgram(progressModel{spin: sp})
	go func() {
		res, err := run(func(s pack.Step, done bool, err error) { p.Send(stepMsg{s, done, err}) })
		p.Send(buildDone{res, err})
	}()
	final, err := p.Run()
	if err != nil {
		return nil, err
	}
	m := final.(progressModel)
	return m.res, m.err
}

// printCheck prints one `cecipack test` result line.
func printCheck(c pack.Check) {
	switch {
	case !c.OK:
		fmt.Println("  " + errMark + " " + c.Name + "  " + lipgloss.NewStyle().Foreground(errCol).Render(c.Detail))
	case strings.HasPrefix(c.Detail, "skipped"):
		fmt.Println("  " + skip + " " + c.Name + "  " + faint.Render(c.Detail))
	default:
		fmt.Println("  " + okMark + " " + c.Name + "  " + faint.Render(c.Detail))
	}
}

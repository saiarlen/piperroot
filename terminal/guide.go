package terminal

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	lip "charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	d "piperroot/internal/detection"
	"piperroot/reports"
	"piperroot/scanner"
)

type guideProgress struct {
	stage   string
	files   int64
	records int64
}

type guideDone struct {
	dir string
	err error
}

type guide struct {
	ctx     context.Context
	options scanner.Options
	send    func(tea.Msg)
	cancel  context.CancelFunc
	waiting chan struct{}

	screen, detail               string
	report                       reports.SiteReport
	progress                     guideProgress
	width, height, index, scroll int
	err                          error
}

var (
	guideSelection = lip.NewStyle().Background(lip.Color("#182334")).Foreground(lip.Color("#FFFFFF"))
	guideQuiet     = lip.NewStyle().Foreground(lip.Color("#AAB7C4"))
	guideBlue      = lip.NewStyle().Foreground(lip.Color("#75B9E7")).Bold(true)
	guideAmber     = lip.NewStyle().Foreground(lip.Color("#E6BC70"))
	guideCoral     = lip.NewStyle().Foreground(lip.Color("#ED8E8B"))
)

func Guide(ctx context.Context, options scanner.Options) error {
	model := &guide{ctx: ctx, options: options, width: 82, height: 25, screen: "menu"}
	return runGuide(ctx, model)
}

func ReviewSites(ctx context.Context, report reports.SiteReport) error {
	return runGuide(ctx, &guide{ctx: ctx, width: 82, height: 25, screen: "report", report: report})
}

func runGuide(ctx context.Context, m *guide) error {
	p := tea.NewProgram(m, tea.WithContext(ctx), tea.WithoutSignalHandler())
	m.send = p.Send
	_, err := p.Run()
	if m.cancel != nil {
		m.cancel()
	}
	if m.waiting != nil {
		<-m.waiting
	}
	if err != nil {
		return err
	}
	return m.err
}

func (m *guide) Init() tea.Cmd { return nil }

func (m *guide) start(dry bool) {
	m.report, m.err, m.detail = reports.SiteReport{}, nil, ""
	m.screen, m.index, m.scroll = "running", 0, 0
	m.progress = guideProgress{stage: "Discovering websites and services"}
	ctx, cancel := context.WithCancel(m.ctx)
	waiting := make(chan struct{})
	m.cancel, m.waiting = cancel, waiting
	o := m.options
	o.Dry, o.Guided = dry, true
	o.Sites = func(report reports.SiteReport) { m.send(report) }
	var last guideProgress
	var lastTime time.Time
	o.Progress = func(stage string, files, records, _ int64) {
		if stage != last.stage || time.Since(lastTime) >= 180*time.Millisecond {
			last, lastTime = guideProgress{stage, files, records}, time.Now()
			m.send(last)
		}
	}
	go func() {
		defer close(waiting)
		dir, _, err := scanner.Run(ctx, o)
		m.send(guideDone{dir, err})
	}()
}

func (m *guide) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = v.Width, v.Height
	case guideProgress:
		m.progress = v
	case reports.SiteReport:
		m.report = v
		m.index = min(m.index, max(0, len(v.Sites)-1))
	case guideDone:
		m.cancel()
		m.cancel = nil
		m.screen, m.err = "report", v.err
		if v.err != nil && v.dir != "" {
			m.err = fmt.Errorf("%w. Partial results saved in %s", v.err, v.dir)
		}
	case tea.KeyPressMsg:
		key := v.String()
		if key == "q" || key == "ctrl+c" {
			if m.screen == "running" {
				m.cancel()
				m.progress.stage = "Stopping collection"
				return m, nil
			}
			return m, tea.Quit
		}
		if m.screen == "menu" {
			switch key {
			case "up", "down", "k", "j", "tab":
				m.index = 1 - m.index
			case "enter":
				m.start(m.index == 0)
			case "d":
				m.start(true)
			case "f":
				m.start(false)
			}
			return m, nil
		}
		if m.screen == "running" {
			return m, nil
		}
		if m.detail != "" {
			switch key {
			case "esc", "left":
				m.detail, m.scroll = "", 0
			case "up", "k":
				m.scroll = max(0, m.scroll-1)
			case "down", "j":
				m.scroll++
			case "pgup":
				m.scroll = max(0, m.scroll-max(1, m.height-8))
			case "pgdown":
				m.scroll += max(1, m.height-8)
			}
			return m, nil
		}
		switch key {
		case "up", "k":
			m.index = max(0, m.index-1)
		case "down", "j":
			m.index = min(max(0, len(m.report.Sites)-1), m.index+1)
		case "enter":
			if len(m.report.Sites) > 0 {
				m.detail = "site"
			}
		case "i":
			m.detail = "inventory"
		case "r":
			if m.report.Directory != "" {
				m.detail = "report files"
			}
		case "f":
			if m.report.Dry {
				m.start(false)
			}
		}
	}
	return m, nil
}

func (m *guide) View() tea.View {
	width := max(12, m.width-4)
	var lines []string
	line := func(s string) { lines = append(lines, "  "+ansi.Truncate(s, width, "…")) }
	title := guideBlue.Render("PiperRoot")
	if m.report.Host != "" {
		title += "  " + guideQuiet.Render(m.report.Host)
	}
	line(title)
	line("")
	if m.width < 38 || m.height < 12 {
		line("Enlarge the terminal to continue.")
		line("q  Exit")
	} else {
		switch m.screen {
		case "menu":
			line("Choose a scan")
			line("")
			choices := []string{"Dry Scan   Preview sites and log coverage", "Full Scan  Check sites and logs, then save findings"}
			for i, choice := range choices {
				if i == m.index {
					choice = guideSelection.Render("› " + choice)
				} else {
					choice = "  " + choice
				}
				line(choice)
			}
			line("")
			line(guideQuiet.Render("↑ ↓  Select    Enter  Start    q  Exit"))
		case "running":
			line(guideBlue.Render(d.Clean(m.progress.stage)))
			if m.progress.stage == "Checking site files" {
				line(fmt.Sprintf("%d paths identified", m.progress.records))
			} else if m.progress.stage == "Analyze" || strings.HasPrefix(m.progress.stage, "Index") {
				line(fmt.Sprintf("%d records examined", m.progress.records))
			}
			line(fmt.Sprintf("%d websites found    %d service and process names", len(m.report.Sites), len(m.report.Services)))
			line("")
			for _, site := range m.report.Sites[:min(len(m.report.Sites), max(0, m.height-10))] {
				active := 0
				for _, log := range site.Logs {
					if log.State == "available" || log.State == "empty" {
						active++
					}
				}
				line(fmt.Sprintf("%s    %d/%d configured logs available", site.Name, active, len(site.Logs)))
			}
			line(guideQuiet.Render("q  Stop scan"))
		case "report":
			if m.detail != "" {
				for _, s := range m.details(width) {
					line(s)
				}
				line(guideQuiet.Render("↑↓ Scroll  Esc Back  q Exit"))
			} else {
				m.reportView(line, width)
			}
		}
	}
	v := tea.NewView("\n" + strings.Join(lines, "\n"))
	v.AltScreen = true
	return v
}

func (m *guide) reportView(line func(string), width int) {
	switch {
	case m.err != nil:
		line(guideCoral.Render("Scan could not finish"))
		for _, item := range strings.Split(ansi.Wrap(d.Clean(m.err.Error()), width, ""), "\n") {
			line(item)
		}
		line("q  Exit")
		return
	case m.report.Dry:
		line(guideBlue.Render("Dry scan complete"))
	default:
		line(guideBlue.Render("Scan complete"))
	}
	line(fmt.Sprintf("%d websites    %d service and process names", len(m.report.Sites), len(m.report.Services)))
	if m.report.Dry {
		line("Press f to start the Full Scan from this screen.")
	}
	if m.report.DatabaseLogs != "" {
		line(m.report.DatabaseLogs)
	}
	if m.report.CoverageNote != "" {
		line(guideAmber.Render(m.report.CoverageNote))
	} else if m.report.Partial {
		line(guideAmber.Render("Some checks were incomplete"))
	}
	if m.report.Unassigned > 0 {
		line(fmt.Sprintf("%d server-wide findings in all-findings.csv", m.report.Unassigned))
	}
	line("")
	if len(m.report.Sites) == 0 {
		line("No configured Nginx sites found.")
	}
	rows := max(1, m.height-12)
	start := max(0, m.index-rows+1)
	for i := start; i < min(len(m.report.Sites), start+rows); i++ {
		site := m.report.Sites[i]
		nameWidth := min(30, max(14, width/3))
		name := ansi.Truncate(site.Name, nameWidth, "…")
		styled := ansi.Truncate(site.Result, max(1, width-nameWidth-4), "…")
		if strings.Contains(site.Result, "Review") || strings.Contains(site.Result, "incomplete") || strings.Contains(site.Result, "attempts") || site.BackendOffline {
			styled = guideAmber.Render(styled)
		}
		row := name + strings.Repeat(" ", max(2, nameWidth+2-ansi.StringWidth(name))) + styled
		if i == m.index {
			row = guideSelection.Render("› " + row)
		} else {
			row = "  " + row
		}
		line(row)
	}
	if m.report.Directory != "" && width >= 56 {
		line(guideQuiet.Render(filepath.Join(m.report.Directory, "site-report.txt")))
	}
	keys := "↑ ↓  Select    Enter  Site details    i  Inventory"
	if m.report.Directory != "" {
		keys += "    r  Report files"
	}
	keys += "    q  Exit"
	if ansi.StringWidth(keys) > width {
		keys = "↑↓ Select  Enter i Info q Exit"
		if m.report.Directory != "" {
			keys = "↑↓ Select Enter i Info r Files q"
		}
	}
	line(guideQuiet.Render(keys))
}

func (m *guide) details(width int) []string {
	var lines []string
	switch m.detail {
	case "site":
		site := m.report.Sites[m.index]
		lines = append([]string{guideBlue.Render(site.Name), ""}, site.Detail()...)
	case "inventory":
		lines = []string{"Server inventory", m.report.Host, m.report.OS, m.report.DatabaseLogs, "", "Database services"}
		if len(m.report.Databases) == 0 {
			lines = append(lines, "No database process identified")
		}
		lines = append(lines, m.report.Databases...)
		lines = append(lines, "", "Services and processes")
		lines = append(lines, m.report.Services...)
	case "report files":
		lines = []string{"Saved reports"}
		if m.report.CoverageNote != "" {
			lines = append(lines, m.report.CoverageNote)
		}
		lines = append(lines, "", "Website summary", filepath.Join(m.report.Directory, "site-report.txt"),
			"", "Detailed findings", filepath.Join(m.report.Directory, "all-findings.csv"),
			"", "What was skipped", filepath.Join(m.report.Directory, "investigation-gaps.csv"))
	}
	wrapped := strings.Split(ansi.Wrap(strings.Join(lines, "\n"), width, ""), "\n")
	rows := max(1, m.height-6)
	start := min(m.scroll, max(0, len(wrapped)-rows))
	return wrapped[start:min(start+rows, len(wrapped))]
}

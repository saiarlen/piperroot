package terminal

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	lip "charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
)

type section struct {
	title, file string
	columns     []int
}

var sections = []section{
	{"Applications", "applications", []int{0, 1, 2, 3}},
	{"Findings", "all-findings", []int{0, 1, 2}},
	{"Timeline", "attack-timeline", []int{0, 1, 2, 4}},
	{"Services", "services", []int{0, 2, 3, 4}},
	{"Databases", "databases", []int{8, 9, 1, 10}},
	{"Gaps", "investigation-gaps", []int{0, 1, 3}},
	{"Summary", "summary", []int{0, 1}},
	{"Critical", "critical-findings", []int{0, 1, 2}},
	{"Malware", "malware", []int{0, 1, 2}},
	{"SSH", "ssh", []int{0, 7, 1, 6}},
	{"Network", "network", []int{17, 18, 14}},
	{"Processes", "processes", []int{14, 15, 16}},
	{"SQL", "suspicious-queries", []int{0, 1, 2}},
	{"File changes", "file-changes", []int{0, 1, 2}},
	{"Persistence", "persistence", []int{0, 1, 2}},
}

var (
	sea   = lip.NewStyle().Foreground(lip.Color("#61d7cc")).Bold(true)
	muted = lip.NewStyle().Foreground(lip.Color("#91a8bf"))
	focus = lip.NewStyle().Foreground(lip.Color("#ffffff")).Background(lip.Color("#224a68")).Bold(true)
	red   = lip.NewStyle().Foreground(lip.Color("#ff8580")).Bold(true)
	gold  = lip.NewStyle().Foreground(lip.Color("#f6bd69"))
)

type browser struct {
	ctx                                       context.Context
	dir, site, query, headline                string
	width, height, tab, index, offset, scroll int
	more, detail                              bool
	search                                    textinput.Model
	rows                                      [][]string
	header                                    []string
	problem                                   error
}

func (m *browser) load() {
	m.rows = nil
	m.more = false
	m.index = 0
	m.detail = false
	m.problem = m.read()
}
func (m *browser) read() error {
	section := sections[m.tab]
	f, err := ev.Open(m.dir, section.file+".csv", false)
	if err != nil {
		return err
	}
	defer f.Close()
	reader := csv.NewReader(ev.Reader{Ctx: m.ctx, R: f})
	m.header, err = reader.Read()
	if err != nil {
		return err
	}
	if slices.Max(section.columns) >= len(m.header) {
		return errors.New("report columns missing")
	}
	app := slices.Index(m.header, "Application")
	skipped := 0
	for {
		row, err := reader.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if m.site != "" && (app < 0 || row[app] != m.site) {
			continue
		}
		if m.query != "" && !strings.Contains(strings.ToLower(strings.Join(row, " ")), m.query) {
			continue
		}
		if skipped < m.offset {
			skipped++
			continue
		}
		if len(m.rows) == 100 {
			m.more = true
			return nil
		}
		for j := range row {
			row[j] = d.Clean(row[j])
		}
		m.rows = append(m.rows, row)
	}
}
func (m *browser) open(tab int, site string) {
	m.tab = (tab + len(sections)) % len(sections)
	m.site = site
	m.offset = 0
	m.query = ""
	m.search.Reset()
	m.load()
}
func (m *browser) Init() tea.Cmd { return nil }
func (m *browser) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if size, ok := msg.(tea.WindowSizeMsg); ok {
		m.width, m.height = size.Width, size.Height
		m.search.SetWidth(max(10, m.width-15))
		return m, nil
	}
	k, ok := msg.(tea.KeyPressMsg)
	if ok && k.String() == "ctrl+c" {
		return m, tea.Quit
	}
	if m.search.Focused() {
		if ok {
			switch k.String() {
			case "esc":
				m.search.Blur()
				m.search.SetValue(m.query)
				return m, nil
			case "enter":
				m.search.Blur()
				m.query = strings.ToLower(strings.TrimSpace(m.search.Value()))
				m.offset = 0
				m.load()
				return m, nil
			case "ctrl+v":
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.search, cmd = m.search.Update(msg)
		return m, cmd
	}
	if !ok {
		return m, nil
	}
	key := k.String()
	if key == "q" {
		return m, tea.Quit
	}
	if m.detail {
		switch key {
		case "enter", "esc", "left":
			m.detail = false
		case "up", "k":
			m.scroll = max(0, m.scroll-1)
		case "down", "j":
			m.scroll++
		case "f":
			if m.tab == 0 {
				m.open(1, m.rows[m.index][0])
			}
		}
		return m, nil
	}
	switch key {
	case "tab", "right":
		m.open(m.tab+1, "")
	case "shift+tab", "left":
		m.open(m.tab-1, "")
	case "1", "2", "3", "4", "5", "6", "7":
		m.open(int(key[0]-'1'), "")
	case "esc":
		if m.query != "" {
			m.open(m.tab, m.site)
		} else {
			m.open(0, "")
		}
	case "/":
		return m, m.search.Focus()
	case "enter":
		if len(m.rows) > 0 {
			m.detail = true
			m.scroll = 0
		}
	case "f":
		if m.tab == 0 && len(m.rows) > 0 {
			m.open(1, m.rows[m.index][0])
		}
	case "up", "k":
		if m.index > 0 {
			m.index--
		} else if m.offset > 0 {
			m.offset -= 100
			m.load()
			m.index = max(0, len(m.rows)-1)
		}
	case "down", "j":
		if m.index+1 < len(m.rows) {
			m.index++
		} else if m.more {
			m.offset += 100
			m.load()
		}
	case "pgdown":
		if m.more {
			m.offset += 100
			m.load()
		} else {
			m.index = max(0, len(m.rows)-1)
		}
	case "pgup":
		m.offset = max(0, m.offset-100)
		m.load()
	}
	return m, nil
}

func fit(s string, n int) string {
	text := ansi.Truncate(s, n, "…")
	return text + strings.Repeat(" ", max(0, n-lip.Width(text)))
}
func (m *browser) line(row []string, w int) string {
	cols := sections[m.tab].columns
	if w < 67 && len(cols) > 3 {
		cols = cols[:3]
	}
	sizes := make([]int, len(cols))
	space := w - 2*(len(cols)-1)
	for j := range cols {
		sizes[j] = space / len(cols)
	}
	switch m.tab {
	case 0:
		sizes[2] = min(14, w/4)
		sizes[0] = space - sizes[1] - sizes[2]
		if len(cols) > 3 {
			sizes[3] = 8
			sizes[0] -= sizes[3]
		}
	case 1, 7, 8, 12, 13, 14:
		sizes[0] = 13
		sizes[2] = max(10, space/4)
		sizes[1] = space - sizes[0] - sizes[2]
	}
	var cells []string
	for j, col := range cols {
		v := d.Clean(row[col])
		if v == "" {
			v = "–"
		}
		cells = append(cells, fit(v, sizes[j]))
	}
	return strings.Join(cells, "  ")
}

func (m *browser) View() tea.View {
	w := m.width - 4
	h := m.height - 7
	if w < 42 || h < 3 {
		return tea.NewView("Enlarge terminal or press q to close")
	}
	var lines []string
	line := func(s string) { lines = append(lines, "  "+ansi.Truncate(s, w, "…")) }
	line(sea.Render("PiperRoot") + "   " + m.headline)
	var tabs []string
	start := max(0, m.tab-1)
	if w >= 105 && m.tab < 7 {
		start = 0
	}
	for j := start; j < len(sections); j++ {
		label := sections[j].title
		if j < 7 {
			label = fmt.Sprint(j+1) + " " + label
		}
		if j == m.tab {
			label = sea.Render(label)
		} else {
			label = muted.Render(label)
		}
		if lip.Width(strings.Join(append(tabs, label), "   ")) > w {
			break
		}
		tabs = append(tabs, label)
	}
	line(strings.Join(tabs, "   "))
	line(muted.Render(strings.Repeat("─", w)))
	hint := "↑↓ Move   Enter Details   ←→ Reports   / Search   q Quit"
	if m.tab == 0 {
		hint = "↑↓ Move   Enter Details   f Findings   ←→ Reports   / Search   q Quit"
	}
	if m.problem != nil {
		line(red.Render(d.Clean(m.problem.Error())))
	} else if m.detail {
		var fields []string
		for j, value := range m.rows[m.index] {
			if value == "" {
				continue
			}
			parts := strings.Split(ansi.Wrap(value, w-21, ""), "\n")
			for k, part := range parts {
				key := ""
				if k == 0 {
					key = d.Clean(m.header[j])
				}
				fields = append(fields, muted.Render(fit(key, 19))+"  "+part)
			}
		}
		m.scroll = min(m.scroll, max(0, len(fields)-h))
		for _, s := range fields[m.scroll:min(len(fields), m.scroll+h)] {
			line(s)
		}
		hint = "↑↓ Scroll   Esc Back   q Quit"
		if m.tab == 0 {
			hint += "   f Show findings"
		}
	} else {
		line(muted.Render("  " + m.line(m.header, w-2)))
		start := max(0, m.index-h+2)
		for j := start; j < min(len(m.rows), start+h-1); j++ {
			row := m.line(m.rows[j], w-2)
			if j == m.index {
				line(focus.Render("› " + row))
				continue
			}
			switch m.rows[j][0] {
			case "CRITICAL":
				row = red.Render(row)
			case "HIGH":
				row = gold.Render(row)
			}
			line("  " + row)
		}
		if len(m.rows) == 0 {
			line("  No matching records. Check Gaps for coverage.")
		}
	}
	for len(lines) < m.height-4 {
		line("")
	}
	status := fmt.Sprintf("%s   %d shown", sections[m.tab].title, len(m.rows))
	if len(m.rows) > 0 {
		status = fmt.Sprintf("%s   Row %d", sections[m.tab].title, m.offset+m.index+1)
	}
	if m.more {
		status += "   PgDn for more"
	}
	if m.site != "" {
		status += "   " + m.site + "   Esc to return"
	}
	if m.query != "" {
		status += "   /" + m.query + "   Esc to clear"
	}
	if m.search.Focused() {
		line(m.search.View())
	} else {
		line(sea.Render(status))
	}
	line(muted.Render(hint))
	v := tea.NewView("\n" + strings.Join(lines, "\n"))
	v.AltScreen = true
	return v
}

func Review(ctx context.Context, dir string) error {
	marker, err := ev.Open(dir, ".complete", false)
	if err != nil {
		return fmt.Errorf("incomplete scan in %s", dir)
	}
	marker.Close()
	m := &browser{ctx: ctx, dir: dir, width: 90, height: 24, search: textinput.New()}
	m.search.Prompt = "Search  "
	m.search.CharLimit = 100
	m.open(6, "")
	if m.problem != nil {
		return m.problem
	}
	info := map[string]string{}
	for _, r := range m.rows {
		info[r[0]] = r[1]
	}
	m.headline = info["Host"] + "    " + red.Render(info["CRITICAL"]+" critical") + "   " + gold.Render(info["HIGH"]+" high") + "   " + info["Findings"] + " findings"
	if info["Acquisition partial"] == "true" {
		m.headline += "   " + gold.Render("Partial")
	}
	if info["Applications"] == "0" {
		m.open(1, "")
	} else {
		m.open(0, "")
	}
	_, err = tea.NewProgram(m, tea.WithContext(ctx), tea.WithoutSignalHandler()).Run()
	return err
}

func Progress(tty bool) func(string, int64, int64, int64) {
	last := ""
	var rendered time.Time
	return func(stage string, files, records, volume int64) {
		if strings.HasPrefix(stage, "Index") {
			stage = "Analyze"
		}
		if stage == last && (!tty || time.Since(rendered) < 150*time.Millisecond) {
			return
		}
		if tty {
			rendered = time.Now()
			steps := []string{"Acquire", "Discover", "Verify", "Analyze", "Correlate", "Write reports"}
			number := slices.Index(steps, stage) + 1
			if number == 0 {
				number = 2
			}
			bar := sea.Render(strings.Repeat("━", number)) + muted.Render(strings.Repeat("─", len(steps)-number))
			fmt.Fprintf(os.Stderr, "\r\033[K  %s  %s  %-13s", sea.Render("PiperRoot"), bar, stage)
			if files != 0 {
				fmt.Fprintf(os.Stderr, "  %d files   %d records   %.1f MiB", files, records, float64(volume)/(1<<20))
			}
		} else {
			fmt.Fprintln(os.Stderr, stage)
		}
		last = stage
	}
}

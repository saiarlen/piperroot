package terminal

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"golang.org/x/term"
	"io"
	"os"
	"piperroot/internal/analysis"
	d "piperroot/internal/detection"
	tl "piperroot/internal/timeline"
	"strconv"
	"strings"
	"time"
)

type Display struct {
	Plain, Quiet, Verbose bool
	start, last           time.Time
	stage                 string
}

func (t Display) ink(n int, s string) string {
	if t.Plain {
		return s
	}
	return fmt.Sprintf("\033[38;5;%dm%s\033[0m", n, s)
}
func (t *Display) Progress(stage string, files, records, volume int64) {
	if t.Quiet {
		return
	}
	if t.start.IsZero() {
		t.start = time.Now()
	}
	if time.Since(t.last) < 300*time.Millisecond && strings.SplitN(stage, " ", 2)[0] == strings.SplitN(t.stage, " ", 2)[0] {
		return
	}
	t.last = time.Now()
	t.stage = stage
	if !term.IsTerminal(2) && !t.Verbose {
		return
	}
	if term.IsTerminal(2) && !t.Plain {
		fmt.Fprint(os.Stderr, "\r\033[K")
	}
	fmt.Fprintf(os.Stderr, "%s  %d files  %d rows  %.1f MiB  %s", t.ink(81, stage), files, records, float64(volume)/(1<<20), time.Since(t.start).Round(time.Second))
	if !term.IsTerminal(2) || t.Plain {
		fmt.Fprintln(os.Stderr)
	}
}
func (t *Display) Done() {
	if t.stage != "" && term.IsTerminal(2) && !t.Plain {
		fmt.Fprint(os.Stderr, "\r\033[K")
	}
	t.stage = ""
}
func (t Display) Row(x tl.Finding, width int) string {
	v := x.Event
	when := "undated            "
	if len(v.Time) > 19 {
		when = strings.Replace(v.Time[:19], "T", " ", 1)
	}
	if x.ID == 0 {
		return d.Clip(d.Clean(fmt.Sprintf("E%-6d %s  %-14s %s %s:%d", v.ID, when, v.Module, v.Action, v.Source, v.Line)), width)
	}
	r := x.Rule
	col := map[string]int{"CRITICAL": 203, "HIGH": 209, "MEDIUM": 221, "LOW": 117, "INFORMATIONAL": 109}[r.Severity]
	label := r.Severity
	if label == "INFORMATIONAL" {
		label = "INFO"
	}
	lead := fmt.Sprintf("F%-6d ", x.ID)
	if width >= 86 {
		lead += when + "  "
	}
	return lead + t.ink(col, fmt.Sprintf("%-8s", label)) + "  " + d.Clip(d.Clean(r.Description), max(10, width-len(lead)-10))
}
func (t Display) Details(x tl.Finding) string {
	v := x.Event
	b, _ := json.Marshal(v.Fields)
	s := fmt.Sprintf("E%d  %s  %s  %s record %d\n%s\n", v.ID, v.Time, v.Module, v.Source, v.Line, b)
	if x.ID != 0 {
		s += fmt.Sprintf("%s  %s confidence  %s\n%s\nAlternative  %s\nNext  %s\nRelated  %v\n", x.Rule.ID, x.Rule.Confidence, x.Rule.Status, x.Rule.Description, x.Rule.FalsePositive, x.Rule.Next, x.Related)
	}
	return s + "SHA-256  " + v.SHA256
}
func (t Display) Page(s analysis.Summary, rows []tl.Finding, f analysis.Filter, timeline bool, width int) string {
	var b strings.Builder
	title := "Findings"
	if timeline {
		title = "Timeline"
	}
	for _, value := range []string{f.Severity, f.Category, f.Search, f.IP, f.User, f.Host, f.File, f.App, f.From, f.To} {
		if value != "" {
			title += " · " + d.Safe(value)
		}
	}
	fmt.Fprintf(&b, "%s   %s / %s   %s\n", t.ink(81, "PiperRoot"), d.Safe(s.Case.ID), d.Safe(s.Case.Host), title)
	fmt.Fprintf(&b, "%d critical   %d high   %d medium   %d low   %d info\n", s.Levels["CRITICAL"], s.Levels["HIGH"], s.Levels["MEDIUM"], s.Levels["LOW"], s.Levels["INFORMATIONAL"])
	fmt.Fprintf(&b, "%d records   %s   %d unparsed   %d undated\n\n", s.Records, t.ink(221, fmt.Sprintf("Sources with issues %d", s.Issues)), s.Unknown, s.Undated)
	if len(rows) == 0 {
		b.WriteString("No rows here. Use reset to clear filters or p for the previous page.\n")
	}
	for _, x := range rows {
		b.WriteString(t.Row(x, width) + "\n")
	}
	fmt.Fprintf(&b, "\n%s  %d–%d   n/p page   t toggle view   F# or E# inspect   q quit\n", t.ink(81, "Rows"), min(f.Offset+1, f.Offset+len(rows)), f.Offset+len(rows))
	b.WriteString("/text  severity  category  from  to  ip  user  file  app  host  gaps  reset\n")
	return b.String()
}
func (t Display) Review(ctx context.Context, db *sql.DB, s analysis.Summary, f analysis.Filter, note func(int64, string) error) error {
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(nil, 8192)
	timeline := false
	coverage := false
	priorOffset := 0
	message := ""
	for {
		w, h, err := term.GetSize(1)
		if err != nil || w < 30 {
			w, h = 90, 23
		}
		f.Limit = max(3, min(30, h-12))
		if coverage {
			f.Limit = max(1, (h-8)/2)
			var body strings.Builder
			num := 0
			if err = analysis.Sources(ctx, db, analysis.Filter{Limit: f.Limit, Offset: f.Offset}, true, func(c analysis.Coverage) error { num++; body.WriteString(t.Source(c, w-2)); return nil }); err != nil {
				return err
			}
			if term.IsTerminal(1) {
				fmt.Print("\033[2J\033[H")
			}
			fmt.Printf("%s   %s   /   Coverage gaps\n", t.ink(81, "PiperRoot"), d.Safe(s.Case.ID))
			fmt.Printf("Sources with issues %d   %d unparsed   %d undated\n\n", s.Issues, s.Unknown, s.Undated)
			if num == 0 {
				fmt.Println("No more recorded gaps on this page. Check module warnings with limits.")
			} else {
				fmt.Print(body.String())
			}
			fmt.Print("\nCase-wide   n/p page   limits for warnings   Enter to return   q quit\n" + t.ink(81, "› "))
			if !input.Scan() {
				return input.Err()
			}
			switch strings.TrimSpace(input.Text()) {
			case "q":
				return nil
			case "n":
				if num == f.Limit {
					f.Offset += f.Limit
				}
			case "p":
				f.Offset = max(0, f.Offset-f.Limit)
			case "limits":
				for _, warning := range append(s.Case.Warnings, s.Warnings...) {
					fmt.Println("• " + d.Safe(warning))
				}
				fmt.Print("Enter to continue ")
				if !input.Scan() {
					return input.Err()
				}
			default:
				coverage = false
				f.Offset = priorOffset
			}
			continue
		}
		rows := []tl.Finding{}
		if err = analysis.Query(ctx, db, f, timeline, func(x tl.Finding) error { rows = append(rows, x); return nil }); err != nil {
			return err
		}
		if term.IsTerminal(1) {
			fmt.Print("\033[2J\033[H")
		}
		detail := strings.Contains(message, "\n")
		if !detail {
			fmt.Print(t.Page(s, rows, f, timeline, w-2))
		} else {
			fmt.Println(t.ink(81, "PiperRoot   /   Evidence review"))
			fmt.Println()
		}
		if message != "" {
			fmt.Println(message)
			if detail {
				fmt.Println("\nEnter returns to the list   E# related event   note F# text   q quit")
			}
			message = ""
		}
		fmt.Print(t.ink(81, "› "))
		if !input.Scan() {
			return input.Err()
		}
		if detail && strings.TrimSpace(input.Text()) == "" {
			continue
		}
		cmd, arg, _ := strings.Cut(strings.TrimSpace(input.Text()), " ")
		arg = strings.TrimSpace(arg)
		switch strings.ToLower(cmd) {
		case "q", "quit":
			return nil
		case "n", "":
			if len(rows) == f.Limit {
				f.Offset += f.Limit
			}
			continue
		case "p":
			f.Offset = max(0, f.Offset-f.Limit)
			continue
		case "t":
			timeline = !timeline
		case "reset":
			f = analysis.Filter{}
		case "severity":
			f.Severity = arg
		case "category":
			f.Category = arg
		case "ip":
			f.IP = arg
		case "user":
			f.User = arg
		case "file":
			f.File = arg
		case "app":
			f.App = arg
		case "host":
			f.Host = arg
		case "from", "to":
			if _, e := time.Parse(time.RFC3339, arg); e != nil {
				message = "Enter an RFC3339 timestamp."
				continue
			}
			if cmd == "from" {
				f.From = arg
			} else {
				f.To = arg
			}
		case "gaps":
			coverage = true
			priorOffset = f.Offset
			f.Offset = 0
			continue
		case "note":
			num, body, _ := strings.Cut(arg, " ")
			id, _ := strconv.ParseInt(strings.TrimPrefix(num, "F"), 10, 64)
			if e := note(id, body); e != nil {
				message = d.Clean(e.Error())
			} else {
				message = "Annotation saved."
			}
			continue
		default:
			if strings.HasPrefix(cmd, "/") {
				f.Search = strings.TrimSpace(cmd[1:] + " " + arg)
			} else {
				filter := analysis.Filter{}
				id, e := strconv.ParseInt(cmd[1:], 10, 64)
				if e != nil || id < 1 {
					message = "Enter F12, E12 or note F12 followed by text."
					continue
				}
				if strings.HasPrefix(strings.ToLower(cmd), "e") {
					filter.Event = id
				} else {
					filter.ID = id
				}
				message = "No matching entry."
				if e = analysis.Query(ctx, db, filter, filter.Event != 0, func(x tl.Finding) error { message = t.Details(x); return nil }); e != nil {
					return e
				}
				continue
			}
		}
		f.Offset = 0
	}
}
func WriteRows(ctx context.Context, w io.Writer, t Display, db *sql.DB, f analysis.Filter, timeline, jsonOut bool) error {
	sep := ""
	if jsonOut {
		fmt.Fprint(w, "[")
	}
	e := analysis.Query(ctx, db, f, timeline, func(x tl.Finding) error {
		if jsonOut {
			fmt.Fprint(w, sep)
			sep = ","
			if timeline {
				return json.NewEncoder(w).Encode(x.Event)
			}
			return json.NewEncoder(w).Encode(x)
		}
		fmt.Fprintln(w, t.Row(x, 120))
		if t.Verbose || f.ID > 0 || f.Event > 0 {
			fmt.Fprintln(w, t.Details(x))
		}
		return nil
	})
	if jsonOut {
		fmt.Fprintln(w, "]")
	} else if sep == "" && e != nil {
		return e
	}
	return e
}

func (t Display) CrossCase(m analysis.Multi) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s   Cross-server timeline   %ds window\n\n", t.ink(81, "PiperRoot"), m.WindowSeconds)
	fmt.Fprintf(&b, "%-25s %10s %9s %9s %10s\n", "Host", "Correction", "Issues", "Unparsed", "Acquisition")
	for _, h := range m.Hosts {
		state := "Sealed"
		if h.Partial {
			state = "Partial"
		}
		fmt.Fprintf(&b, "%-25s %+9ds %9d %9d %10s\n", d.Clip(d.Safe(h.Host), 25), h.ClockCorrectionSeconds, h.Issues, h.Unknown, state)
	}
	fmt.Fprintf(&b, "\n%d events   %d undated   %s\n", m.Events, m.Undated, t.ink(221, fmt.Sprintf("%d investigative links", m.Links)))
	fmt.Fprintf(&b, "Requests %d   Sessions %d   SSH %d   File hashes %d\n", m.ByKey["request_id"], m.ByKey["session"], m.ByKey["ssh_account_ip"], m.ByKey["file_sha256"])
	fmt.Fprintln(&b, "Inspect links.jsonl alongside timeline.jsonl. Verify clocks and source identity.")
	fmt.Fprintf(&b, "\nRetain report SHA-256 independently  %s", m.ReportPin)
	return b.String()
}

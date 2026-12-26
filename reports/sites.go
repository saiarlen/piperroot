package reports

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"piperroot/discovery"
	"piperroot/internal/analysis"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/nginx"
	tl "piperroot/internal/timeline"
)

type SiteReport struct {
	Host, OS, Directory string
	Dry, Partial        bool
	Sites               []Website
	Services, Databases []string
	DatabaseLogs        string
	Unassigned          int
}

type Website struct {
	Name, Result, Files, Database string
	Roots                         []string
	Logs                          []LogResult
	Alerts                        []SiteAlert
	IPs                           []IPResult
	Findings                      int
}

type LogResult struct {
	Path, State string
	Parsed      int
}

type SiteAlert struct {
	Title, Evidence, Path, IP, Response, Next string
}

type IPResult struct {
	IP   string
	Hits int
}

func NewSiteReport(inv *discovery.Inventory, dry bool, checks map[string]string) SiteReport {
	report := SiteReport{Host: d.Safe(inv.Host), OS: d.Safe(inv.OS), Dry: dry}
	for _, service := range inv.Services {
		name := d.Safe(service.Name)
		if name != "" && !slices.Contains(report.Services, name) {
			report.Services = append(report.Services, name)
		}
		if engine := service.Database(); engine != "" && !slices.Contains(report.Databases, engine) {
			report.Databases = append(report.Databases, engine)
		}
	}
	slices.Sort(report.Services)
	slices.Sort(report.Databases)
	if dry {
		report.DatabaseLogs = "No standard MySQL or MariaDB log location found"
		for path, state := range checks {
			if state == "available" && strings.HasPrefix(path, "var/log/") &&
				(strings.Contains(path, "/mysql") || strings.Contains(path, "/mariadb")) {
				report.DatabaseLogs = "MySQL or MariaDB log location available"
				break
			}
		}
	}
	for _, site := range inv.Sites {
		if !nginx.IsConfig(strings.TrimPrefix(site.Config, "/")) {
			continue
		}
		row := Website{Name: d.Safe(site.Name), Result: "Waiting", Database: "Database not linked", Files: "Files not checked"}
		for _, root := range site.Roots {
			row.Roots = append(row.Roots, d.Safe(root))
		}
		if len(site.Databases) > 0 {
			row.Database = d.Safe(strings.Join(site.Databases, ", "))
		}
		for _, log := range site.Logs {
			state := checks[strings.TrimPrefix(log, "/")]
			if state == "" {
				state = "Not checked"
			}
			row.Logs = append(row.Logs, LogResult{Path: d.Safe(log), State: state})
		}
		if dry {
			row.Result = "Preview"
		}
		report.Sites = append(report.Sites, row)
	}
	return report
}

func BuildSiteReport(ctx context.Context, db *sql.DB, s analysis.Summary, inv *discovery.Inventory, dir string) (SiteReport, error) {
	report := NewSiteReport(inv, false, nil)
	report.Directory, report.Partial = dir, s.Case.Partial
	byName := make(map[string]*Website, len(report.Sites))
	access := make(map[string][]string, len(report.Sites))
	coverage := make(map[string]analysis.Coverage)
	logSites := make(map[string][]*Website)
	for i := range report.Sites {
		site := &report.Sites[i]
		byName[site.Name] = site
		for _, log := range site.Logs {
			path := strings.TrimPrefix(log.Path, "/")
			coverage[path] = analysis.Coverage{}
			logSites[path] = append(logSites[path], site)
		}
	}
	for _, site := range inv.Sites {
		for _, log := range site.AccessLogs {
			access[d.Safe(site.Name)] = append(access[d.Safe(site.Name)], d.Safe(log))
		}
	}
	fileCount := make(map[string]int)
	fileGaps := make(map[string]bool)
	dbRecords := 0
	err := analysis.Sources(ctx, db, analysis.Filter{}, false, func(c analysis.Coverage) error {
		if _, ok := coverage[c.Path]; ok {
			coverage[c.Path] = c
		}
		base := discovery.LogBase(c.Path)
		if base != c.Path && len(logSites[base]) != 0 {
			coverage[c.Path] = c
			for _, site := range logSites[base] {
				site.Logs = append(site.Logs, LogResult{Path: "/" + c.Path})
			}
		}
		site := inv.SiteFor(tl.Event{Source: c.Path})
		if row := byName[site]; row != nil {
			for _, root := range row.Roots {
				prefix := strings.TrimPrefix(root, "/")
				if c.Path == prefix || strings.HasPrefix(c.Path, prefix+"/") {
					switch c.Collection {
					case "captured", "empty", "partial":
						fileCount[site]++
					}
					fileGaps[site] = fileGaps[site] || c.Issue != "" && c.Collection != "captured"
					break
				}
			}
		}
		if (c.Engine == "MySQL" || c.Engine == "MariaDB") && strings.HasPrefix(c.Path, "var/log/") {
			dbRecords += c.Parsed
		}
		return nil
	})
	if err != nil {
		return report, err
	}
	report.DatabaseLogs = "No MySQL or MariaDB log records parsed"
	if dbRecords > 0 {
		report.DatabaseLogs = fmt.Sprintf("%d MySQL or MariaDB log records parsed across the server", dbRecords)
	}
	for i := range report.Sites {
		site := &report.Sites[i]
		if fileCount[site.Name] > 0 {
			site.Files = fmt.Sprintf("%d site files collected", fileCount[site.Name])
			if fileGaps[site.Name] {
				site.Files += " with gaps"
			}
		}
		accessParsed, missing := false, false
		for j := range site.Logs {
			log := &site.Logs[j]
			c := coverage[strings.TrimPrefix(log.Path, "/")]
			log.Parsed = c.Parsed
			switch {
			case c.Path == "":
				log.State = "Not collected"
			case c.Issue != "":
				log.State = d.Clip(c.Issue, 150)
			case c.Unknown > 0:
				log.State = fmt.Sprintf("%d records unrecognized", c.Unknown)
			case c.Parsed > 0:
				log.State = "Checked"
			case c.Collection == "empty":
				log.State = "Empty"
			default:
				log.State = "No readable records"
			}
			missing = missing || c.Collection != "empty" && log.State != "Checked"
			accessParsed = accessParsed || c.Parsed > 0 &&
				(slices.Contains(access[site.Name], log.Path) || slices.Contains(access[site.Name], discovery.LogBase(log.Path)))
		}
		site.Result = "No findings to review"
		if missing || !accessParsed || fileGaps[site.Name] || fileCount[site.Name] == 0 {
			site.Result = "Check incomplete"
		}
	}
	dbBySite := make(map[string]int)
	err = analysis.Query(ctx, db, analysis.Filter{Module: "database"}, true, func(f tl.Finding) error {
		e := f.Event
		if e.Parsed && e.Fields["engine"] != "" && e.Fields["statement_count"] != "" && e.Fields["parse_warning"] == "" {
			dbBySite[e.Fields["site"]]++
		}
		return nil
	})
	if err != nil {
		return report, err
	}
	for i := range report.Sites {
		site := &report.Sites[i]
		if n := dbBySite[site.Name]; n > 0 {
			site.Database += fmt.Sprintf(" / %d statement records linked", n)
		} else {
			site.Database += " / No statement records linked"
		}
	}
	err = analysis.Query(ctx, db, analysis.Filter{PriorityOrder: true}, false, func(f tl.Finding) error {
		r, e := f.Rule, f.Event
		if r.Status == d.Insufficient || (r.Severity != "HIGH" && r.Severity != "CRITICAL" && r.Status != d.Attempt) {
			return nil
		}
		site := byName[e.Fields["site"]]
		if site == nil {
			report.Unassigned++
			return nil
		}
		site.Findings++
		if site.Result == "Check incomplete" {
			site.Result = "Review needed / Check incomplete"
		} else if site.Result == "No findings to review" {
			site.Result = "Review needed"
		}
		status := "Suspicious activity"
		if r.Status == d.Attempt {
			status = "Attack attempt observed"
		} else if r.Status == d.Strong {
			status = "Corroborating evidence"
		}
		if len(site.Alerts) < 16 {
			source := e.Source
			if e.Line > 0 {
				source += " (record " + strconv.Itoa(e.Line) + ")"
			}
			a := SiteAlert{
				Title: d.Clip(d.Safe(r.Description), 160), Evidence: status,
				Path: d.Clip(d.Safe(source), 300), Next: d.Clip(d.Safe(r.Next), 240),
			}
			if e.Module == "web" {
				a.IP, a.Response = d.Safe(e.Fields["ip"]), d.Safe(e.Fields["status"])
			}
			site.Alerts = append(site.Alerts, a)
		}
		if ip := e.Fields["ip"]; e.Module == "web" && ip != "" {
			if j := slices.IndexFunc(site.IPs, func(row IPResult) bool { return row.IP == ip }); j >= 0 {
				site.IPs[j].Hits++
			} else if len(site.IPs) < 24 {
				site.IPs = append(site.IPs, IPResult{IP: ip, Hits: 1})
			}
		}
		return nil
	})
	return report, err
}

func (r SiteReport) Text() string {
	var out strings.Builder
	fmt.Fprintf(&out, "PiperRoot\n%s\n\n", r.Host)
	if r.Partial {
		out.WriteString("Some checks were incomplete. See the coverage listed for each site.\n")
	}
	if r.DatabaseLogs != "" {
		fmt.Fprintln(&out, r.DatabaseLogs)
	}
	if len(r.Databases) > 0 {
		fmt.Fprintln(&out, "Database services detected", strings.Join(r.Databases, ", "))
	}
	if len(r.Services) > 0 {
		fmt.Fprintln(&out, "Services and processes detected", strings.Join(r.Services, ", "))
	}
	if r.Unassigned > 0 {
		fmt.Fprintf(&out, "Server-wide findings to review in all-findings.csv  %d\n", r.Unassigned)
	}
	for _, site := range r.Sites {
		fmt.Fprintf(&out, "\n%s\n%s\n", site.Name, strings.Join(site.Detail(), "\n"))
	}
	return out.String()
}

func (s Website) Detail() []string {
	lines := []string{s.Result, s.Files, s.Database, ""}
	if len(s.Logs) == 0 {
		lines = append(lines, "No site log path identified")
	}
	for _, log := range s.Logs {
		line := log.Path + "  " + log.State
		if log.Parsed > 0 {
			line += fmt.Sprintf(" (%d parsed)", log.Parsed)
		}
		lines = append(lines, line)
	}
	if len(s.Logs) > 0 {
		lines = append(lines, "")
	}
	for _, alert := range s.Alerts {
		lines = append(lines, alert.Evidence+"  "+alert.Title, alert.Path)
		if alert.IP != "" {
			lines = append(lines, "Request IP "+alert.IP+"  HTTP response "+alert.Response)
		}
		lines = append(lines, alert.Next, "")
	}
	if s.Findings > len(s.Alerts) {
		lines = append(lines, fmt.Sprintf("Showing %d of %d findings. See all-findings.csv.", len(s.Alerts), s.Findings))
	}
	if len(s.IPs) > 0 {
		lines = append(lines, "Suspicious request IPs (matching rules)")
		for _, row := range s.IPs {
			lines = append(lines, fmt.Sprintf("%s  %d", row.IP, row.Hits))
		}
	}
	return lines
}

func LoadSiteReport(dir string) (SiteReport, error) {
	var report SiteReport
	f, err := ev.Open(dir, "site-report.json", false)
	if err != nil {
		return report, err
	}
	defer f.Close()
	err = json.NewDecoder(io.LimitReader(f, 32<<20)).Decode(&report)
	report.Directory = filepath.Clean(dir)
	return report, err
}

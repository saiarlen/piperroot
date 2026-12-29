package reports

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"maps"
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
	CoverageNote        string `json:",omitempty"`
	Unassigned          int
}

type Website struct {
	Name, Result, Files, Database string
	Assessment                    string           `json:",omitempty"`
	Gaps                          []string         `json:",omitempty"`
	SQLRequests                   *RequestOutcomes `json:",omitempty"`
	Roots                         []string
	BackendOffline                bool `json:",omitempty"`
	Logs                          []LogResult
	Alerts                        []SiteAlert
	IPs                           []IPResult
	Findings                      int
}

type RequestOutcomes struct {
	Total, Forbidden, NotFound, Redirected, Success, Other, Unknown int
}

func (r *RequestOutcomes) merge(other RequestOutcomes) {
	r.Total += other.Total
	r.Forbidden += other.Forbidden
	r.NotFound += other.NotFound
	r.Redirected += other.Redirected
	r.Success += other.Success
	r.Other += other.Other
	r.Unknown += other.Unknown
}

func (r *RequestOutcomes) add(status string) {
	r.Total++
	code, _ := strconv.Atoi(status)
	switch {
	case code == 403:
		r.Forbidden++
	case code == 404:
		r.NotFound++
	case code >= 200 && code < 300:
		r.Success++
	case code >= 300 && code < 400:
		r.Redirected++
	case code >= 100 && code < 600:
		r.Other++
	default:
		r.Unknown++
	}
}

func (r RequestOutcomes) responses() string {
	var parts []string
	for _, outcome := range []struct {
		count int
		label string
	}{
		{r.Forbidden, "forbidden"}, {r.NotFound, "not found"}, {r.Redirected, "redirected"},
		{r.Success, "returned HTTP 2xx"}, {r.Other, "other responses"}, {r.Unknown, "response unknown"},
	} {
		if outcome.count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", outcome.count, outcome.label))
		}
	}
	return strings.Join(parts, ", ") + "."
}

type LogResult struct {
	Path, State string
	Parsed      int
	Shared      bool `json:",omitempty"`
}

type SiteAlert struct {
	Title, Evidence, Path, IP, Response, Next string
	Severity                                  string `json:",omitempty"`
}

func (a SiteAlert) priority() int {
	switch {
	case a.Severity == "CRITICAL":
		return 0
	case a.Evidence == "Corroborating evidence":
		return 1
	default:
		return 2
	}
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
	logUsers := make(map[string]int)
	for _, site := range inv.Sites {
		for _, log := range site.Logs {
			logUsers[log]++
		}
	}
	for _, site := range inv.Sites {
		if !nginx.IsConfig(strings.TrimPrefix(site.Config, "/")) {
			continue
		}
		row := Website{Name: d.Safe(site.Name), Result: "Waiting", Database: "No database identified for this site", Files: "Files not checked"}
		row.BackendOffline = len(site.OfflineBackends) != 0
		for _, target := range site.OfflineBackends {
			row.Gaps = append(row.Gaps, "Backend offline at "+d.Safe(target)+" (no local listener found).")
		}
		for _, target := range site.UnresolvedBackends {
			row.Gaps = append(row.Gaps, "Could not verify the local app files behind "+d.Safe(target)+".")
		}
		for _, root := range site.Roots {
			row.Roots = append(row.Roots, d.Safe(root))
		}
		if len(site.Databases) > 0 {
			row.Database = "Detected databases  " + d.Safe(strings.Join(site.Databases, ", "))
		}
		for _, log := range site.Logs {
			state := checks[strings.TrimPrefix(log, "/")]
			if state == "" {
				state = "Not checked"
			}
			shared := logUsers[log] > 1 || slices.Contains(site.InheritedLogs, log)
			row.Logs = append(row.Logs, LogResult{Path: d.Safe(log), State: state, Shared: shared})
		}
		if dry {
			row.Result = "Preview"
			if row.BackendOffline {
				row.Result = "Backend offline"
			}
		}
		report.Sites = append(report.Sites, row)
	}
	return report
}

func BuildSiteReport(ctx context.Context, db *sql.DB, s analysis.Summary, inv *discovery.Inventory, dir string) (SiteReport, error) {
	return buildSiteReport(ctx, indexedRows(db, s.Case.ReportOnly), s, inv, dir)
}

func buildSiteReport(ctx context.Context, rows reportRows, s analysis.Summary, inv *discovery.Inventory, dir string) (SiteReport, error) {
	report := NewSiteReport(inv, false, nil)
	report.Directory, report.Partial = dir, s.Case.Partial
	if s.ReportLimited {
		report.CoverageNote = "Report storage filled up. These results cover the saved batches."
	} else if s.IndexLimited {
		report.CoverageNote = "The analysis storage limit interrupted the scan."
	}
	byName := make(map[string]*Website, len(report.Sites))
	access := make(map[string][]string, len(report.Sites))
	coverage := make(map[string]analysis.Coverage)
	logSites := make(map[string][]*Website)
	sharedLogs := make(map[string]bool)
	type fileCoverage struct {
		checked, gaps int
		firstGap      string
	}
	mergeFiles := func(total, part *fileCoverage) {
		total.checked += part.checked
		total.gaps += part.gaps
		if total.firstGap == "" {
			total.firstGap = part.firstGap
		}
	}
	rootCoverage := make(map[string]*fileCoverage)
	for i := range report.Sites {
		site := &report.Sites[i]
		byName[site.Name] = site
		if report.CoverageNote != "" {
			site.Gaps = append(site.Gaps, report.CoverageNote)
		}
		for _, log := range site.Logs {
			path := strings.TrimPrefix(log.Path, "/")
			coverage[path] = analysis.Coverage{}
			logSites[path] = append(logSites[path], site)
			sharedLogs[path] = log.Shared
		}
		for _, root := range site.Roots {
			rootCoverage[strings.TrimPrefix(root, "/")] = &fileCoverage{}
		}
	}
	for _, site := range inv.Sites {
		for _, log := range site.AccessLogs {
			access[d.Safe(site.Name)] = append(access[d.Safe(site.Name)], d.Safe(log))
		}
	}
	dbRecords := 0
	err := rows.coverage(ctx, false, func(c analysis.Coverage) error {
		if _, ok := coverage[c.Path]; ok {
			coverage[c.Path] = c
		}
		base := discovery.LogBase(c.Path)
		if base != c.Path && len(logSites[base]) != 0 {
			coverage[c.Path] = c
			for _, site := range logSites[base] {
				site.Logs = append(site.Logs, LogResult{Path: "/" + c.Path, Shared: sharedLogs[base]})
			}
		}
		if _, isLog := coverage[c.Path]; !isLog {
			for dir := c.Path; dir != "." && dir != "/"; dir = filepath.Dir(dir) {
				files := rootCoverage[dir]
				if files == nil {
					continue
				}
				switch c.Collection {
				case "captured", "empty", "partial":
					files.checked++
				}
				if c.Collection == "partial" || c.Issue != "" && c.Collection != "captured" {
					files.gaps++
					if files.firstGap == "" {
						reason := coverageReason(c)
						if reason == "" {
							reason = "Only part of the file was available"
						}
						files.firstGap = fmt.Sprintf("%s (%s)", d.Clip(filepath.Base(c.Path), 70), d.Clip(reason, 100))
					}
				}
				break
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
	// Files count once at the nearest root. Roll that coverage into enclosing
	// roots so a nested alias does not hide files from a site's document root.
	for _, dir := range slices.Backward(slices.Sorted(maps.Keys(rootCoverage))) {
		for parent := filepath.Dir(dir); parent != "." && parent != "/"; parent = filepath.Dir(parent) {
			if row := rootCoverage[parent]; row != nil {
				mergeFiles(row, rootCoverage[dir])
				break
			}
		}
	}
	for i := range report.Sites {
		site := &report.Sites[i]
		var files fileCoverage
		roots := make(map[string]bool, len(site.Roots))
		for _, root := range site.Roots {
			roots[strings.TrimPrefix(root, "/")] = true
		}
	rootLoop:
		for _, root := range site.Roots {
			dir := strings.TrimPrefix(root, "/")
			for parent := filepath.Dir(dir); parent != "." && parent != "/"; parent = filepath.Dir(parent) {
				if roots[parent] {
					continue rootLoop
				}
			}
			mergeFiles(&files, rootCoverage[dir])
		}
		if files.checked > 0 {
			site.Files = fmt.Sprintf("%d site files checked", files.checked)
		} else if len(site.Roots) == 0 {
			site.Gaps = append(site.Gaps, "No website folder was identified.")
		} else {
			site.Gaps = append(site.Gaps, "No site files could be checked.")
		}
		if n := files.gaps; n > 0 {
			reason := fmt.Sprintf("%d site files had coverage gaps, including %s.", n, files.firstGap)
			if n == 1 {
				reason = fmt.Sprintf("Site file check incomplete for %s.", files.firstGap)
			}
			site.Gaps = append(site.Gaps, reason)
		}
		accessParsed, sharedAccessParsed, logGaps := false, false, 0
		firstLogGap := ""
		for j := range site.Logs {
			log := &site.Logs[j]
			c := coverage[strings.TrimPrefix(log.Path, "/")]
			log.Parsed = c.Parsed
			switch {
			case c.Path == "":
				log.State = "Not collected"
			case c.Collection == "empty" && (c.Issue == "" || c.Issue == "no log records available"):
				log.State = "Empty"
			case c.Collection == "partial" && c.Issue == "":
				log.State = "Only part of this log was collected"
			case c.Issue != "":
				log.State = d.Clip(coverageReason(c), 150)
			case c.Unknown > 0:
				log.State = fmt.Sprintf("%d records could not be read", c.Unknown)
			case c.Parsed > 0:
				log.State = "Checked"
			default:
				log.State = "No readable records"
			}
			if log.State != "Empty" && log.State != "Checked" {
				logGaps++
				if firstLogGap == "" {
					firstLogGap = fmt.Sprintf("%s (%s)", d.Clip(filepath.Base(log.Path), 70), log.State)
				}
			}
			if c.Parsed > 0 && (slices.Contains(access[site.Name], log.Path) || slices.Contains(access[site.Name], discovery.LogBase(log.Path))) {
				accessParsed = accessParsed || !log.Shared || c.NginxRequestSites[site.Name]
				sharedAccessParsed = sharedAccessParsed || log.Shared
			}
		}
		switch {
		case len(access[site.Name]) == 0:
			site.Gaps = append(site.Gaps, "No request log was configured for this site.")
		case !accessParsed && sharedAccessParsed:
			site.Gaps = append(site.Gaps, "Request logs are shared. Only records that identify this site can be linked to it.")
		case !accessParsed:
			site.Gaps = append(site.Gaps, "No requests could be read from the configured logs.")
		}
		if logGaps > 0 {
			reason := fmt.Sprintf("%d web logs had coverage gaps, including %s.", logGaps, firstLogGap)
			if logGaps == 1 {
				reason = fmt.Sprintf("Web log check incomplete for %s.", firstLogGap)
			}
			site.Gaps = append(site.Gaps, reason)
		}
	}
	totals, err := rows.siteTotals(ctx)
	if err != nil {
		return report, err
	}
	dbExpected := make(map[string]bool)
	for _, site := range inv.Sites {
		dbExpected[d.Safe(site.Name)] = len(site.Databases) > 0
	}
	attempts, corroborating := make(map[string]int), make(map[string]int)
	err = rows.findings(ctx, func(f tl.Finding) error {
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
		if r.Status == d.Attempt {
			attempts[site.Name]++
		}
		if r.Status == d.Strong {
			corroborating[site.Name]++
		}
		status := "Suspicious activity"
		if r.Status == d.Attempt {
			status = "Attack attempt observed"
		} else if r.Status == d.Strong {
			status = "Corroborating evidence"
		}
		alert := SiteAlert{Evidence: status, Severity: r.Severity}
		slot := slices.IndexFunc(site.Alerts, func(current SiteAlert) bool { return current.priority() > alert.priority() })
		if slot < 0 {
			slot = len(site.Alerts)
		}
		if slot < 16 {
			source := e.Source
			if e.Line > 0 {
				source += " (record " + strconv.Itoa(e.Line) + ")"
			}
			alert.Title = d.Clip(d.Safe(r.Description), 160)
			alert.Path = d.Clip(d.Safe(source), 300)
			alert.Next = d.Clip(d.Safe(r.Next), 240)
			if e.Module == "web" {
				alert.IP, alert.Response = d.Safe(e.Fields["ip"]), d.Safe(e.Fields["status"])
			}
			site.Alerts = slices.Insert(site.Alerts, slot, alert)
			site.Alerts = site.Alerts[:min(len(site.Alerts), 16)]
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
	if err != nil {
		return report, err
	}
	for i := range report.Sites {
		site := &report.Sites[i]
		if count, ok := totals.requests[site.Name]; ok {
			site.SQLRequests = &count
		}
		if n := totals.databases[site.Name]; n > 0 {
			statementCoverage := fmt.Sprintf("%d database statement records linked to this site", n)
			if dbExpected[site.Name] {
				site.Database += " / " + statementCoverage
			} else {
				site.Database = statementCoverage
			}
		} else if dbExpected[site.Name] || site.SQLRequests != nil {
			site.Gaps = append(site.Gaps, "Database statements could not be linked to this site.")
		}
		site.Assessment = "No compromise confirmed by this scan."
		switch {
		case corroborating[site.Name] > 0:
			site.Assessment = fmt.Sprintf("%d findings are supported by related evidence and need review.", corroborating[site.Name])
			site.Result = "Review needed"
		case site.Findings == 0:
			site.Result = "No findings to review"
		case site.Findings == attempts[site.Name]:
			site.Result = "Attack attempts seen"
		default:
			site.Result = "Review needed"
		}
		if len(site.Gaps) > 0 {
			if site.Findings == 0 {
				site.Result = "Check incomplete"
			} else {
				site.Result += " / Check incomplete"
			}
		}
		if site.BackendOffline {
			if site.Findings == 0 {
				site.Result = "Backend offline / Check incomplete"
			} else {
				site.Result += " / Backend offline"
			}
		}
	}
	return report, nil
}

var logIssueLabels = strings.NewReplacer(
	"timestamp discontinuity", "Gap or reversal in log timestamps",
	"no log records available", "No log records available",
	"record size limit", "Some log entries exceeded the size limit",
	"outside site log locations", "Log path outside the scanned locations",
)

func coverageReason(c analysis.Coverage) string {
	switch {
	case c.Collection == "missing" || strings.Contains(c.Issue, "no such file or directory"):
		return "File was missing"
	case c.Collection == "permission denied":
		return "Permission to read this file was denied"
	case c.Collection == "size limit":
		return "File exceeded the scan size limit"
	case c.Issue == "mount boundary":
		return "File was on a volume outside the scan"
	}
	return logIssueLabels.Replace(c.Issue)
}

func (r SiteReport) Text() string {
	var out strings.Builder
	fmt.Fprintf(&out, "PiperRoot\n%s\n\n", r.Host)
	if r.CoverageNote != "" {
		fmt.Fprintln(&out, r.CoverageNote)
	} else if r.Partial {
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
	lines := []string{s.Result}
	if s.Assessment != "" {
		lines = append(lines, s.Assessment)
	}
	if r := s.SQLRequests; r != nil {
		requests := "requests"
		if r.Total == 1 {
			requests = "request"
		}
		lines = append(lines, "", fmt.Sprintf("%d %s matched SQL injection patterns.", r.Total, requests), r.responses(), "Database impact remains unverified.")
	}
	if len(s.Gaps) > 0 {
		lines = append(lines, "", "Why checks were incomplete")
		for _, reason := range s.Gaps {
			lines = append(lines, "• "+reason)
		}
	}
	lines = append(lines, "", s.Files, s.Database)
	if len(s.Roots) > 0 {
		lines = append(lines, "", "Site and app paths")
		lines = append(lines, s.Roots...)
	}
	lines = append(lines, "")
	if len(s.Logs) == 0 {
		lines = append(lines, "No site log path identified")
	} else {
		lines = append(lines, "Web and app logs")
	}
	for _, log := range s.Logs {
		line := log.Path + "  " + log.State
		if log.Shared && log.Parsed > 0 {
			line += fmt.Sprintf(" (%d parsed from the shared log)", log.Parsed)
		} else if log.Shared {
			line += " (shared log)"
		} else if log.Parsed > 0 {
			line += fmt.Sprintf(" (%d parsed)", log.Parsed)
		}
		lines = append(lines, line)
	}
	if len(s.Logs) > 0 {
		lines = append(lines, "")
	}
	if len(s.Alerts) > 0 {
		lines = append(lines, "Findings to review")
	}
	for _, alert := range s.Alerts {
		title := alert.Evidence
		if alert.Severity == "CRITICAL" {
			title = "Critical finding"
		}
		lines = append(lines, title+"  "+alert.Title, alert.Path)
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

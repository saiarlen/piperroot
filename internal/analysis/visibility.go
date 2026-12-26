package analysis

import (
	"fmt"
	"path"
	"strings"
	"time"

	"piperroot/configs"
	af "piperroot/internal/antiforensics"
	"piperroot/internal/database"
	ev "piperroot/internal/evidence"
	osfmt "piperroot/internal/operating_system"
	tl "piperroot/internal/timeline"
)

// Reconcile sealed selections and explicit mappings, never directory guesses.
// Archive members cannot satisfy a request for a filesystem object.
func selections(acquired, analysis configs.Config) map[string]bool {
	selected := map[string]bool{}
	for _, c := range []configs.Config{acquired, analysis} {
		if c.ExactFiles {
			for _, p := range c.Paths {
				selected[strings.TrimPrefix(p, "/")] = true
			}
		}
		for p := range c.LogSources {
			selected[p] = true
		}
	}
	return selected
}

func (o Options) source(p string) Coverage {
	base := strings.TrimSuffix(strings.ToLower(p), ".gz")
	c := Coverage{Path: p, Module: tl.Scope("/"+base, nil)}
	if group := o.Config.SourceScopes[p]; group != "" {
		c.ScopeID = tl.Session("source-scope:" + group)
	}
	if m, ok := o.Config.LogSources[p]; ok {
		c.Module = m.Module
		c.ExpectedEngine = m.Engine
	} else if osfmt.Accounting(base) {
		c.Module = "authentication"
	} else if database.MariaAuditFile(base) || database.NativeLogName(base) {
		c.Module = "database"
	} else if strings.HasSuffix(base, ".pcap") {
		c.Module = "network"
	} else if strings.HasSuffix(base, ".tar") || strings.HasSuffix(base, ".tgz") {
		c.Module = "archive"
	}
	return c
}

func (c *Coverage) collected(a ev.Artifact) {
	c.Collected = a.Collected
	content := a.Object != "" || a.Deferred && a.Issue == ""
	switch {
	case content && (a.Issue != "" || a.Collected != a.Size):
		c.Collection = "partial"
	case content && a.Collected == 0:
		c.Collection = "empty"
	case content:
		c.Collection = "captured"
	case a.Issue == "":
		c.Collection = "metadata"
		c.Module = "filesystem"
	default:
		c.Collection = "skipped"
		switch a.SkipReason {
		case "size limit", "missing", "permission denied", "unsafe or unavailable", "metadata only":
			c.Collection = a.SkipReason
		}
	}
}

func (s *Summary) selected(c *Coverage) {
	c.Requested = true
	s.RequestedSources++
	if c.Collection == "absent from manifest" {
		s.AbsentSources++
	}
	if c.Collected == 0 {
		s.WithoutContent++
		if c.Issue == "" {
			c.warn("no source content available")
		}
	}
}

func (s *Summary) warnSelections() {
	if s.WithoutContent > 0 {
		s.Warnings = append(s.Warnings, fmt.Sprintf("%d of %d requested sources have no acquired content, including %d absent from the manifest. Check source coverage before drawing conclusions.", s.WithoutContent, s.RequestedSources, s.AbsentSources))
	}
}

func logPath(base string) bool {
	name := path.Base(base)
	return strings.Contains(name, ".log") || strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".ndjson") || strings.HasSuffix(name, ".csv") || name == "mysql.binlog-events.tsv" || base == "var/log/secure" || base == "var/log/messages" || base == "var/log/syslog" || name == "access_log" || name == "error_log"
}

// Intervals describe adjacent dated observations in input order. They are
// not proof of missing events. Keep the count even after the detail cap.
type Interval struct {
	PreviousUTC, CurrentUTC   string
	PreviousLine, CurrentLine int
	Direction                 string
	Inferred                  bool `json:",omitempty"`
}

type datedRecord struct {
	stamp    string
	line     int
	inferred bool
}

func (c *Coverage) interval(last *datedRecord, e *tl.Event, hours int) {
	if e.Time == "" || e.Header || e.Module == "source" || !e.Parsed || e.Fields["parse_warning"] != "" {
		return
	}
	now, err := time.Parse(tl.Layout, e.Time)
	if err != nil {
		return
	}
	current := datedRecord{e.Time, e.Line, e.Fields["time_basis"] != ""}
	if last.stamp != "" {
		prev, _ := time.Parse(tl.Layout, last.stamp)
		delta := now.Sub(prev)
		if delta.Hours() > float64(hours) || delta < -time.Hour {
			e.Hits = append(e.Hits, af.Gap("Extended interval or reversed timestamps within source"))
			c.warn("timestamp discontinuity")
			c.Discontinuities++
			if len(c.Intervals) < 32 {
				direction := "forward"
				if delta < 0 {
					direction = "reversed"
				}
				c.Intervals = append(c.Intervals, Interval{last.stamp, current.stamp, last.line, current.line, direction, last.inferred || current.inferred})
			} else {
				c.OmittedIntervals++
			}
		}
	}
	*last = current
}

// WriterCoverage partitions successful write records by object policy
// disposition. Unknown outcomes and failures never qualify for a decision.
type WriterCoverage struct {
	Listed, Unlisted, InsufficientIdentity, Unassessed int
}

// MongoCoverage records diagnostic observations, never SQL or audit
// statements. Counts describe the log, not the total server workload.
type MongoCoverage struct {
	Clients, Internal, Unsupported, Commands, Metadata int
	Finds, Inserts, Updates, Deletes, Schema           int
	EmptyMultiSelectors, ZeroModified                  int
}

func observeMongo(c **MongoCoverage, e tl.Event) {
	if e.Module != "database" || e.Fields["engine"] != "MongoDB" || e.Fields["mongo_type"] == "" {
		return
	}
	if *c == nil {
		*c = &MongoCoverage{}
	}
	counts := *c
	switch e.Fields["mongo_type"] {
	case "command":
		counts.Commands++
	case "metadata":
		counts.Metadata++
	case "internal":
		counts.Internal++
	case "unsupported":
		counts.Unsupported++
	case "client":
		counts.Clients++
		switch e.Fields["operation"] {
		case "FIND":
			counts.Finds++
		case "UPDATE":
			counts.Updates++
			if e.Fields["documents_modified"] == "0" && e.Fields["documents_upserted"] == "0" {
				counts.ZeroModified++
			}
		case "DELETE":
			counts.Deletes++
		case "INSERT":
			counts.Inserts++
		case "CREATE INDEX", "DROP INDEX", "DROP COLLECTION":
			counts.Schema++
		}
		if e.Fields["selector_scope"] != "" {
			counts.EmptyMultiSelectors++
		}
	}
}

// Protocol records can describe setup without an execution. Duration
// messages alone never establish success or imply a row count.
type PGProtocolCoverage struct {
	Parse, Bind, ParseErrors, BindErrors             int
	Execute, ExecuteDuration, Duration, LinkedErrors int
}

// SQLCoverage counts records, not executions. A batch contributes one record.
// Outcome and affected counts describe the source report before any rollback.
type SQLCoverage struct {
	Records, Successful, Failed, UnknownOutcome int
	Batches, WriteAttempts, MeasuredWrites      int
	LinkedSubmissions, UnmeasuredUpdatesDeletes int
	WriterPolicy                                *WriterCoverage     `json:",omitempty"`
	PGPairingLimited                            int                 `json:",omitempty"`
	PGProtocol                                  *PGProtocolCoverage `json:",omitempty"`
}

func (s *SQLCoverage) observe(f map[string]string) {
	if phase := f["pg_phase"]; phase != "" {
		if s.PGProtocol == nil {
			s.PGProtocol = &PGProtocolCoverage{}
		}
		p := s.PGProtocol
		switch phase {
		case "parse":
			p.Parse++
			if f["outcome"] == "failure" {
				p.ParseErrors++
			}
		case "bind":
			p.Bind++
			if f["outcome"] == "failure" {
				p.BindErrors++
			}
		case "duration":
			p.Duration++
		case "execute_duration":
			p.ExecuteDuration++
		case "execute":
			p.Execute++
			if f["failure_line"] != "" {
				p.LinkedErrors++
			}
		}
	}
	if f["statement_count"] == "" {
		return
	}
	s.Records++
	switch f["outcome"] {
	case "success":
		s.Successful++
	case "failure":
		s.Failed++
	default:
		s.UnknownOutcome++
	}
	if f["pg_pairing_limit"] != "" {
		s.PGPairingLimited++
	}
	if f["failure_line"] != "" {
		s.LinkedSubmissions++
		return
	}
	switch f["operation"] {
	case "BATCH":
		s.Batches++
	case "UPDATE", "DELETE", "INSERT", "MERGE", "REPLACE":
		s.WriteAttempts++
		if f["outcome"] == "success" {
			if s.WriterPolicy == nil {
				s.WriterPolicy = &WriterCoverage{}
			}
			switch f["object_policy"] {
			case "listed write":
				s.WriterPolicy.Listed++
			case "unlisted write":
				s.WriterPolicy.Unlisted++
			case "insufficient identity":
				s.WriterPolicy.InsufficientIdentity++
			default:
				s.WriterPolicy.Unassessed++
			}
		}
	}
	switch f["impact_basis"] {
	case "all rows reported", "at least 90 percent of reported rows", "partial or zero affected rows":
		s.MeasuredWrites++
	default:
		if (f["operation"] == "UPDATE" || f["operation"] == "DELETE") && f["outcome"] != "failure" {
			s.UnmeasuredUpdatesDeletes++
		}
	}
}

// Unattributed damage can hide identity reuse, rollback or disconnects for
// any session. Tag records before sorting by session so a missing key cannot
// silently remove the boundary. A valid interleaved session is not damage.
func continuity(e *tl.Event, boundary *int) {
	if e.Module == "database" || e.Module == "authentication" {
		e.AfterGapLine = *boundary
	}
	// A valid catalog row may be undated. Membership describes a snapshot,
	// independent of wall-clock order. Malformed rows still split the graph.
	catalog := e.Module == "database" && strings.HasPrefix(e.Action, "metadata.") && database.CatalogEngine(e.Source) != ""
	if e.Header || !e.Parsed || e.Fields["parse_warning"] != "" || e.Module == "database" && (e.Time == "" && !catalog || e.Fields["statement_count"] != "" && e.Fields["db_session"] == "") {
		*boundary = e.Line
	}
}

// MySQLDiagnosticCoverage counts records in diagnostic files only.
// A general or audit entry can refer to the same attempted connection.
type MySQLDiagnosticCoverage struct {
	LoginDenied, SchemaDenied, Aborted, Ready, Stopped, AuditStarted, AuditStopped, Other, Unsupported int
}

func observeMySQLError(c **MySQLDiagnosticCoverage, e tl.Event) {
	if e.Module != "database" || e.Fields["log_format"] != "mysql_error" {
		return
	}
	if *c == nil {
		*c = &MySQLDiagnosticCoverage{}
	}
	v := *c
	switch e.Fields["diagnostic"] {
	case "login.denied":
		v.LoginDenied++
	case "schema.denied":
		v.SchemaDenied++
	case "connection.aborted":
		v.Aborted++
	case "server.ready":
		v.Ready++
	case "server.stopped":
		v.Stopped++
	case "audit.started":
		v.AuditStarted++
	case "audit.stopped":
		v.AuditStopped++
	case "":
		v.Unsupported++
	default:
		v.Other++
	}
}

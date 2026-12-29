package analysis

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	af "piperroot/internal/antiforensics"
	"piperroot/internal/database"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/filesystem"
	"piperroot/internal/malware"
	"piperroot/internal/network"
	"piperroot/internal/nginx"
	osfmt "piperroot/internal/operating_system"
	"piperroot/internal/rootkit"
	tl "piperroot/internal/timeline"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type Coverage struct {
	MySQLDiagnostics                                       *MySQLDiagnosticCoverage `json:",omitempty"`
	MongoDiagnostics                                       *MongoCoverage           `json:",omitempty"`
	NginxConfig                                            *nginx.ConfigInfo        `json:",omitempty"`
	NginxFormat                                            string                   `json:",omitempty"`
	NginxRequestSites                                      map[string]bool          `json:",omitempty"`
	SQL                                                    *SQLCoverage             `json:",omitempty"`
	Collection, ScopeID, ExpectedEngine                    string                   `json:",omitempty"`
	Requested                                              bool                     `json:",omitempty"`
	ScannedSource                                          bool                     `json:",omitempty"`
	Collected                                              int64                    `json:",omitempty"`
	Headers, Discontinuities, OmittedIntervals             int                      `json:",omitempty"`
	Intervals                                              []Interval               `json:",omitempty"`
	Archive, Encoding, Engine                              string                   `json:",omitempty"`
	Member                                                 int                      `json:",omitempty"`
	AuditMarkers                                           int                      `json:",omitempty"`
	Path, Module, First, Last, Issue                       string
	Records, Parsed, Unknown, Oversized, Undated, Inferred int
	Expanded                                               int64
}
type result struct {
	event    *tl.Event
	cov      *Coverage
	artifact *ev.Artifact
}

func (c *Coverage) warn(s string) {
	if s != "" && !strings.Contains(c.Issue, s) && len(c.Issue) < 1024 {
		c.Issue = strings.TrimSpace(c.Issue + " " + s)
	}
}
func (c *Coverage) observe(e tl.Event) {
	if c.Records == 0 {
		c.Module = e.Module
	} else if c.Module != e.Module {
		c.Module = "mixed"
	}
	if e.Fields["engine"] != "" {
		c.Engine = e.Fields["engine"]
	}
	if e.Parsed && !e.Header && e.Fields["audit"] != "" {
		c.AuditMarkers++
	}
	c.Records++
	if e.Parsed {
		c.Parsed++
	} else {
		c.Unknown++
	}
	if e.Header {
		c.Headers++
		return
	}
	observeMongo(&c.MongoDiagnostics, e)
	observeMySQLError(&c.MySQLDiagnostics, e)
	if e.Parsed && e.Module == "database" && (e.Fields["statement_count"] != "" || e.Fields["pg_phase"] != "") && e.Fields["parse_warning"] == "" {
		if c.SQL == nil {
			c.SQL = &SQLCoverage{}
		}
		c.SQL.observe(e.Fields)
	}
	if e.Fields["time_basis"] != "" {
		c.Inferred++
	}
	if e.Time == "" {
		c.Undated++
		return
	}
	if !e.Parsed || e.Fields["parse_warning"] != "" {
		return
	}
	if c.First == "" || c.First > e.Time {
		c.First = e.Time
	}
	if c.Last < e.Time {
		c.Last = e.Time
	}
}
func (o Options) stream(ctx context.Context, a ev.Artifact, out chan<- result, eng d.Engine, loc *time.Location, start time.Time) {
	c := o.source(a.Path)
	var f *os.File
	if a.Deferred {
		if o.OpenSource == nil || o.Config.Excluded(a.Path) {
			a.Issue = "live source unavailable for this analysis"
		} else {
			var err error
			f, err = o.OpenSource(ctx, &a)
			if err != nil {
				a.Issue = err.Error()
			} else {
				defer f.Close()
			}
		}
	}
	c.collected(a)
	push := func(r result) bool {
		if r.event != nil {
			r.event.ScopeID = c.ScopeID
		}
		select {
		case out <- r:
			return true
		case <-ctx.Done():
			return false
		}
	}
	c.Issue = a.Issue
	defer func() { push(result{cov: &c}) }()
	if !push(result{artifact: &a}) || a.Kind == "" {
		return
	}
	if o.Config.Excluded(a.Path) {
		c.warn("content excluded by configuration")
		return
	}
	p := strings.ToLower(a.Path)
	base := strings.TrimSuffix(p, ".gz")
	var head string
	var reader *bufio.Reader
	if a.Object != "" {
		var err error
		f, err = ev.Open(o.Dir, a.Object, false)
		if err != nil {
			c.warn(err.Error())
			return
		}
		defer f.Close()
	}
	if f != nil {
		reader = bufio.NewReaderSize(ev.Reader{Ctx: ctx, R: f}, 65536)
		b, _ := reader.Peek(512)
		head = string(b)
	}
	meta := tl.Event{Source: a.Path, SHA256: a.SHA256, Module: "filesystem", Action: "inventory", Parsed: true, Fields: map[string]string{"file": d.Safe("/" + a.Path), "mode": fmt.Sprintf("%o", a.Mode), "uid": fmt.Sprint(a.UID), "size": fmt.Sprint(a.Size)}}
	if a.Kind == "file" && f != nil && a.Issue == "" && a.Size == a.Collected {
		meta.Fields["copy_status"] = "complete"
	}
	if !a.Mod.IsZero() {
		meta.Time = a.Mod.Format(tl.Layout)
	}
	meta.Hits = filesystem.Inspect(a, head, start)
	meta.Hits = append(meta.Hits, af.Inspect(a)...)
	meta.Hits = append(meta.Hits, rootkit.Inspect(a)...)
	meta.Hits = append(meta.Hits, malware.Match(eng, a)...)
	if !push(result{event: &meta}) || reader == nil {
		return
	}
	_, mapped := o.Config.LogSources[a.Path]
	if o.Config.Mode == "targeted" {
		ok := false
		for _, v := range o.Config.Paths {
			v = strings.TrimPrefix(v, "/")
			if v == "." || a.Path == v || strings.HasPrefix(a.Path, v+"/") {
				ok = true
			}
		}
		if !ok {
			c.warn("outside selected paths")
			return
		}
	}
	if o.Config.Mode == "quick" && (c.Module == "source" || a.Size > 16<<20) {
		c.warn("quick mode content exclusion")
		return
	}
	if a.Path == "@live/docker.json" && a.Collected > min(o.Config.MaxExpanded, 8<<20) {
		c.warn("Docker inventory limit")
		return
	}
	if !mapped && nginx.IsConfig(a.Path) {
		c.Module = "persistence"
		c.NginxConfig = o.formats.Configs[a.Path]
		if c.NginxConfig == nil {
			c.warn("Nginx configuration unavailable or outside parser limits")
		}
	}
	if !mapped && o.special(ctx, a, &c, eng, loc, push, head, reader) {
		return
	}
	isTar := strings.HasSuffix(base, ".tar") || strings.HasSuffix(base, ".tgz")
	isPCAP := strings.HasSuffix(base, ".pcap")
	if !isTar && !isPCAP && osfmt.Opaque(base) {
		c.warn("binary or archive preserved, needs native export")
		return
	}
	var r io.Reader = reader
	if strings.HasSuffix(p, ".gz") || strings.HasSuffix(p, ".tgz") || strings.HasPrefix(head, "\x1f\x8b") {
		z, err := gzip.NewReader(reader)
		if err != nil {
			c.warn(err.Error())
			return
		}
		defer z.Close()
		r = z
	}
	lr := &io.LimitedReader{R: r, N: o.Config.MaxExpanded + 1}
	br := bufio.NewReaderSize(lr, contentBufferSize(base, o.Config.MaxLine))
	defer func() {
		c.Expanded = o.Config.MaxExpanded + 1 - lr.N - int64(br.Buffered())
		if lr.N == 0 {
			c.warn("expanded byte limit")
		}
	}()
	if isPCAP {
		c.Module = "network"
		err := network.Capture(ctx, br, o.Config.MaxEntries, func(n int, stamp time.Time, fields map[string]string, issue string) bool {
			e := tl.Event{Time: stamp.Format(tl.Layout), Line: n, Source: a.Path, SHA256: a.SHA256, Module: "network", Action: "packet.observed", Parsed: issue == "", Fields: fields}
			if issue != "" {
				c.warn(issue)
				e.Action = "packet.unparsed"
				e.Fields = map[string]string{"parse_warning": issue}
			}
			if fields["wire_bytes"] != fields["captured_bytes"] {
				c.warn("capture includes shortened frames")
			}
			c.observe(e)
			return push(result{event: &e})
		})
		if err != nil {
			c.warn(err.Error())
		}
		return
	}
	if isTar {
		o.archive(ctx, a, &c, eng, loc, push, br)
		return
	}
	o.records(ctx, a, &c, eng, loc, push, br, lr, base)

}
func (o Options) records(ctx context.Context, a ev.Artifact, c *Coverage, eng d.Engine, loc *time.Location, push func(result) bool, br *bufio.Reader, lr *io.LimitedReader, base string) {
	mapping, mapped := o.Config.LogSources[a.Path]
	format, custom := o.formats.Lookup(a.Path, o.Config.SourceScopes[a.Path])
	configuration := !mapped && c.Member == 0 && nginx.IsConfig(a.Path)
	static := !mapped && !custom && !configuration
	if static && malware.WebAsset(base) {
		prefix, err := br.Peek(assetProbeBytes)
		if err != nil && err != io.EOF {
			c.warn(err.Error())
		}
		if hit, line := malware.EmbeddedScript(eng, prefix); hit != nil {
			e := tl.Event{Source: a.Path, SHA256: a.SHA256, Line: line, Module: "source", Action: "embedded.script", Parsed: true, Fields: map[string]string{"file": d.Safe("/" + a.Path)}, Hits: []d.Rule{*hit}}
			if !push(result{event: &e}) {
				return
			}
		}
	}
	if static && metadataAsset(base) {
		c.Module = "filesystem"
		return
	}
	defer func() {
		if c.Records == 0 && logPath(base) {
			c.warn("no log records available")
		}
		if c.Headers > 0 && c.Headers == c.Records && !strings.Contains(c.Issue, "mapped CSV header without data") {
			c.warn("source contains headers without data")
		}
	}()
	prefix, peekErr := br.Peek(256)
	if peekErr != nil && peekErr != io.EOF {
		c.warn(peekErr.Error())
	}
	accounting := osfmt.Accounting(base)
	c.Encoding = "UTF-8"
	if accounting {
		c.Encoding = "Linux utmp"
	} else if bytes.HasPrefix(prefix, []byte{255, 254}) || bytes.HasPrefix(prefix, []byte{254, 255}) {
		big := prefix[0] == 254
		c.Encoding = "UTF-16LE"
		if big {
			c.Encoding = "UTF-16BE"
		}
		br.Discard(2)
		br = bufio.NewReaderSize(wideReader{src: br, big: big}, min(64<<10, o.Config.MaxLine))
		prefix, peekErr = br.Peek(256)
		if peekErr != nil && peekErr != io.EOF {
			c.warn(peekErr.Error())
		}
	} else if bytes.HasPrefix(prefix, []byte{239, 187, 191}) {
		br.Discard(3)
		prefix = prefix[3:]
	}

	if !accounting && (bytes.IndexByte(prefix, 0) >= 0 || bytes.HasPrefix(prefix, []byte("\x7fELF"))) {
		c.warn("opaque binary, metadata and hash only")
		return
	}
	if static && staticSource(base) {
		scanSource(ctx, a, base, c, eng, push, br)
		return
	}
	changes := database.NewChanges(base)
	if mapped {
		changes = nil
		if mapping.Timezone != "" {
			zone, err := time.LoadLocation(mapping.Timezone)
			if err != nil {
				c.warn("invalid mapped timezone")
				return
			}
			loc = zone
		}
	}
	if mapped && strings.HasSuffix(base, ".csv") {
		defer func() {
			if c.Records == 1 && c.Parsed == 1 {
				c.warn("mapped CSV header without data")
			}
		}()
	}
	if changes != nil {
		defer func() {
			if changes.Open() {
				c.warn("incomplete logical transaction at end of source")
			}
		}()
	}
	var last datedRecord
	var boundary int
	var columns tl.Columns
	csvInput := strings.HasSuffix(base, ".csv")
	slow := database.NewSlow(base, prefix)
	maria := database.MariaAuditFile(base)
	var audit tl.MariaStream
	if maria && !mapped {
		csvInput, slow = false, nil
		c.Module = "database"
	}
	if configuration {
		custom = false
		slow = nil
		csvInput = false
	}
	if custom && (c.Module == "authentication" || c.Module == "database" || c.Member != 0) {
		custom = false
		c.warn("Nginx binding conflicts with native source type or archive boundary")
	}
	if maria || changes != nil || accounting || mapped {
		custom = false
	}
	var general *database.General
	if custom {
		c.NginxFormat = "unsupported or conflicting"
		if format.Format != nil {
			c.NginxFormat = d.Safe(format.Name)
		}
		slow = nil
		csvInput = false
		c.Module = "web"
	}
	if mapped {
		slow, maria, custom = nil, false, false
	} else if slow != nil && !custom {
		c.Module = "database"
	} else if !maria && !csvInput && slow == nil && changes == nil && !accounting && !custom && !configuration {
		if !database.MySQLErrorFile(base) {
			general = database.NewGeneral(base, prefix)
		}
		if general != nil {
			c.Module = "database"
		}
	}
	var pg tl.PGWindow
	emit := func(v *tl.Event) bool {
		c.observe(*v)
		if c.ScopeID == "" && o.Application != nil && v.Parsed && v.Fields["method"] != "" &&
			v.Fields["app"] != "" && strings.HasPrefix(v.Fields["log_format"], "nginx.") {
			if site := o.Application(*v); site != "" {
				if c.NginxRequestSites == nil {
					c.NginxRequestSites = make(map[string]bool)
				}
				c.NginxRequestSites[d.Safe(site)] = true
			}
		}
		return push(result{event: v})
	}
	defer pg.Flush(emit)
	var buf []byte
	for n := 1; ctx.Err() == nil; n++ {
		start := n
		var line []byte
		var err error
		oversize := false
		if accounting {
			raw := make([]byte, 384)
			_, err = io.ReadFull(br, raw)
			if err == nil {
				m := osfmt.Login(raw)
				if len(m) == 0 {
					c.warn("unrecognized utmp layout")
				}
				line, _ = json.Marshal(m)
			}
		} else {
			var span int
			buf, span, oversize, err = logicalRecord(ctx, br, buf, o.Config.MaxLine, csvInput, slow != nil, general != nil)
			n += max(0, span-1)
			line = buf
		}
		if err != nil && err != io.EOF {
			c.warn(err.Error())
		}
		if lr != nil && lr.N == 0 && br.Buffered() == 0 && (!strings.HasPrefix(c.Encoding, "UTF-16") || err != nil) {
			return
		}
		if len(line) == 0 && !oversize && err != nil {
			return
		}
		var e tl.Event
		if oversize || !utf8.Valid(line) {
			changes.Reset()
			if slow != nil {
				slow.Reset()
			}
			if general != nil {
				general.Reset()
			}
			if maria {
				audit.Reset()
			}
			e = tl.Event{Source: a.Path, SHA256: a.SHA256, Line: start, Module: c.Module, Action: "unparsed"}
			if oversize {
				c.Oversized++
				c.warn("record size limit")
			} else {
				c.warn("invalid UTF-8")
			}
		} else {
			record := strings.TrimRight(string(line), "\r\n")
			var parseErr error
			header := csvInput && mapped && start == 1
			autoHeader := false
			if header {
				parseErr = columns.Bind(record, mapping.Fields)
			} else if csvInput && mapped && columns == nil {
				parseErr = fmt.Errorf("unusable mapped CSV header")
			} else if csvInput {
				autoHeader = columns == nil
				record, parseErr = columns.Convert(record)
				autoHeader = autoHeader && parseErr == nil && record == `{"action":"csv.header"}`
			}
			if parseErr != nil {
				e = tl.Event{Source: a.Path, SHA256: a.SHA256, Line: start, Module: c.Module, Action: "unparsed", Fields: map[string]string{"parse_warning": parseErr.Error()}}
			} else if header {
				e = tl.Event{Source: a.Path, SHA256: a.SHA256, Line: start, Module: mapping.Module, Action: "csv.header", Header: true, Parsed: true, Fields: map[string]string{"mapping": "explicit"}}
			} else if mapped {
				e = tl.ParseMapped(a, start, record, mapping, o.Config, loc, eng)
			} else if configuration {
				// A configuration line is not a request, login, or SQL event.
				// Retain ordinary persistence checks and line attribution.
				hits := eng.Match("persistence", map[string]string{"text": record})
				if len(hits) > 0 && nginx.RuntimePath(record) {
					hits = slices.DeleteFunc(hits, func(r d.Rule) bool { return r.ID == "PERS.writable" })
				}
				if len(hits) == 0 {
					if err != nil {
						return
					}
					continue
				}
				e = tl.Event{Source: a.Path, Line: start, SHA256: a.SHA256, Module: "persistence", Action: "nginx.configuration", Parsed: true, Fields: map[string]string{}, Hits: hits}
			} else if custom {
				e = tl.ParseNginx(a, start, record, format, o.Config, loc, eng)
			} else if slow != nil {
				e = tl.ParseSlow(slow, a, start, record, o.Config, loc, eng)
			} else if general != nil {
				e = tl.ParseGeneral(general, a, start, record, o.Config, loc, eng)
			} else if maria {
				e = audit.Parse(a, start, record, o.Config, loc, eng)
			} else if changes != nil {
				change := changes.Parse(record, start)
				m := change.Fields
				c.warn(m["image_warning"])
				if id := m["change_id"]; id != "" {
					m["change_id"] = tl.Session("cdc:" + id)
				}
				for k, v := range m {
					m[k] = d.Safe(v)
				}
				e = tl.Event{Source: a.Path, Line: start, SHA256: a.SHA256, Fields: m, Module: "database", Action: "database.change", Parsed: m["parse_warning"] == ""}
				if !change.UTC.IsZero() {
					e.Time = change.UTC.Format(tl.Layout)
				}
				if change.Bulk {
					e.Hits = []d.Rule{d.Signal("DB.changeBurst", "Database", "MEDIUM", "Medium", "At least 100 update or delete records precede one matching logical commit marker", "Batch cleanup, repeated updates to the same row or incomplete decoding", "Verify transaction boundaries, replication filters and change approval")}
				}
			} else {
				e = tl.Parse(a, start, record, o.Config, loc, eng)
				e.Header = autoHeader
			}
			// Hash the decoded logical record before CSV conversion, mapping or
			// redaction. Ignore transport line endings, not meaningful spaces.
			if e.Parsed && (e.Fields["request_id"] != "" || e.Fields["session"] != "" || e.Action == "ssh.accepted" || e.Action == "ssh.failed" || e.Module == "database" && e.Fields["authentication"] != "") {
				e.RecordSHA256 = fmt.Sprintf("%x", sha256.Sum256(bytes.TrimRight(line, "\r\n")))
			}
			if n > start {
				e.Fields["record_end"] = fmt.Sprint(n)
			}
			if accounting {
				e.Module = "authentication"
				if strings.HasPrefix(path.Base(base), "wtmp") && e.Action == "session" {
					e.Action = "wtmp.session"
				}
			}
			if e.Fields["parse_warning"] != "" {
				c.warn(e.Fields["parse_warning"])
			}
			c.interval(&last, &e, o.Config.GapHours)
		}
		continuity(&e, &boundary)
		if !pg.Push(&e, len(line), emit) || err != nil {
			return
		}
	}
}

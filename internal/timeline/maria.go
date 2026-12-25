package timeline

import (
	"piperroot/configs"
	"piperroot/internal/database"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"strconv"
	"strings"
	"time"
)

// State is private to one source and is never reused across archive members.
type MariaStream struct {
	pending map[[2]string]tableAccess
	epoch   int
}
type tableAccess struct {
	user, client, db, id, op, object string
	stamp                            time.Time
	line                             int
	ambiguous                        bool
	stats                            uint8
	firstStamp                       time.Time
	firstLine, lastLine              int
}

// A single statement may report several table events, including reads of
// MariaDB's statistics tables. Preserve those observations, but never let
// them replace the one observed write or turn into extra writer targets.
func (a tableAccess) statsRead() uint8 {
	if a.db == "mysql" && a.op == "READ" {
		switch a.object {
		case "table_stats":
			return 1
		case "column_stats":
			return 2
		case "index_stats":
			return 4
		}
	}
	return 0
}

func (a tableAccess) combine(b tableAccess) tableAccess {
	// Callers already matched server, connection and statement ID.
	// All observations must describe one actor in the bounded interval.
	if a.ambiguous || b.ambiguous || a.user != b.user || a.client != b.client ||
		b.line <= a.lastLine || b.stamp.Before(a.stamp) || b.line-a.firstLine > 1024 || b.stamp.Sub(a.firstStamp) > 5*time.Second {
		a.ambiguous = true
		return a
	}
	if bit := b.statsRead(); bit != 0 && (a.statsRead() != 0 || a.op == "WRITE" && a.db != "mysql") && a.stats&bit == 0 {
		a.stats |= bit
		a.stamp, a.lastLine = b.stamp, b.line
		return a
	}
	if a.statsRead() != 0 && b.op == "WRITE" && b.db != "mysql" {
		b.stats = a.stats
		b.firstLine, b.firstStamp = a.firstLine, a.firstStamp
		return b
	}
	a.ambiguous = true
	return a
}

func (s *MariaStream) Reset() {
	s.pending = nil
	s.epoch++
}

func (s *MariaStream) Parse(a ev.Artifact, n int, raw string, c configs.Config, loc *time.Location, eng d.Engine) Event {
	r, err := database.MariaAudit(raw)
	if err != nil {
		s.Reset()
		return Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "database", Action: "unparsed", Fields: map[string]string{"parse_warning": err.Error()}}
	}
	m := r.Fields
	key := [2]string{r.Server, m["connection"]}
	pending, found := s.pending[key]
	stamp, _ := time.Parse("2006-01-02 15:04:05", m["timestamp"])
	if r.Table {
		// Preserve each table record, including catalog lookups. A separate
		// database or a second table in a query must not supply an object by guess.
		e := Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "database", Action: m["action"], Parsed: true, Fields: map[string]string{
			"engine": "MariaDB", "audit": "server_audit", "audit_class": "TABLE", "time_basis": "assumed timezone or inferred year", "outcome": "unknown"}}
		e.Time, _ = Timestamp(m["timestamp"], loc, a.Mod)
		for _, k := range []string{"user", "ip", "object", "database", "connection"} {
			if m[k] != "" {
				e.Fields[k] = d.Safe(m[k])
			}
		}
		s.annotate(&e, r)
		if r.TableError {
			e.Fields["table_match"] = "nonzero table return code"
		}
		if !found && len(s.pending) >= 4096 {
			s.Reset()
			e.Fields["parse_warning"] = "MariaDB pending table limit"
			e.Parsed = false
			return e
		}
		if s.pending == nil {
			s.pending = map[[2]string]tableAccess{}
		}
		next := tableAccess{user: m["user"], client: r.Client, db: m["database"], id: r.QueryID, op: m["action"], object: m["object"], stamp: stamp, line: n}
		next.firstLine, next.lastLine, next.firstStamp = n, n, stamp
		next.stats = next.statsRead()
		next.ambiguous = r.TableError
		if found && pending.id == next.id {
			next = pending.combine(next)
		}
		s.pending[key] = next
		return e
	}
	delete(s.pending, key)
	e := fromFields(a, n, "", m, "database", c, loc, eng)
	f := e.Fields
	f["audit"] = "server_audit"
	s.annotate(&e, r)
	// Include server and client in the local session pseudonym. Invalid rows
	// reset the generation so an incomplete interval cannot span a parse gap.
	if usableID(m["connection"]) {
		f["db_session"] = Session(strings.Join([]string{"maria", strconv.Itoa(s.epoch), r.Server, r.Client, m["connection"]}, "\x00"))
	}
	if m["statement"] == "" {
		f["audit_class"] = "CONNECTION"
		if m["retcode"] != "" {
			f["connection_code"] = m["retcode"]
		}
		return e
	}
	f["audit_class"] = "QUERY"
	if !found || pending.id != r.QueryID || pending.id == "0" || !usableID(m["connection"]) ||
		pending.user != m["user"] || m["user"] == "" || pending.client != r.Client ||
		pending.db != m["database"] || pending.db == "" || stamp.Before(pending.stamp) ||
		stamp.Sub(pending.firstStamp) > 5*time.Second || n <= pending.lastLine || n-pending.firstLine > 1024 {
		return e
	}
	if pending.ambiguous || (pending.statsRead() != 0 && pending.stats != pending.statsRead()) {
		f["table_match"] = "multiple observations"
		return e
	}
	op := m["operation"]
	write := op == "UPDATE" || op == "DELETE" || op == "INSERT" || op == "REPLACE"
	compatible := op == "SELECT" && pending.op == "READ" || write && pending.op == "WRITE"
	if !compatible || !e.Parsed || m["statement_count"] != "1" || m["outcome"] != "success" || m["sql_target"] != pending.object {
		return e
	}
	f["table_match"] = "matching server, connection, query and object"
	f["table_line"] = strconv.Itoa(pending.line)
	if pending.stats != 0 && pending.op == "WRITE" {
		f["table_match"] = "matching write with separate statistics reads"
	}
	m["object"] = pending.object
	f["object"] = d.Safe(pending.object)
	e.Hits = append(e.Hits, database.CheckObject(c, m, e.Hits)...)
	if m["object_policy"] != "" {
		f["object_policy"] = m["object_policy"]
	}
	return e
}

func (s *MariaStream) annotate(e *Event, r database.MariaRecord) {
	e.Fields["audit_statement_id"] = d.Safe(r.QueryID)
	e.Fields["audit_server"] = d.Safe(r.Server)
	if r.Client != "" && e.Fields["ip"] == "" {
		e.Fields["client_host"] = d.Safe(r.Client)
	}
}

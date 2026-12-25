package timeline

import (
	"piperroot/configs"
	"piperroot/internal/database"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"strings"
	"time"
)

// General query logs describe submissions. Keep connection provenance separate
// from outcomes. Neither a query entry nor a Quit implies successful execution.
func ParseGeneral(g *database.General, a ev.Artifact, n int, raw string, c configs.Config, loc *time.Location, eng d.Engine) Event {
	m := g.Record(raw, n)
	if m["parse_warning"] != "" {
		return Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "database", Action: "unparsed", Fields: m}
	}
	e := fromFields(a, n, "", m, "database", c, loc, eng)
	for _, k := range []string{"connection_line", "timestamp_origin", "client_host"} {
		if m[k] != "" {
			e.Fields[k] = d.Safe(m[k])
		}
	}
	e.Fields["log_format"] = "general_log"
	e.Header = m["action"] == "general.header"
	if e.Parsed && (m["action"] == "Query" || m["action"] == "Execute") {
		e.Fields["audit"] = "general_log"
	} else {
		delete(e.Fields, "audit")
	}
	if usableID(m["connection"]) && m["connection_line"] != "" {
		e.Fields["db_session"] = Session(strings.Join([]string{"general", m["engine"], m["generation"], m["connection"], m["connection_line"]}, "\x00"))
	} else {
		delete(e.Fields, "db_session")
	}
	if !e.Parsed {
		g.Reset()
	}
	return e
}

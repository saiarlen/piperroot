package timeline

import (
	"piperroot/configs"
	"piperroot/internal/database"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"time"
)

func ParseSlow(s *database.Slow, a ev.Artifact, n int, raw string, c configs.Config, loc *time.Location, eng d.Engine) Event {
	m := s.Record(raw)
	if m["action"] == "slow.query" {
		if stamp, _ := Timestamp(m["timestamp"], loc, a.Mod); stamp == "" {
			s.Reset()
			m = map[string]string{"engine": s.Engine, "parse_warning": "invalid slow query timestamp"}
		}
	}
	if m["parse_warning"] != "" {
		return Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "database", Action: "unparsed", Fields: m}
	}
	e := fromFields(a, n, "", m, "database", c, loc, eng)
	e.Header = m["action"] == "slow.header"
	if e.Parsed && m["action"] == "slow.query" {
		e.Fields["audit"] = "slow_log"
	} else {
		delete(e.Fields, "audit")
	}
	for _, k := range []string{"rows_sent", "bytes_sent", "errno", "killed"} {
		if m[k] != "" {
			e.Fields[k] = d.Safe(m[k])
		}
	}
	if usableID(m["connection"]) {
		e.Fields["db_session"] = Session("slow:" + s.Engine + ":" + m["generation"] + ":" + m["connection"])
	}
	if !e.Parsed {
		s.Reset()
	}
	return e
}

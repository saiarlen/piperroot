package timeline

import (
	"encoding/json"
	"maps"
	"piperroot/configs"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/jsoncheck"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ParseMapped reads only explicitly selected scalars. A bad mapping or record
// cannot fall back to path heuristics or generate links from an omitted field.
func ParseMapped(a ev.Artifact, n int, raw string, s configs.LogSource, c configs.Config, loc *time.Location, eng d.Engine) Event {
	gap := func(note string) Event {
		return Event{Source: a.Path, SHA256: a.SHA256, Line: n, Module: s.Module, Action: "unparsed", Fields: map[string]string{"parse_warning": note}}
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if jsoncheck.Check([]byte(raw)) != nil || dec.Decode(&obj) != nil || obj == nil {
		return gap("invalid or ambiguous mapped JSON")
	}
	m := map[string]string{}
	for _, k := range slices.Sorted(maps.Keys(s.Fields)) {
		selector := s.Fields[k]
		var v any = obj
		for part := range strings.SplitSeq(selector, "/") {
			next, ok := v.(map[string]any)
			if !ok {
				return gap("invalid mapped parent")
			}
			v = next[part]
			if v == nil {
				break
			}
		}
		if v == nil {
			continue
		}
		switch val := v.(type) {
		case string:
			m[k] = val
		case json.Number:
			m[k] = val.String()
		case bool:
			if k != "outcome" {
				return gap("unexpected mapped boolean")
			}
			m[k] = strconv.FormatBool(val)
		default:
			return gap("mapped value must be scalar")
		}
		if k != "statement" && k != "message" && k != "request" && (len(m[k]) > 512 || strings.ContainsAny(m[k], "\r\n\x00")) {
			return gap("unsafe or oversized mapped value")
		}
		switch k {
		case "rows", "rows_affected", "table_rows_before", "bytes", "status":
			if _, err := strconv.ParseUint(m[k], 10, 64); err != nil {
				return gap("invalid mapped counter")
			}
		case "outcome":
			switch strings.ToLower(m[k]) {
			case "success", "failure", "failed", "succeeded", "true", "false", "unknown":
			default:
				return gap("unrecognized mapped outcome")
			}
		case "action":
			if m[k] == "inventory" || strings.HasPrefix(m[k], "metadata.") || strings.HasPrefix(m[k], "database.change") {
				return gap("reserved mapped action")
			}
		}
	}
	stamp := m["timestamp"]
	if _, err := strconv.ParseUint(stamp, 10, 64); err != nil && date.FindString(stamp) != stamp {
		return gap("invalid mapped timestamp")
	}
	if ts, _ := Timestamp(stamp, loc, a.Mod); ts == "" {
		return gap("missing or invalid mapped timestamp")
	}
	if s.Module == "web" && m["request"] == "" || s.Module == "database" && m["statement"] == "" && m["action"] == "" || s.Module == "application" && m["action"] == "" && m["message"] == "" {
		return gap("missing mapped event fields")
	}
	if s.Module == "database" {
		if s.Fields["outcome"] != "" && m["outcome"] == "" {
			return gap("missing mapped outcome")
		}
		m["engine"] = s.Engine
	}
	// Only the mapped action and message are free text. Never use the raw row
	// for timestamp, IP, web request, database statement or indicator inference.
	e := fromFields(a, n, "", m, s.Module, c, loc, eng)
	e.Fields["mapping"] = "explicit"
	return e
}

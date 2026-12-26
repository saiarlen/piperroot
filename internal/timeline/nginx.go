package timeline

import (
	"piperroot/configs"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/nginx"
	"regexp"
	"strings"
	"time"
)

var generatedID = regexp.MustCompile("^[0-9a-f]{32}$")

// A bound file is always a web source. A malformed line must not supply
// request identifiers, SQL statements or authentication events by fallback.
func ParseNginx(a ev.Artifact, n int, raw string, b nginx.Binding, c configs.Config, loc *time.Location, eng d.Engine) Event {
	gap := func(note string) Event {
		return Event{Source: a.Path, SHA256: a.SHA256, Line: n, Module: "web", Action: "unparsed", Fields: map[string]string{"parse_warning": note}}
	}
	if b.Format == nil {
		return gap("unsupported or ambiguous Nginx log format")
	}
	if b.Format.ErrorLog {
		// A bound error log can contain either server's error record format.
		parserPath, family := "/nginx/error.log", "Nginx"
		otherPath := "/apache2/error.log"
		if apacheLogPath("/" + strings.ToLower(a.Path)) {
			parserPath, otherPath, family = otherPath, parserPath, "Apache"
		}
		if e, ok := serverError(a, n, parserPath, raw, c, loc, eng); ok {
			return e
		}
		if e, ok := serverError(a, n, otherPath, raw, c, loc, eng); ok {
			return e
		}
		return gap("unrecognized " + family + " error record")
	}
	m, ok := b.Format.Decode(raw)
	if !ok {
		return gap("record does not match configured Nginx format")
	}
	if date.FindString(m["timestamp"]) != m["timestamp"] {
		return gap("invalid configured Nginx timestamp")
	}
	if stamp, _ := Timestamp(m["timestamp"], loc, a.Mod); stamp == "" {
		return gap("invalid configured Nginx timestamp")
	}
	e := fromFields(a, n, "", m, "web", c, loc, eng)
	if !e.Parsed {
		return gap("invalid configured Nginx fields")
	}
	// The generated $request_id is a 32-digit hex string. Numeric runs
	// within that value can otherwise be mistaken for card numbers.
	if generatedID.MatchString(m["request_id"]) {
		e.Fields["request_id"] = m["request_id"]
	}
	e.Fields["log_format"] = "nginx." + d.Safe(b.Name)
	for _, key := range []string{"upstream_status", "upstream_response_time"} {
		if v := m[key]; v != "" {
			e.Fields[key] = v
		}
	}
	return e
}

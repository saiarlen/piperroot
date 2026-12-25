package timeline

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"piperroot/configs"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
)

var laravelFile = regexp.MustCompile(`/storage/logs/laravel(?:-\d{4}-\d\d-\d\d)?\.log(?:\.\d+)?(?:\.gz)?$`)
var laravelLine = regexp.MustCompile(`^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,9})?)\] [a-zA-Z0-9_.-]{1,96}\.(DEBUG|INFO|NOTICE|WARNING|ERROR|CRITICAL|ALERT|EMERGENCY): (.*)$`)

func appGap(a ev.Artifact, n int, why string) Event {
	return Event{Source: a.Path, SHA256: a.SHA256, Line: n, Module: "application", Action: "unparsed", Fields: map[string]string{"parse_warning": why}}
}

// The log header supplies the time and level. Free text, stack frames and
// serialized parameters never establish identities or database operations.
func laravel(a ev.Artifact, n int, raw string, c configs.Config, loc *time.Location, eng d.Engine) Event {
	row := laravelLine.FindStringSubmatch(raw)
	if row == nil {
		return appGap(a, n, "unrecognized Laravel line or continuation")
	}
	return appRecord(a, n, map[string]string{"timestamp": row[1], "message": row[3]}, strings.ToLower(row[2]), c, loc, eng)
}

func appRecord(a ev.Artifact, n int, m map[string]string, level string, c configs.Config, loc *time.Location, eng d.Engine) Event {
	stamp := m["timestamp"]
	if stamp == "" || date.FindString(stamp) != stamp && !epochStamp.MatchString(stamp) {
		return appGap(a, n, "invalid application timestamp")
	}
	m["action"] = "application." + level
	e := fromFields(a, n, "", m, "application", c, loc, eng)
	if e.Time == "" || len(e.Time) != len(Layout) || strings.HasPrefix(e.Time, "0000-") {
		return appGap(a, n, "invalid application timestamp")
	}
	switch level {
	case "error", "fatal", "critical", "alert", "emergency", "panic":
		for _, hit := range e.Hits {
			if hit.ID == "APP.error" {
				return e
			}
		}
		e.Hits = append(e.Hits, d.Signal("APP.failure", "Application", "LOW", "Low", "Application logged a failure", "An application defect or expected rejection", "Review this record and related requests before attributing a cause"))
	}
	return e
}

var epochStamp = regexp.MustCompile(`^[0-9]{10}(?:[0-9]{3}){0,3}$`)

// Accept named logger envelopes only on application sources. Keep the
// established access-log, database and explicitly mapped parsers separate.
func appJSON(a ev.Artifact, n int, p string, obj map[string]any, trace *traceFields, c configs.Config, loc *time.Location, eng d.Engine) (Event, bool) {
	if Scope(p, nil) != "application" && !laravelFile.MatchString(p) {
		return Event{}, false
	}
	top := make(map[string]string)
	for k, v := range obj {
		key := strings.ToLower(k)
		switch value := v.(type) {
		case string:
			top[key] = value
		case json.Number:
			top[key] = value.String()
		case map[string]any:
			if key == "context" || key == "state" {
				for sub, x := range value {
					trace.observe(strings.ToLower(sub), x, 1)
				}
			}
		}
	}
	first := func(names ...string) string {
		for _, k := range names {
			if top[k] != "" {
				return top[k]
			}
		}
		return ""
	}
	level := strings.ToLower(first("level_name", "levelname", "loglevel", "@l", "level", "severity"))
	msg := first("message", "msg", "@m", "@mt")
	if level == "" || msg == "" {
		return Event{}, false
	}
	switch level {
	case "10", "verbose":
		level = "trace"
	case "20":
		level = "debug"
	case "30", "information":
		level = "info"
	case "40", "warn":
		level = "warning"
	case "50", "err":
		level = "error"
	case "60":
		level = "fatal"
	case "debug", "info", "notice", "trace", "warning", "error", "fatal", "critical", "alert", "emergency", "panic":
	default:
		return Event{}, false
	}
	stamp := ""
	for _, key := range []string{"timestamp", "@timestamp", "time", "datetime", "asctime", "@t", "ts"} {
		if v := top[key]; v != "" {
			if stamp != "" && stamp != v {
				return appGap(a, n, "conflicting application timestamps"), true
			}
			stamp = v
		}
	}
	m := map[string]string{
		"timestamp": stamp, "message": msg,
		"request_id": trace.request,
		"session_id": first("session_id", "sessionid", "sid"),
		"app":        first("app", "application", "application_name", "service", "service.name"),
		"ip":         first("ip", "client_ip", "remote_addr"), "user": first("user", "username"), "pid": top["pid"],
	}
	return appRecord(a, n, m, level, c, loc, eng), true
}

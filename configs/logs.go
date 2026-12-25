package configs

import (
	"errors"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"time"
)

// LogSource selects one export. Selectors name CSV headers or JSON object
// keys. A slash descends into a nested JSON object.
type LogSource struct {
	Module   string
	Engine   string `json:",omitempty"`
	Timezone string `json:",omitempty"`
	Fields   map[string]string
}

var scopeLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
var engineLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_ .+-]{0,62}$`)

func (c Config) checkLogs() error {
	if len(c.LogSources) > 128 {
		return errors.New("too many mapped log sources")
	}
	for p, s := range c.LogSources {
		base := strings.TrimSuffix(p, ".gz")
		if path.Base(strings.ToLower(base)) == "debezium.jsonl" || path.Base(strings.ToLower(base)) == "postgresql.test_decoding.jsonl" {
			return errors.New("cannot override a native change stream")
		}
		csv := strings.HasSuffix(base, ".csv")
		if !fs.ValidPath(p) || len(p) > 4096 || strings.ContainsAny(p, "\x00\n\r*?[]") || strings.HasPrefix(p, "@live/") || (!csv && !strings.HasSuffix(base, ".jsonl") && !strings.HasSuffix(base, ".ndjson")) {
			return errors.New("mapped source needs an exact relative JSON Lines or CSV path")
		}
		if s.Timezone != "" {
			if _, err := time.LoadLocation(s.Timezone); err != nil || s.Timezone == "Local" {
				return errors.New("use an explicit source timezone")
			}
		}
		common := " timestamp ip app user request_id session_id "
		switch s.Module {
		case "application":
			common += "action message "
		case "web":
			common += "method request status bytes agent forwarded "
		case "database":
			if !engineLabel.MatchString(s.Engine) || s.Engine != strings.TrimSpace(s.Engine) {
				return errors.New("database log mapping requires an engine label")
			}
			common += "action database statement object outcome rows_affected table_rows_before rows connection transaction application_session_id "
		default:
			return errors.New("unknown log mapping module")
		}
		if s.Module != "database" && s.Engine != "" {
			return errors.New("engine applies only to database mappings")
		}
		if s.Fields["timestamp"] == "" || s.Module == "web" && s.Fields["request"] == "" || s.Module == "application" && s.Fields["message"] == "" && s.Fields["action"] == "" || s.Module == "database" && s.Fields["statement"] == "" && s.Fields["action"] == "" {
			return errors.New("missing mapped timestamp or event fields")
		}
		used := map[string]bool{}
		for k, v := range s.Fields {
			if csv && (strings.Contains(v, "/") || strings.TrimSpace(v) != v || len(v) > 96) {
				return errors.New("expected a single CSV header name")
			}
			if k == "" || strings.Contains(k, " ") || !strings.Contains(common, " "+k+" ") || !fs.ValidPath(v) || v == "." || len(v) > 256 || strings.Count(v, "/") > 15 || strings.ContainsAny(v, "\r\n\x00") || used[v] {
				return errors.New("invalid or duplicate mapped log field")
			}
			used[v] = true
		}
	}
	if len(c.SourceScopes) > 0 && (!c.ExactFiles || len(c.SourceScopes) != len(c.Paths)) {
		return errors.New("SourceScopes requires a group for every exact file")
	}
	if c.ExactFiles {
		if len(c.Paths) == 0 || len(c.Paths) > 1024 || !c.LiveFilesOnly {
			return errors.New("ExactFiles requires LiveFilesOnly and 1 to 1024 paths")
		}
		seen := map[string]bool{}
		for _, v := range c.Paths {
			p := strings.TrimPrefix(v, "/")
			if !fs.ValidPath(p) || p == "." || len(p) > 4096 || strings.ContainsAny(p, "\x00\n\r*?[]") || seen[p] {
				return errors.New("expected unique explicit file paths")
			}
			if len(c.SourceScopes) > 0 && !scopeLabel.MatchString(c.SourceScopes[p]) {
				return errors.New("missing or invalid correlation scope for exact file")
			}
			seen[p] = true
		}
		for p := range c.LogSources {
			if !seen[p] {
				return errors.New("mapped source outside ExactFiles selection")
			}
		}
	}
	return nil
}

package database

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// time.Parse accepts a one-digit hour and some out-of-range offsets.
// The timeline requires two-digit hours and an unambiguous UTC instant.
var nativeISO = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$`)

func validNativeISO(stamp string) bool {
	if !nativeISO.MatchString(stamp) {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, stamp)
	return err == nil && t.Year() > 0 && t.UTC().Year() > 0 && t.UTC().Year() <= 9999
}

var slowAccount = regexp.MustCompile(`^# User@Host:\s*([^\s\[]*)[^@]*@[^\[]*\[([^\]]*)\]`)
var slowStats = regexp.MustCompile(`(?:^|[ \t])(Query_time|Rows_sent|Rows_examined|Rows_affected|Thread_id|Id|Errno|Killed|Bytes_sent):[ \t]*([^\s]*)`)
var slowSchema = regexp.MustCompile(`\bSchema:[ \t]*([a-zA-Z0-9_$.-]+)(?:\s|$)`)
var slowFile = regexp.MustCompile(`(?:^|[/_.-])slow(?:[-_]query)?(?:\.log)?(?:\.\d+)?$`)

type Slow struct {
	Engine     string
	generation int
}

// A MariaDB service can use a mysql directory. Prefer the native server banner.
func NewSlow(name string, head []byte) *Slow {
	if !slowFile.MatchString(name) {
		return nil
	}
	line, _, _ := bytes.Cut(head, []byte("\n"))
	if generalBanner.Match(line) {
		if bytes.Contains(bytes.ToLower(line), []byte("mariadb")) {
			return &Slow{Engine: "MariaDB"}
		}
		return &Slow{Engine: "MySQL"}
	}
	if bytes.HasPrefix(line, []byte("# Time:")) || bytes.HasPrefix(line, []byte("# User@Host:")) {
		if bytes.Contains(head, []byte("\n# Thread_id:")) && bytes.Contains(head, []byte("Schema:")) {
			return &Slow{Engine: "MariaDB"}
		}
		if bytes.HasPrefix(line, []byte("# Time:")) && bytes.Contains(line, []byte("T")) && bytes.Contains(head, []byte("\n# User@Host:")) && bytes.Contains(head, []byte("\n# Query_time:")) {
			if validNativeISO(strings.TrimSpace(string(line[7:]))) {
				return &Slow{Engine: "MySQL"}
			}
		}
	}
	if a := Identify(name); a != nil && (a.Name == "MySQL" || a.Name == "MariaDB") {
		return &Slow{Engine: a.Name}
	}
	return nil
}

func (s *Slow) Reset() { s.generation++ }

// In a compressed MariaDB second the next entry can start at User@Host.
// Each such entry needs its own SET timestamp. Never borrow another time.
func (s *Slow) Record(raw string) map[string]string {
	gap := func() map[string]string {
		s.Reset()
		return map[string]string{"engine": s.Engine, "parse_warning": "incomplete, ambiguous or unsupported slow query record"}
	}
	m := map[string]string{"engine": s.Engine, "outcome": "unknown", "action": "slow.query"}
	if generalBanner.MatchString(raw) || strings.HasPrefix(raw, "Tcp port: ") || strings.HasPrefix(raw, "Time") && strings.Join(strings.Fields(raw), " ") == "Time Id Command Argument" {
		s.Reset()
		if generalBanner.MatchString(raw) && strings.Contains(strings.ToLower(raw), "mariadb") != (s.Engine == "MariaDB") {
			return gap()
		}
		m["action"] = "slow.header"
		return m
	}
	if !strings.HasPrefix(raw, "# Time:") && !strings.HasPrefix(raw, "# User@Host:") {
		return gap()
	}
	var stamp, epoch string
	var user, stats, thread, affected bool
	rest := raw
	for rest != "" {
		line, tail, _ := strings.Cut(rest, "\n")
		line = strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(line, "# Time:"):
			if stamp != "" || user || stats {
				return gap()
			}
			stamp = strings.TrimSpace(line[7:])
			if !validNativeISO(stamp) {
				if s.Engine != "MariaDB" {
					return gap()
				}
				if _, err := time.Parse("060102 15:04:05", strings.Join(strings.Fields(stamp), " ")); err != nil {
					return gap()
				}
			}
		case strings.HasPrefix(line, "# User@Host:"):
			a := slowAccount.FindStringSubmatch(line)
			if a == nil || user || stats {
				return gap()
			}
			user = true
			m["user"], m["ip"] = a[1], a[2]
		case strings.HasPrefix(line, "# Query_time:"):
			if stats || !user {
				return gap()
			}
			stats = true
		case strings.HasPrefix(line, "# Thread_id:"):
			if !user || stats || thread {
				return gap()
			}
			thread = true
			if match := slowSchema.FindStringSubmatch(line); match != nil {
				m["database"] = match[1]
			}
		case strings.HasPrefix(line, "# Rows_affected:"):
			if !stats || affected {
				return gap()
			}
			affected = true
		case strings.HasPrefix(line, "SET timestamp="):
			epoch = strings.TrimSuffix(line[14:], ";")
			if len(epoch) != 10 || !strings.HasSuffix(line, ";") {
				return gap()
			}
			if _, err := strconv.ParseUint(epoch, 10, 64); err != nil {
				return gap()
			}
			rest = tail
			goto statement
		case strings.HasPrefix(strings.ToLower(line), "use ") && strings.HasSuffix(line, ";"):
			db := strings.TrimSpace(line[4 : len(line)-1])
			if len(db) > 1 && db[0] == 96 && db[len(db)-1] == 96 {
				db = db[1 : len(db)-1]
			}
			if db == "" || m["database"] != "" && m["database"] != db {
				return gap()
			}
			m["database"] = db
			rest = tail
			continue
		case strings.TrimSpace(line) == "":
			rest = tail
			continue
		default:
			goto statement
		}
		values := slowStats.FindAllStringSubmatch(line, 17)
		if len(values) > 16 {
			return gap()
		}
		for _, v := range values {
			key, value := strings.ToLower(v[1]), v[2]
			switch {
			case strings.HasPrefix(line, "# User@Host:") && key != "id",
				strings.HasPrefix(line, "# Thread_id:") && key != "thread_id",
				strings.HasPrefix(line, "# Rows_affected:") && key != "rows_affected" && key != "bytes_sent":
				return gap()
			}
			if key == "query_time" {
				n, err := strconv.ParseFloat(value, 64)
				if err != nil || !(n >= 0 && n < 1e8) || m["duration_ms"] != "" {
					return gap()
				}
				m["duration_ms"] = strconv.FormatFloat(n*1000, 'f', 3, 64)
				continue
			}
			if _, err := strconv.ParseUint(value, 10, 64); err != nil {
				return gap()
			}
			if key == "id" || key == "thread_id" {
				key = "connection"
			}
			if old := m[key]; old != "" && (key != "connection" || value != old) {
				return gap()
			}
			m[key] = value
		}
		rest = tail
	}
statement:
	if !user || !stats || m["duration_ms"] == "" || strings.TrimSpace(rest) == "" {
		return gap()
	}
	if strings.Contains(stamp, "T") {
		m["timestamp"] = stamp
	} else if epoch != "" {
		m["timestamp"] = epoch
	} else {
		return gap()
	}
	if m["killed"] != "" && m["killed"] != "0" || m["errno"] != "" && m["errno"] != "0" {
		m["outcome"] = "failure"
	} else if m["errno"] == "0" && m["killed"] == "0" {
		m["outcome"] = "success"
	}
	m["generation"] = strconv.Itoa(s.generation)
	if rest == "# administrator command: Quit;" {
		m["action"] = "Quit"
		s.Reset()
		return m
	}
	m["statement"] = rest
	return m
}

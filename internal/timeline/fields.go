package timeline

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
)

// Ignore key-shaped strings inside quoted request, referrer, user-agent or
// message text. Only a key token outside quotes can introduce a field.
func keyValues(s string, m map[string]string, trace *traceFields) {
	if !strings.Contains(s, "=") {
		return
	}
	for i, n := 0, 0; i < len(s); {
		if n >= 80 {
			trace.truncated = true
			return
		}
		for i < len(s) && strings.ContainsRune(" \t,;[]", rune(s[i])) {
			i++
		}
		start := i
		for i < len(s) && !strings.ContainsRune(" \t,;[]=\"'", rune(s[i])) {
			i++
		}
		name := s[start:i]
		field := i < len(s) && s[i] == '=' && len(name) > 0 && len(name) <= 49
		if i < len(s) && s[i] == '=' {
			i++
		}
		start = i
		var quote byte
		for i < len(s) {
			c := s[i]
			if quote != 0 {
				if c == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				if c == quote {
					quote = 0
				}
			} else if c == '"' || c == '\'' {
				quote = c
			} else if strings.ContainsRune(" \t,;[]", rune(c)) {
				break
			}
			i++
		}
		if quote != 0 {
			trace.truncated = true
		}
		if field && quote == 0 {
			v := s[start:i]
			if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
				v = v[1 : len(v)-1]
			}
			key := strings.ToLower(name)
			trace.observe(key, v, 0)
			if m[key] == "" {
				m[key] = v
			}
			n++
		}
		if i < len(s) {
			i++
		}
	}
}

var conn = regexp.MustCompile(`^([^()]+)\(\d+\)$`)

func canonicalIP(s string) string {
	if a, e := netip.ParseAddrPort(s); e == nil {
		return a.Addr().Unmap().String()
	}
	if v := conn.FindStringSubmatch(s); v != nil {
		s = v[1]
	}
	if a, e := netip.ParseAddr(strings.Trim(s, "[]")); e == nil {
		return a.Unmap().String()
	}
	return ""
}

// W3C version 00. The parent span varies between services on the same trace.
var traceParent = regexp.MustCompile(`^00-([a-f0-9]{32})-([a-f0-9]{16})-[a-f0-9]{2}$`)

// Generic projection cannot establish which payload supplied a trace ID.
// Keep database connection IDs separate from explicit application sessions.
// Explicitly mapped inputs already select a single path per field.
type traceFields struct {
	request, session, appSession       string
	invalid, invalidSession, truncated bool
}

func (t *traceFields) observe(k string, x any, depth int) {
	var id *string
	switch k {
	case "traceparent":
		if x == nil || x == "" || x == "-" {
			return
		}
		s, _ := x.(string)
		parent := traceParent.FindStringSubmatch(s)
		if parent == nil || strings.Trim(parent[1], "0") == "" || strings.Trim(parent[2], "0") == "" {
			t.invalid = true
			return
		}
		id, x = &t.request, parent[1]
	case "request_id", "requestid", "x_request_id", "x-request-id", "trace_id", "rid":
		id = &t.request
	case "session_id", "sessionid", "sid":
		id = &t.session
	case "application_session_id":
		id = &t.appSession
	default:
		return
	}
	var value string
	scalar := true
	switch v := x.(type) {
	case string:
		value = v
	case json.Number:
		value = v.String()
	case nil:
		return
	default:
		scalar = false
	}
	if scalar && value == "" {
		return
	}
	if depth > 0 || !scalar || *id != "" && *id != value {
		t.invalid = true
		if id == &t.session {
			t.invalidSession = true
		}
	}
	*id = value
}
func (t traceFields) unsafe() bool {
	return t.invalid || t.truncated && (t.request != "" || t.session != "" || t.appSession != "")
}

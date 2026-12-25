package nginx

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"piperroot/internal/jsoncheck"
)

var variable = regexp.MustCompile(`\$[a-zA-Z0-9_]+|\$\{[a-zA-Z0-9_]+\}`)
var backendStatus = regexp.MustCompile(`^(?:-|[0-9]{3})(?:(?:, | : )(?:-|[0-9]{3})){0,31}$`)
var backendTime = regexp.MustCompile(`^(?:-|[0-9]{1,9}(?:\.[0-9]{1,6})?)(?:(?:, | : )(?:-|[0-9]{1,9}(?:\.[0-9]{1,6})?)){0,31}$`)

// Interpret Nginx variable names, never the output labels chosen by a
// particular site. Inbound header and query variables cannot supply identity.
var projection = map[string]string{
	"remote_addr": "ip", "time_iso8601": "timestamp", "time_local": "timestamp",
	"request": "request", "request_uri": "request", "uri": "request", "request_method": "method",
	"status": "status", "body_bytes_sent": "bytes", "bytes_sent": "bytes",
	"request_id": "request_id", "server_name": "app", "remote_user": "user",
	"http_user_agent": "agent", "http_x_forwarded_for": "forwarded",
	"upstream_status": "upstream_status", "upstream_response_time": "upstream_response_time",
}

type column struct {
	key, dest, literal string
	numeric            bool
}
type Format struct {
	re       *regexp.Regexp
	columns  []column
	ErrorLog bool
}

func varName(s string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(s, "$"), "{"), "}")
}

func Compile(raw string) *Format {
	if len(raw) > 4096 {
		return nil
	}
	list, err := directives("log_format test " + raw + ";")
	if err != nil || len(list) != 1 {
		return nil
	}
	return compile(list[0][2:])
}

func compile(args []string) *Format {
	if len(args) == 0 {
		return nil
	}
	escape := "default"
	if strings.HasPrefix(args[0], "escape=") {
		escape = strings.TrimPrefix(args[0], "escape=")
		args = args[1:]
	}
	pattern := strings.Join(args, "")
	if len(pattern) == 0 || len(pattern) > 4096 {
		return nil
	}
	parts := variable.FindAllStringIndex(pattern, 65)
	if len(parts) == 0 || len(parts) > 64 {
		return nil
	}
	var f Format
	var b strings.Builder
	isJSON := strings.HasPrefix(strings.TrimSpace(pattern), "{")
	if isJSON && escape != "json" || !isJSON && escape != "default" {
		return nil
	}
	if !isJSON {
		b.WriteByte('^')
	}
	prev := 0
	for _, part := range parts {
		literal := pattern[prev:part[0]]
		value := pattern[part[0]:part[1]]
		if strings.Contains(literal, "$") {
			return nil
		}
		if isJSON {
			b.WriteString(literal)
			if part[0] > 0 && part[1] < len(pattern) && pattern[part[0]-1] == '"' && pattern[part[1]] == '"' {
				b.WriteString(value)
			} else {
				switch varName(value) {
				case "status", "body_bytes_sent", "bytes_sent", "request_time", "request_length", "msec", "connection", "connection_requests":
				default:
					return nil
				}
				b.WriteString(`"@number:` + value + `"`)
			}
		} else {
			if prev > 0 && literal == "" {
				return nil
			}
			b.WriteString(regexp.QuoteMeta(literal))
			// Delimiter characters embedded in unquoted free text would
			// allow the rest of the row to shift to different variables.
			capture := "(.*)"
			if part[1] < len(pattern) {
				delim := pattern[part[1]]
				if delim > 127 || strings.ContainsRune("\r\n$", rune(delim)) {
					return nil
				}
				capture = "([^" + regexp.QuoteMeta(string(delim)) + "]*)"
			}
			b.WriteString(capture)
			f.columns = append(f.columns, column{dest: projection[varName(value)]})
		}
		prev = part[1]
	}
	if strings.Contains(pattern[prev:], "$") {
		return nil
	}
	if isJSON {
		b.WriteString(pattern[prev:])
		var obj map[string]json.RawMessage
		template := []byte(b.String())
		if jsoncheck.Check(template) != nil || json.Unmarshal(template, &obj) != nil || len(obj) > 96 {
			return nil
		}
		variables := 0
		for key, raw := range obj {
			if strings.Contains(key, "$") || len(key) > 128 {
				return nil
			}
			c := column{key: key}
			var text string
			if json.Unmarshal(raw, &text) == nil && strings.Contains(text, "$") {
				name, number := strings.CutPrefix(text, "@number:")
				if variable.FindString(name) != name {
					return nil
				}
				c.dest = projection[varName(name)]
				c.numeric = number
				variables++
			} else {
				if raw[0] == '{' || raw[0] == '[' {
					return nil
				}
				c.literal = string(raw)
			}
			f.columns = append(f.columns, c)
		}
		if variables != len(parts) {
			return nil
		}
	} else {
		b.WriteString(regexp.QuoteMeta(pattern[prev:]))
		b.WriteByte('$')
		var err error
		f.re, err = regexp.Compile(b.String())
		if err != nil {
			return nil
		}
	}
	used := map[string]bool{}
	for _, c := range f.columns {
		if c.dest != "" && used[c.dest] {
			return nil
		}
		used[c.dest] = true
	}
	if !used["timestamp"] || !used["request"] {
		return nil
	}
	return &f
}

// Decode returns only projected web fields. Any shape mismatch stays
// unparsed instead of being passed to the generic event classifier.
func (f *Format) Decode(line string) (map[string]string, bool) {
	if f == nil || f.ErrorLog || len(line) > 16384 {
		return nil, false
	}
	var fields []string
	var obj map[string]json.RawMessage
	if f.re != nil {
		fields = f.re.FindStringSubmatch(line)
		if len(fields) != len(f.columns)+1 {
			return nil, false
		}
	} else if jsoncheck.Check([]byte(line)) != nil || json.Unmarshal([]byte(line), &obj) != nil || len(obj) != len(f.columns) {
		return nil, false
	}
	m := map[string]string{}
	for i, c := range f.columns {
		var v string
		if f.re != nil {
			v = fields[i+1]
		} else {
			raw, ok := obj[c.key]
			if !ok {
				return nil, false
			}
			if c.literal != "" {
				if string(raw) != c.literal {
					return nil, false
				}
				continue
			}
			if c.numeric {
				if raw[0] < '0' || raw[0] > '9' {
					return nil, false
				}
				v = string(raw)
			} else if raw[0] != '"' || json.Unmarshal(raw, &v) != nil {
				return nil, false
			}
		}
		if c.dest == "" {
			continue
		}
		if strings.ContainsAny(v, "\r\n\x00") || (len(v) > 1024 && c.dest != "request" && c.dest != "agent") {
			return nil, false
		}
		if v == "-" && c.dest != "request" && c.dest != "timestamp" && c.dest != "status" {
			continue
		}
		switch c.dest {
		case "bytes", "status":
			if _, err := strconv.ParseUint(v, 10, 64); err != nil || c.dest == "status" && len(v) != 3 {
				return nil, false
			}
		case "upstream_status":
			if !backendStatus.MatchString(v) {
				return nil, false
			}
		case "upstream_response_time":
			if !backendTime.MatchString(v) {
				return nil, false
			}
		}
		m[c.dest] = v
	}
	if m["request"] == "" || m["timestamp"] == "" {
		return nil, false
	}
	return m, true
}
func (f *Format) Convert(line string) (string, bool) {
	m, ok := f.Decode(line)
	if !ok {
		return line, false
	}
	b, _ := json.Marshal(m)
	return string(b), true
}

package nginx

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var combined = regexp.MustCompile(`"([A-Z]{3,16}) ([^"]{1,}) HTTP/[0-9.]+"\s+(\d{3})\s+(\d+|-)(?:\s+"[^"]*"\s+"([^"]*)")?`)
var comments = regexp.MustCompile(`/\*[^*]{0,80}\*/`)

func Parse(s string, m map[string]string) {
	if v := combined.FindStringSubmatch(s); v != nil {
		m["method"], m["request"], m["status"], m["bytes"], m["agent"] = v[1], v[2], v[3], v[4], v[5]
	}
	if parts := strings.Fields(m["request"]); len(parts) >= 2 && strings.HasPrefix(parts[len(parts)-1], "HTTP/") {
		m["method"] = parts[0]
		m["request"] = parts[1]
	}
	raw := m["request"]
	m["endpoint"], _, _ = strings.Cut(raw, "?")
	for range 2 {
		v, err := url.QueryUnescape(raw)
		if err != nil || v == raw {
			break
		}
		raw = v
	}
	m["request"] = strings.Join(strings.Fields(comments.ReplaceAllString(raw, " ")), " ")
}
func Large(m map[string]string, limit int64) bool {
	n, _ := strconv.ParseInt(m["bytes"], 10, 64)
	return n >= limit
}

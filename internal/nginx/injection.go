package nginx

import (
	libinjection "github.com/corazawaf/libinjection-go"
	d "piperroot/internal/detection"
	"strings"
)

// Evaluate bounded values from the already decoded request. Raw query
// strings and libinjection fingerprints stay out of reports.
func Injection(request string, hits []d.Rule) []d.Rule {
	_, query, ok := strings.Cut(request, "?")
	if !ok || len(query) > 16384 {
		return nil
	}
	sql, xss := false, false
	for _, h := range hits {
		switch h.ID {
		case "WEB.sql", "WEB.union", "WEB.blind":
			sql = true
		case "WEB.xss":
			xss = true
		}
	}
	var out []d.Rule
	for field := range strings.SplitSeq(query, "&") {
		_, value, ok := strings.Cut(field, "=")
		if !ok || len(value) < 3 || len(value) > 4096 {
			continue
		}
		if !sql {
			if suspect, _ := libinjection.IsSQLi(value); suspect {
				r := d.Signal("WEB.injection", "Web", "HIGH", "Medium", "SQL injection pattern in a request parameter", "Search syntax or user-supplied code", "Check the request ID against application errors and database audit records")
				r.Status = d.Attempt
				out = append(out, r)
				sql = true
			}
		}
		if !xss && libinjection.IsXSS(value) {
			r := d.Signal("WEB.scriptInput", "Web", "MEDIUM", "Medium", "Script injection pattern in a request parameter", "An editor accepting HTML", "Check the response context and application encoding")
			r.Status = d.Attempt
			out = append(out, r)
			xss = true
		}
		if sql && xss {
			break
		}
	}
	return out
}

package timeline

import (
	"net/netip"
	"path"
	"piperroot/configs"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/nginx"
	"regexp"
	"strings"
	"time"
)

var nginxError = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(emerg|alert|crit|error|warn|notice|info|debug)\] (\d+)#\d+: `)
var nginxContext = regexp.MustCompile(`, client: ([0-9a-fA-F:.]+), server: [^,]*, request: "([A-Z]{3,16} [^"\r\n]+ HTTP/[0-9.]+)"(?:, |$)`)
var apacheError = regexp.MustCompile(`^\[([A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})? [0-9]{4})\] \[(?:[a-zA-Z0-9_-]+:)?(emerg|alert|crit|error|warn|notice|info|debug|trace[1-8])\](?: \[pid ([0-9]+)(?::tid [0-9]+)?\])?(?: \[client (\[[^\]\r\n]+\]:[0-9]+|[^\]\r\n]+)\])?(?: |$)`)
var phpError = regexp.MustCompile(`^\[(\d{2}-[A-Za-z]{3}-\d{4} \d\d:\d\d:\d\d)(?: ([A-Za-z0-9_+:/-]{1,64}))?\] (?:PHP )?(Fatal error|Parse error|Warning|Notice|Deprecated|ERROR|WARNING|NOTICE|ALERT|DEBUG):`)

func apacheLogPath(p string) bool {
	return strings.Contains(p, "/apache2/") || strings.Contains(p, "/apache/") || strings.Contains(p, "/httpd/")
}

func apacheClientIP(client string) netip.Addr {
	if endpoint, err := netip.ParseAddrPort(client); err == nil {
		return endpoint.Addr().Unmap()
	}
	if addr, err := netip.ParseAddr(client); err == nil && addr.Is4() {
		return addr
	}
	// Apache's default %a omits the brackets around IPv6 address-and-port pairs.
	if i := strings.LastIndexByte(client, ':'); i > 0 {
		if endpoint, err := netip.ParseAddrPort("[" + client[:i] + "]" + client[i:]); err == nil {
			return endpoint.Addr().Unmap()
		}
	}
	return netip.Addr{}
}

// Treat free-form diagnostics as text, never as a set of key=value claims.
func serverError(a ev.Artifact, n int, p, s string, c configs.Config, loc *time.Location, eng d.Engine) (Event, bool) {
	e := Event{Source: a.Path, SHA256: a.SHA256, Line: n, Fields: map[string]string{}}
	var stamp time.Time
	var err error
	assumed := true
	switch {
	case strings.Contains(p, "/nginx/") && strings.Contains(path.Base(p), "error"):
		parts := nginxError.FindStringSubmatch(s)
		if parts == nil {
			return Event{}, false
		}
		e.Module = "web"
		e.Action = "nginx." + parts[2]
		e.Fields["pid"] = parts[3]
		stamp, err = time.ParseInLocation("2006/01/02 15:04:05", parts[1], loc)
		if matches := nginxContext.FindAllStringSubmatch(s, 2); len(matches) == 1 && strings.Count(s, ", client: ") == 1 {
			v := matches[0]
			if ip, parseErr := netip.ParseAddr(v[1]); parseErr == nil {
				e.Fields["ip"] = ip.Unmap().String()
				fields := map[string]string{"request": v[2], "text": s}
				nginx.Parse("", fields)
				e.Fields["method"] = d.Safe(fields["method"])
				e.Fields["endpoint"] = d.Safe(fields["endpoint"])
				e.Hits = eng.Match("web", fields)
			}
		}
	case apacheLogPath(p) && strings.Contains(path.Base(p), "error"):
		parts := apacheError.FindStringSubmatch(s)
		if parts == nil {
			return Event{}, false
		}
		e.Module = "web"
		e.Action = "apache." + parts[2]
		if parts[3] != "" {
			e.Fields["pid"] = parts[3]
		}
		stamp, err = time.ParseInLocation("Mon Jan 2 15:04:05 2006", parts[1], loc)
		if ip := apacheClientIP(parts[4]); ip.IsValid() {
			e.Fields["ip"] = ip.String()
		}
		e.Hits = eng.Match("web", map[string]string{"text": s})
	case strings.Contains(p, "/php/") || strings.Contains(path.Base(p), "php") || strings.Contains(p, "/php-fpm/"):
		if !strings.Contains(path.Base(p), ".log") {
			return Event{}, false
		}
		parts := phpError.FindStringSubmatch(s)
		if parts == nil {
			return Event{}, false
		}
		e.Module = "application"
		e.Action = "php." + strings.ToLower(strings.ReplaceAll(parts[3], " ", "_"))
		if zone := parts[2]; zone != "" {
			assumed = false
			switch {
			case zone == "UTC" || zone == "GMT":
				loc = time.UTC
			case zone == c.Timezone && strings.Contains(zone, "/"):
				// Use only the preloaded operator-selected timezone.
			default:
				e.Fields["parse_warning"] = "unresolved PHP timezone"
			}
		}
		if err == nil && e.Fields["parse_warning"] == "" {
			stamp, err = time.ParseInLocation("02-Jan-2006 15:04:05", parts[1], loc)
		}
		e.Hits = eng.Match("application", map[string]string{"text": s})
	default:
		return Event{}, false
	}
	if err != nil {
		e.Fields["parse_warning"] = "invalid server error timestamp or zone"
	}
	if e.Fields["parse_warning"] == "" {
		e.Time = stamp.UTC().Format(Layout)
		if assumed {
			e.Fields["time_basis"] = "assumed timezone or inferred year"
		}
		e.Parsed = true
	}
	return e, true
}

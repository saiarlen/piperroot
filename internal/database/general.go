package database

import (
	"bytes"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Only recognize native general query logs. An engine directory alone cannot
// tell us whether a log is a general, slow, audit or error log.
var generalBanner = regexp.MustCompile(`^(?:/[^\r\n,]{1,100}/)?(?:mysqld|mariadbd), Version: [^\r\n]{1,128} started with:\r?$`)
var generalFilename = regexp.MustCompile(`^(?:(?:mysql|mariadb)[._-])?(?:general|queries)\.log(?:\.[0-9]+)?$`)
var generalPrefix = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})|[0-9]{6} [ 0-9][0-9]:[0-9]{2}:[0-9]{2}|\t)\t *([0-9]{1,20}) ([A-Za-z][A-Za-z_ ]{0,30})\t`)
var generalAccount = regexp.MustCompile(`^([A-Za-z0-9_.-]{1,128})@([A-Za-z0-9_.:-]{1,253}) on ([A-Za-z0-9_$.-]{0,128})(?: using (?:Socket|TCP/IP|SSL/TLS|Named Pipe|Shared Memory))?$`)
var changeSchema = regexp.MustCompile(`(?i)^\s*use\b`)

type General struct {
	Engine  string
	last    string
	clients map[string]generalClient
	epoch   int
}

type generalClient struct {
	user, host, db string
	line           int
}

// NativeLogName is a filename hint for coverage only. Parsing still
// requires the respective format's evidence checks.
func NativeLogName(name string) bool {
	return generalFilename.MatchString(path.Base(name)) || slowFile.MatchString(name)
}

func NewGeneral(name string, head []byte) *General {
	line, _, _ := bytes.Cut(head, []byte("\n"))
	if generalBanner.Match(line) {
		engine := "MySQL"
		if bytes.Contains(bytes.ToLower(line), []byte("mariadb")) {
			engine = "MariaDB"
		}
		return &General{Engine: engine}
	}
	if generalFilename.MatchString(path.Base(strings.TrimSuffix(name, ".gz"))) {
		if m := generalPrefix.FindSubmatch(line); m != nil {
			if len(m[1]) == 15 || len(m[1]) == 1 {
				return &General{Engine: "MariaDB"}
			}
			return &General{Engine: "MySQL"}
		}
	}
	return nil
}

// Preserve the full SQL body through the next syntactically framed record.
// Unsupported commands still end the preceding statement.
func GeneralSQL(head []byte) bool {
	m := generalPrefix.FindSubmatch(head)
	if m == nil {
		return false
	}
	switch string(m[3]) {
	case "Query", "Execute", "Prepare":
		return true
	}
	return false
}
func ServerBanner(head []byte) bool {
	line, _, _ := bytes.Cut(head, []byte("\n"))
	return generalBanner.Match(line)
}
func GeneralBoundary(head []byte) bool {
	line, _, _ := bytes.Cut(head, []byte("\n"))
	return generalPrefix.Match(line) || generalBanner.Match(line)
}

func (g *General) Reset() {
	g.epoch++
	g.last = ""
	g.clients = nil
}

func (g *General) Record(raw string, n int) map[string]string {
	gap := func() map[string]string {
		g.Reset()
		return map[string]string{"engine": g.Engine, "parse_warning": "malformed or unsupported general log entry"}
	}
	m := map[string]string{"engine": g.Engine, "outcome": "unknown"}
	if generalBanner.MatchString(raw) || strings.HasPrefix(raw, "Tcp port: ") || strings.HasPrefix(raw, "Time") && strings.Join(strings.Fields(raw), " ") == "Time Id Command Argument" {
		g.Reset()
		m["action"] = "general.header"
		return m
	}
	pos := generalPrefix.FindStringSubmatchIndex(raw)
	if pos == nil {
		return gap()
	}
	stamp, id, command, body := raw[pos[2]:pos[3]], raw[pos[4]:pos[5]], raw[pos[6]:pos[7]], raw[pos[1]:]
	if _, err := strconv.ParseUint(id, 10, 64); err != nil || len(id) > 1 && id[0] == '0' {
		return gap()
	}
	if g.Engine == "MariaDB" {
		if stamp == "\t" {
			if g.last == "" {
				return gap()
			}
			m["timestamp_origin"] = "previous general log second"
		} else {
			if len(stamp) != 15 {
				return gap()
			}
			if stamp[7] == ' ' {
				stamp = stamp[:7] + "0" + stamp[8:]
			}
			t, err := time.Parse("060102 15:04:05", stamp)
			if err != nil {
				return gap()
			}
			g.last = t.Format("2006-01-02 15:04:05")
		}
		stamp = g.last
	} else if !validNativeISO(stamp) {
		return gap()
	}
	m["timestamp"], m["connection"], m["action"] = stamp, id, command
	client, known := g.clients[id]
	switch command {
	case "Connect":
		delete(g.clients, id)
		if strings.HasPrefix(body, "Access denied for user ") {
			if !denialFields(m, body) || id == "0" {
				return gap()
			}
			m["generation"] = strconv.Itoa(g.epoch)
			m["connection_line"] = strconv.Itoa(n)
			return m
		}
		parts := generalAccount.FindStringSubmatch(body)
		if parts == nil || len(g.clients) >= 4096 || id == "0" {
			return gap()
		}
		if g.clients == nil {
			g.clients = map[string]generalClient{}
		}
		client = generalClient{strings.Clone(parts[1]), strings.Clone(parts[2]), strings.Clone(parts[3]), n}
		g.clients[strings.Clone(id)] = client
		known = true
	case "Quit":
		if body != "" {
			return gap()
		}
		delete(g.clients, id)
	case "Init DB":
		// A request to change the database does not establish the result.
		client.db = ""
		if known {
			g.clients[strings.Clone(id)] = client
		}
	case "Prepare":
		// Do not treat a prepared statement as an execution.
		if body == "" {
			return gap()
		}
	case "Query", "Execute":
		if strings.TrimSpace(body) == "" {
			return gap()
		}
		m["statement"] = body
		if known && client.db != "" && (changeSchema.MatchString(body) || strings.Contains(body, ";") || strings.HasPrefix(strings.TrimSpace(body), "/*") || strings.HasPrefix(strings.TrimSpace(body), "--") || strings.HasPrefix(strings.TrimSpace(body), "#")) {
			client.db = ""
			g.clients[strings.Clone(id)] = client
		}
	default:
		return gap()
	}
	if known {
		m["user"], m["database"], m["connection_line"] = client.user, client.db, strconv.Itoa(client.line)
		if addr, err := netip.ParseAddr(client.host); err == nil {
			m["ip"] = addr.Unmap().String()
		} else {
			m["client_host"] = client.host
		}
	}
	m["generation"] = strconv.Itoa(g.epoch)
	return m
}

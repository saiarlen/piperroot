package database

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	errorLog     = regexp.MustCompile(`/errorlog(?:\.\d+)?(?:\.gz)?$`)
	sqlHeader    = regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,7})?)\s+(Logon|Server|spid\d+s?)\s+(.+)$`)
	sqlLogin     = regexp.MustCompile(`^Login (failed|succeeded) for user '([^'[:cntrl:]]{1,256})'\.\s+.*\[CLIENT: ([^\]]+)\]\s*$`)
	sqlConfig    = regexp.MustCompile(`^Configuration option '([A-Za-z0-9 _()./-]{1,128})' changed from (-?\d{1,10}) to (-?\d{1,10})\. Run the RECONFIGURE statement to install\.$`)
	oracleAlert  = regexp.MustCompile(`/alert_[^/]+\.log(?:\.\d+)?(?:\.gz)?$`)
	oracleCode   = regexp.MustCompile(`^ORA-(\d{5}):\s+\S`)
	sqlState     = regexp.MustCompile(`^Error: (\d+), Severity: (\d+), State: (\d+)\.$`)
	listenerLog  = regexp.MustCompile(`/listener\.log(?:\.\d+)?(?:\.gz)?$`)
	listenerAddr = regexp.MustCompile(`(?i)^\(ADDRESS=\(PROTOCOL=tcps?\)\(HOST=([^()]+)\)\(PORT=(\d+)\)\)$`)
	serviceName  = regexp.MustCompile(`^[a-zA-Z0-9_.#$-]{1,255}$`)
	aclLog       = regexp.MustCompile(`/redis[-_/]acl(?:[-_]log)?\.jsonl(?:\.\d+)?(?:\.gz)?$`)
)

// AccessLog handles native records before free-text matching. JSON is checked
// for ambiguous keys by the event reader before dispatch.
func AccessLog(path, raw string, loc *time.Location) (time.Time, string, map[string]string) {
	switch {
	case strings.Contains(path, "/errorlog") && errorLog.MatchString(path):
		if h := sqlHeader.FindStringSubmatch(raw); h != nil {
			return serverLog(h, loc)
		}
	case strings.Contains(path, "/alert_") && oracleAlert.MatchString(path):
		// Alert timestamps often occupy a separate record. Do not borrow a
		// time or identity from surrounding text or the file's modification time.
		if code := oracleCode.FindStringSubmatch(strings.TrimSpace(raw)); code != nil {
			m := map[string]string{"engine": "Oracle", "error_code": "ORA-" + code[1]}
			switch code[1] {
			case "02002", "09925":
				return time.Time{}, "audit.writeFailure", m
			case "01017":
				m["authentication"] = "failure"
				return time.Time{}, "login.failure", m
			default:
				return time.Time{}, "server.error", m
			}
		}
	case strings.Contains(path, "/listener.log") && listenerLog.MatchString(path) && strings.Contains(raw, " * "):
		return listener(raw, loc)
	case strings.Contains(path, "acl") && aclLog.MatchString(path):
		return redisACL(raw)
	}
	return time.Time{}, "", nil
}

func accessGap(engine string) (time.Time, string, map[string]string) {
	return time.Time{}, "unparsed", map[string]string{"engine": engine, "parse_warning": "invalid or unsupported database access record"}
}

func serverLog(h []string, loc *time.Location) (time.Time, string, map[string]string) {
	at, err := time.ParseInLocation("2006-01-02 15:04:05", h[1], loc)
	if err != nil || at.Year() < 1 {
		return accessGap("SQL Server")
	}
	m := map[string]string{"engine": "SQL Server", "time_basis": "assumed timezone", "component": h[2]}
	if code := sqlState.FindStringSubmatch(h[3]); code != nil {
		m["error_code"], m["severity"], m["state"] = code[1], code[2], code[3]
		return at, "server.error", m
	}
	if option := sqlConfig.FindStringSubmatch(h[3]); option != nil && h[2] != "Logon" {
		m["setting"], m["previous_value"], m["configured_value"] = option[1], option[2], option[3]
		m["outcome_note"] = "Configured value only. Effective state unverified."
		return at, "server.configuration", m
	}
	if h[2] != "Logon" || !strings.HasPrefix(h[3], "Login ") {
		return at, "server.diagnostic", m
	}
	row := sqlLogin.FindStringSubmatch(h[3])
	if row == nil || strings.Count(h[3], "[CLIENT:") != 1 {
		return accessGap("SQL Server")
	}
	if row[3] == "<local machine>" {
		m["transport"] = "local"
	} else if addr, err := netip.ParseAddr(row[3]); err == nil && addr.Zone() == "" {
		m["ip"] = addr.Unmap().String()
	} else {
		return accessGap("SQL Server")
	}
	m["user"] = row[2]
	m["authentication"] = "failure"
	if row[1] == "succeeded" {
		m["authentication"] = "success"
	}
	return at, "login." + m["authentication"], m
}

// A listener can hand off a connection before the database authenticates it.
// CID is client-supplied. Read the peer from the separate ADDRESS field.
func listener(raw string, loc *time.Location) (time.Time, string, map[string]string) {
	row := strings.SplitN(raw, " * ", 7)
	if len(row) != 6 || !strings.HasPrefix(row[1], "(CONNECT_DATA=") || !strings.HasSuffix(row[1], ")") || row[3] != "establish" || !serviceName.MatchString(row[4]) {
		return accessGap("Oracle")
	}
	at, err := time.ParseInLocation("02-Jan-2006 15:04:05", row[0], loc)
	addr := listenerAddr.FindStringSubmatch(row[2])
	code, codeErr := strconv.ParseUint(strings.TrimSpace(row[5]), 10, 32)
	if err != nil || at.Year() < 1 || addr == nil || codeErr != nil {
		return accessGap("Oracle")
	}
	ip, err := netip.ParseAddr(addr[1])
	port, portErr := strconv.ParseUint(addr[2], 10, 16)
	if err != nil || ip.Zone() != "" || portErr != nil || port == 0 {
		return accessGap("Oracle")
	}
	m := map[string]string{"engine": "Oracle", "time_basis": "assumed timezone", "ip": ip.Unmap().String(), "service": row[4], "return_code": strconv.FormatUint(code, 10)}
	if code != 0 {
		return at, "listener.refused", m
	}
	return at, "listener.accepted", m
}

func redisACL(raw string) (time.Time, string, map[string]string) {
	var row struct {
		Count            uint64
		Reason, Username string
		Client           string `json:"client-info"`
		First            *int64 `json:"timestamp-created"`
		Last             *int64 `json:"timestamp-last-updated"`
	}
	if json.Unmarshal([]byte(raw), &row) != nil || row.Count == 0 || row.Username == "" || len(row.Username) > 256 || strings.ContainsAny(row.Username, "\r\n\x00") {
		return accessGap("Redis")
	}
	m := map[string]string{"engine": "Redis", "user": row.Username, "acl_reason": row.Reason, "event_count": strconv.FormatUint(row.Count, 10)}
	action := "acl.denied"
	switch row.Reason {
	case "auth":
		action, m["authentication"] = "login.failure", "failure"
	case "command", "key", "channel":
		m["authorization"] = "failure"
	default:
		return accessGap("Redis")
	}
	var at time.Time
	if row.First != nil || row.Last != nil {
		if row.First == nil || row.Last == nil || *row.First < 1e12 || *row.Last < *row.First || *row.Last >= 1e13 {
			return accessGap("Redis")
		}
		at = time.UnixMilli(*row.Last).UTC()
		m["first_observed"] = time.UnixMilli(*row.First).UTC().Format(time.RFC3339Nano)
	}
	// An aggregate may contain attempts from several peers.
	if row.Count == 1 {
		for _, part := range strings.Fields(row.Client) {
			if value, ok := strings.CutPrefix(part, "addr="); ok {
				peer, err := netip.ParseAddrPort(value)
				if err != nil || peer.Addr().Zone() != "" || m["ip"] != "" {
					return accessGap("Redis")
				}
				m["ip"] = peer.Addr().Unmap().String()
			}
		}
	}
	return at, action, m
}

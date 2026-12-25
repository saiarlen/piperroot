package operating_system

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var binaryName = regexp.MustCompile(`(?i)(?:\.journal~?|\.xel|\.sqlaudit|\.sqlite3?|\.db|\.rdb|\.aof|\.pcap(?:ng)?|\.xz|\.zst|\.zip|\.tar|\.bz2|\.7z|\.deb|\.jar|\.class|\.dll|\.so(?:\.\d+)*|\.evtx|\.dmp|\.war|\.wal|\.bin|\.pyc|\.ibd|\.mdf|\.ldf|\.trc|lastlog|mysql-bin\.\d+|binlog\.\d+)$|/pg_wal/`)

func Opaque(p string) bool { return binaryName.MatchString(p) }

var utmp = regexp.MustCompile(`(?:^|/)(?:wtmp|btmp|utmp)(?:\.\d+)?$`)

func Accounting(p string) bool { return utmp.MatchString(p) }

// Linux glibc little-endian 384-byte utmp layout.
func Login(b []byte) map[string]string {
	m := map[string]string{}
	if len(b) != 384 {
		return m
	}
	v := binary.LittleEndian.Uint16(b)
	if v > 9 {
		return m
	}
	m["action"] = []string{"empty", "runlevel", "boot", "new time", "old time", "init", "login", "session", "exit", "accounting"}[v]
	m["user"] = strings.TrimRight(string(b[44:76]), "\x00")
	if n := binary.LittleEndian.Uint32(b[340:344]); n > 0 {
		m["timestamp"] = time.Unix(int64(n), 0).UTC().Format(time.RFC3339)
	}
	addr := b[348:364]
	if string(addr[4:]) == string(make([]byte, 12)) {
		addr = addr[:4]
	}
	if ip, ok := netip.AddrFromSlice(addr); ok && !ip.IsUnspecified() {
		m["ip"] = ip.String()
	}
	return m
}

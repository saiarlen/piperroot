package integrations

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// AIDE accepts a narrow, uncompressed text database with explicit column
// names. This is never used as a source of file paths to open.
type AIDE struct {
	started, ended     bool
	columns            int
	name, perm, digest int
}

func (a *AIDE) Parse(line string) (string, string, error) {
	if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
		return "", "", nil
	}
	if a.ended {
		return "", "", errors.New("trailing AIDE content")
	}
	if !a.started {
		if line != "@@begin_db" {
			return "", "", errors.New("expected AIDE database start")
		}
		a.started = true
		return "", "", nil
	}
	if line == "@@end_db" {
		a.ended = true
		return "", "", nil
	}
	fields := strings.Fields(line)
	if a.columns == 0 {
		if len(fields) < 4 || fields[0] != "@@db_spec" {
			return "", "", errors.New("expected AIDE column definitions")
		}
		a.columns = len(fields) - 1
		seen := map[string]bool{}
		for i, col := range fields[1:] {
			if seen[col] {
				return "", "", errors.New("repeated AIDE column")
			}
			seen[col] = true
			switch col {
			case "name":
				a.name = i
			case "perm":
				a.perm = i
			case "sha256":
				a.digest = i
			}
		}
		if !seen["name"] || !seen["perm"] || !seen["sha256"] {
			return "", "", errors.New("AIDE requires name, perm and sha256")
		}
		return "", "", nil
	}
	if len(fields) != a.columns {
		return "", "", errors.New("wrong AIDE column count")
	}
	mode, err := strconv.ParseUint(fields[a.perm], 8, 32)
	if err != nil {
		return "", "", errors.New("invalid AIDE permissions")
	}
	if mode&0170000 != 0100000 {
		return "", "", nil
	}
	path, err := url.PathUnescape(fields[a.name])
	path = strings.TrimPrefix(path, "/")
	if err != nil || !utf8.ValidString(path) || !fs.ValidPath(path) || path == "." || strings.ContainsAny(path, "\x00\n\r") {
		return "", "", errors.New("invalid AIDE path")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(fields[a.digest])
	if err != nil || len(b) != 32 {
		return "", "", errors.New("missing or invalid AIDE SHA-256 for regular file")
	}
	return path, hex.EncodeToString(b), nil
}
func (a AIDE) Complete() bool { return a.started && a.ended && a.columns != 0 }

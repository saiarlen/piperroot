package analysis

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"piperroot/internal/database"
)

// Bound each logical record before parsing. Continue through quoted CSV
// fields and native slow/general SQL bodies. Discard large records as a unit.
func logicalRecord(ctx context.Context, br *bufio.Reader, storage []byte, limit int, csv, slow, general bool) ([]byte, int, bool, error) {
	data := storage[:0]
	var quoted, afterQuote, oversize, slowBlock, timeHeader bool
	fieldStart := true
	generalBlock := false
	if general {
		head, _ := br.Peek(128)
		generalBlock = database.GeneralSQL(head)
	}
	lines := 0
	if slow {
		prefix, _ := br.Peek(12)
		timeHeader = bytes.HasPrefix(prefix, []byte("# Time:"))
		slowBlock = timeHeader || bytes.HasPrefix(prefix, []byte("# User@Host:"))
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, lines, false, err
		}
		part, err := br.ReadSlice('\n')
		if len(data)+len(part) > limit {
			oversize = true
		}
		if !oversize {
			data = append(data, part...)
		}
		if csv {
			for _, b := range part {
				if afterQuote {
					afterQuote = false
					if b == '"' {
						continue
					}
					quoted = false
				}
				if quoted {
					if b == '"' {
						afterQuote = true
					}
					continue
				}
				if b == '"' && fieldStart {
					quoted = true
				}
				fieldStart = b == ','
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if len(part) > 0 {
			lines++
		}
		if err != nil {
			return data, lines, oversize, err
		}
		if csv && quoted {
			continue
		}
		if generalBlock {
			next, e := br.Peek(256)
			if (len(next) > 0 || e != io.EOF) && !database.GeneralBoundary(next) {
				if e != nil && e != io.EOF && len(next) == 0 {
					return data, lines, oversize, e
				}
				continue
			}
		}
		if slowBlock {
			prefix, e := br.Peek(256)
			if len(prefix) == 0 && e != nil {
				return data, lines, oversize, e
			}
			newUser := bytes.HasPrefix(prefix, []byte("# User@Host:")) && !(timeHeader && lines == 1)
			if !newUser && !bytes.HasPrefix(prefix, []byte("# Time:")) && !database.ServerBanner(prefix) {
				continue
			}
		}
		return data, lines, oversize, nil
	}
}

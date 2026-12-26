package analysis

import (
	"archive/tar"
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	osfmt "piperroot/internal/operating_system"
	tl "piperroot/internal/timeline"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Decoding is incremental and never calls filesystem extraction functions.
// Non-regular members, unsafe names and nested archives remain opaque.
func (o Options) archive(ctx context.Context, a ev.Artifact, c *Coverage, eng d.Engine, loc *time.Location, push func(result) bool, br *bufio.Reader) {
	c.Module = "archive"
	tr := tar.NewReader(br)
	budget := o.Config.MaxExpanded
	for i := 1; ctx.Err() == nil; i++ {
		h, err := tr.Next()
		if err == io.EOF {
			// Consume bounded padding to check gzip checksum and reject hidden trailing members.
			buf := make([]byte, 8192)
			for {
				n, e := br.Read(buf)
				for _, v := range buf[:n] {
					if v != 0 {
						c.warn("unexpected bytes after tar end")
						return
					}
				}
				if e != nil {
					if e != io.EOF {
						c.warn(e.Error())
					}
					break
				}
			}
			return
		}
		if err != nil {
			c.warn("tar: " + err.Error())
			return
		}
		if i > min(10000, o.Config.MaxEntries) {
			c.warn("archive member limit")
			return
		}
		name := strings.TrimPrefix(strings.TrimSuffix(h.Name, "/"), "./")
		if h.Size < 0 || h.Size > budget {
			c.warn("archive logical expansion limit")
			return
		}
		budget -= h.Size
		if h.Typeflag == tar.TypeDir {
			continue
		}
		item := Coverage{Path: fmt.Sprintf("%s!%d/%s", a.Path, i, d.Clip(name, 4096)), Module: "archive", ScopeID: c.ScopeID, Archive: a.Path, Member: i}
		switch {
		case !fs.ValidPath(name) || strings.ContainsAny(name, "\\\x00") || name == "." || len(name) > 4096:
			item.warn("unsafe archive member name")
		case h.Typeflag != tar.TypeReg:
			item.warn("non-regular archive member")
		case h.Size < 0 || h.Size > o.Config.MaxFile:
			item.warn("archive member size limit")
		case osfmt.Opaque(name) || strings.HasSuffix(strings.ToLower(name), ".gz") || strings.HasSuffix(strings.ToLower(name), ".tgz"):
			item.warn("binary or nested archive preserved")
		default:
			item.Module = tl.Scope("/"+strings.ToLower(name), map[string]string{})
			if o.Config.Excluded(name) {
				item.warn("member excluded by configuration")
			}
			if o.Config.Mode == "quick" && (item.Module == "source" || h.Size > 16<<20) {
				item.warn("quick mode content exclusion")
			}
			if item.Issue == "" {
				child := a
				child.Path = name
				child.Mod = h.ModTime.UTC()
				emit := func(v result) bool {
					if v.event != nil {
						v.event.Source = item.Path
						if v.event.Fields == nil {
							v.event.Fields = map[string]string{}
						}
						v.event.Fields["archive"] = d.Safe(a.Path)
						v.event.Fields["member"] = fmt.Sprint(i)
					}
					return push(v)
				}
				r := &io.LimitedReader{R: tr, N: h.Size}
				reader := bufio.NewReaderSize(r, contentBufferSize(strings.ToLower(name), o.Config.MaxLine))
				// Exact path mappings apply only to standalone objects. A
				// member with the same name cannot borrow their authority.
				nested := o
				nested.Config.LogSources = nil
				nested.formats.Formats = nil
				nested.records(ctx, child, &item, eng, loc, emit, reader, nil, strings.ToLower(name))
				item.Expanded = h.Size - r.N - int64(reader.Buffered())
				// Prefix-only checks can leave bytes for the archive reader to skip.
				// Check that those bytes exist before reporting a short member.
				if r.N > 0 && item.Issue == "" {
					if _, err := io.Copy(io.Discard, ev.Reader{Ctx: ctx, R: r}); err != nil || r.N > 0 {
						item.warn("short or unreadable archive member")
					}
				}
			}
		}
		if !push(result{cov: &item}) {
			return
		}
	}
}

// BOM-aware UTF-16 reader. A malformed surrogate or trailing byte is an
// explicit coverage failure, never a silently substituted code point.
type wideReader struct {
	src *bufio.Reader
	big bool
}

func (w wideReader) unit() (uint16, error) {
	a, e := w.src.ReadByte()
	if e != nil {
		return 0, e
	}
	b, e := w.src.ReadByte()
	if e == io.EOF {
		return 0, io.ErrUnexpectedEOF
	}
	if e != nil {
		return 0, e
	}
	if w.big {
		a, b = b, a
	}
	return uint16(a) | uint16(b)<<8, nil
}
func (w wideReader) Read(p []byte) (int, error) {
	if len(p) < 4 {
		return 0, io.ErrShortBuffer
	}
	n := 0
	for len(p)-n >= 4 {
		v, e := w.unit()
		if e != nil {
			return n, e
		}
		r := rune(v)
		if utf16.IsSurrogate(r) {
			b, e := w.unit()
			if e != nil {
				return n, errors.New("incomplete UTF-16 surrogate pair")
			}
			r = utf16.DecodeRune(r, rune(b))
			if r == utf8.RuneError {
				return n, errors.New("invalid UTF-16 surrogate pair")
			}
		}
		n += utf8.EncodeRune(p[n:], r)
	}
	return n, nil
}

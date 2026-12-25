package analysis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"piperroot/internal/database"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	tl "piperroot/internal/timeline"
	"strconv"
	"strings"
	"time"
)

func (o Options) special(ctx context.Context, a ev.Artifact, c *Coverage, eng d.Engine, loc *time.Location, push func(result) bool, head string, r io.Reader) bool {
	if strings.HasPrefix(head, "\x37\x7f\x06\x82") || strings.HasPrefix(head, "\x37\x7f\x06\x83") {
		c.Module = "database"
		c.warn("SQLite WAL commit frames only. Page contents, SQL and user identity unavailable.")
		err := database.SQLiteWAL(r, o.Config.MaxExpanded, o.Config.MaxEntries, func(first, last int, pages uint32) bool {
			e := tl.Event{Source: a.Path, SHA256: a.SHA256, Line: last, Module: "database", Action: "database.change", Parsed: true, Fields: map[string]string{
				"engine": "SQLite", "operation": "COMMIT", "change_format": "sqlite_wal", "change_first_line": strconv.Itoa(first), "wal_frames": strconv.Itoa(last - first + 1), "database_pages": strconv.FormatUint(uint64(pages), 10),
			}}
			c.observe(e)
			return push(result{event: &e})
		})
		if err != nil {
			c.warn(err.Error())
		}
		return true
	}
	if strings.HasPrefix(head, "\xfebin") {
		c.Module = "database"
		err := tl.ReadBinlog(ctx, r, a, o.Config, eng, func(e tl.Event) bool {
			if strings.HasSuffix(e.Fields["operation"], " EVENT") {
				c.warn("Row event headers only. Row values, counts and transaction outcome not inferred.")
			}
			c.observe(e)
			return push(result{event: &e})
		})
		if err != nil {
			c.warn(err.Error())
		}
		return true
	}
	if strings.HasPrefix(head, "SQLite format 3\x00") && o.SQLite {
		c.Module = "database"
		c.warn("SQLite schema only, immutable copy without WAL or transaction history")
		err := database.Schema(ctx, filepath.Join(o.Dir, a.Object), func(n int, s string) bool {
			e := tl.Parse(a, n, s, o.Config, loc, eng)
			e.Fields["engine"] = "SQLite"
			e.Module = "database"
			for j := range e.Hits {
				e.Hits[j].Description = "Existing schema definition. " + e.Hits[j].Description
			}
			c.observe(e)
			return push(result{event: &e})
		})
		if err != nil {
			c.warn(err.Error())
		}
		return true
	}
	if a.Path != "@live/docker.json" {
		return false
	}
	c.Module = "container"
	data, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil {
		c.warn(err.Error())
		return true
	}
	err = dockerRecords(data, func(n int, line string) bool {
		e := tl.Parse(a, n, line, o.Config, loc, eng)
		e.Action = "container.inventory"
		e.Module = "container"
		e.Time = a.Mod.Format(tl.Layout)
		e.Parsed = true
		c.observe(e)
		return push(result{event: &e})
	})
	if err != nil {
		c.warn(err.Error())
	}
	return true
}
func dockerRecords(data []byte, emit func(int, string) bool) error {
	var records []json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) || json.Unmarshal(data, &records) != nil {
		return errors.New("unrecognized Docker list")
	}
	for i, b := range records {
		if !emit(i+1, string(b)) {
			return errors.New("container inventory interrupted")
		}
	}
	return nil
}

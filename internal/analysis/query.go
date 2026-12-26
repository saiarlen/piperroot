package analysis

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	d "piperroot/internal/detection"
	tl "piperroot/internal/timeline"
	"strings"
	"time"
)

type Filter struct {
	PriorityOrder                                                                 bool
	FindingContext                                                                bool
	Severity, Category, IP, User, File, App, Host, From, To, Search, Module, Rule string
	ID, Event, AfterEvent                                                         int64
	Limit, Offset                                                                 int
}

func Query(ctx context.Context, db *sql.DB, f Filter, timeline bool, fn func(tl.Finding) error) error {
	sel := "SELECT f.id,f.body,f.related,e.body FROM findings f JOIN events e ON e.id=f.event"
	where := []string{"1=1"}
	args := []any{}
	push := func(s string, v any) { where = append(where, s); args = append(args, v) }
	if timeline {
		sel = "SELECT 0,'{}','[]',e.body FROM events e"
		if f.Category != "" || f.Severity != "" || f.Rule != "" || f.ID > 0 {
			sel += " JOIN findings f ON e.id=f.event"
		}
		if f.FindingContext {
			where = append(where, "e.id IN (SELECT event FROM findings UNION SELECT CAST(j.value AS INTEGER) FROM findings, json_each(findings.related) j)")
		}
	}
	if f.ID > 0 {
		push("f.id=?", f.ID)
	}
	if f.Event > 0 {
		push("e.id=?", f.Event)
	}
	if f.AfterEvent > 0 {
		push("e.id>?", f.AfterEvent)
	}
	if f.Severity != "" {
		push("f.severity=?", strings.ToUpper(f.Severity))
	}
	if f.Category != "" {
		push("f.category=? COLLATE NOCASE", f.Category)
	}
	if f.Module != "" {
		push("e.module=?", f.Module)
	}
	if f.Rule != "" {
		push("f.rule=?", f.Rule)
	}
	if f.User != "" {
		push("e.username=?", f.User)
	}
	if f.IP != "" {
		addr, err := netip.ParseAddr(f.IP)
		if err != nil {
			return errors.New("expected a numeric IP address")
		}
		ip := addr.Unmap().String()
		prefix := ip + ":"
		if addr.Unmap().Is6() {
			prefix = "[" + ip + "]:"
		}
		where = append(where, "(e.ip=? OR e.destination=? OR instr(e.destination,?)=1)")
		args = append(args, ip, ip, prefix)
	}
	if f.File != "" {
		where = append(where, "(instr(e.source,?)>0 OR instr(json_extract(e.body,'$.Fields.file'),?)>0)")
		args = append(args, strings.TrimPrefix(f.File, "/"), f.File)
	}
	if f.App != "" {
		where = append(where, "(e.app=? OR json_extract(e.body,'$.Fields.site')=?)")
		args = append(args, f.App, f.App)
	}
	if f.Host != "" {
		push("json_extract(e.body,'$.Host')=?", f.Host)
	}
	if f.Search != "" {
		if timeline {
			push("instr(lower(e.body),lower(?))>0", f.Search)
		} else {
			push("instr(lower(e.body||f.body),lower(?))>0", f.Search)
		}
	}
	for _, v := range []struct{ k, s string }{{">=", f.From}, {"<=", f.To}} {
		if v.s != "" {
			t, e := time.Parse(time.RFC3339, v.s)
			if e != nil {
				return e
			}
			push("e.ts<>'' AND e.ts"+v.k+"?", t.UTC().Format(tl.Layout))
		}
	}
	q := sel + " WHERE " + strings.Join(where, " AND ")
	if timeline && strings.Contains(sel, "JOIN findings") {
		q += " GROUP BY e.id"
	}
	if timeline {
		q += " ORDER BY e.ts,e.id"
	} else if f.PriorityOrder {
		q += " ORDER BY CASE f.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END, f.id"
	} else {
		q += " ORDER BY f.id"
	}
	if f.Limit > 0 {
		q += " LIMIT ? OFFSET ?"
		args = append(args, f.Limit, f.Offset)
	}
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var x tl.Finding
		var r, b, refs string
		if err = rows.Scan(&x.ID, &r, &refs, &b); err != nil {
			return err
		}
		if err = json.Unmarshal([]byte(b), &x.Event); err != nil {
			return err
		}
		if err = json.Unmarshal([]byte(r), &x.Rule); err != nil {
			return err
		}
		if err = json.Unmarshal([]byte(refs), &x.Related); err != nil {
			return err
		}
		x.Limitations = tl.Limit
		x.Event.Source = d.Safe(x.Event.Source)
		x.Event.Action = d.Clean(x.Event.Action)
		x.Event.Module = d.Clean(x.Event.Module)
		x.Event.Time = d.Clean(x.Event.Time)
		x.Event.SHA256 = d.Clean(x.Event.SHA256)
		x.Rule.ID = d.Clean(x.Rule.ID)
		x.Rule.Severity = d.Clean(x.Rule.Severity)
		x.Rule.Confidence = d.Clean(x.Rule.Confidence)
		x.Rule.Status = d.Clean(x.Rule.Status)
		x.Rule.Description = d.Clean(x.Rule.Description)
		x.Rule.Next = d.Clean(x.Rule.Next)
		x.Rule.FalsePositive = d.Clean(x.Rule.FalsePositive)
		x.Event.Host = d.Safe(x.Event.Host)
		if err = fn(x); err != nil {
			return err
		}
	}
	return rows.Err()
}

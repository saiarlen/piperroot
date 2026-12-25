package terminal

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"piperroot/internal/analysis"
	d "piperroot/internal/detection"
	"strings"
)

func gapReason(v analysis.Coverage) string {
	parts := []string{}
	if v.Issue != "" {
		parts = append(parts, v.Issue)
	}
	if v.Unknown > 0 {
		parts = append(parts, fmt.Sprintf("%d unparsed", v.Unknown))
	}
	if v.Undated > 0 {
		parts = append(parts, fmt.Sprintf("%d undated", v.Undated))
	}
	if v.Inferred > 0 {
		parts = append(parts, fmt.Sprintf("%d inferred", v.Inferred))
	}
	return strings.Join(parts, " · ")
}
func (t Display) Source(v analysis.Coverage, width int) string {
	span := v.First
	if v.Last != v.First {
		span += " to " + v.Last
	}
	if span == "" {
		span = "no dated records"
	}
	heading := fmt.Sprintf("%s  %d/%d parsed", v.Module, v.Parsed, v.Records)
	if v.Engine != "" {
		heading += "  " + v.Engine
	}
	if width <= 0 {
		return fmt.Sprintf("%s  %s\n  %s   %s\n", v.Path, heading, span, gapReason(v))
	}
	return d.Clip(v.Path, width) + "\n  " + d.Clip(heading+"  "+gapReason(v), width-2) + "\n"
}
func Coverage(ctx context.Context, w io.Writer, t Display, db *sql.DB, f analysis.Filter, gaps, jsonOut bool) error {
	sep := ""
	if jsonOut {
		fmt.Fprint(w, "[")
	}
	e := analysis.Sources(ctx, db, f, gaps, func(c analysis.Coverage) error {
		if jsonOut {
			fmt.Fprint(w, sep)
			sep = ","
			return json.NewEncoder(w).Encode(c)
		}
		_, err := fmt.Fprint(w, t.Source(c, 0))
		return err
	})
	if e != nil {
		return e
	}
	if jsonOut {
		_, e = fmt.Fprintln(w, "]")
	}
	return e
}

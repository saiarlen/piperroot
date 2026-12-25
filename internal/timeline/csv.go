package timeline

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

type Columns []string

// Bind requires a header for mapped exports. Never infer a positional
// schema from a data row, even if it resembles PostgreSQL CSV.
func (c *Columns) Bind(line string, fields map[string]string) error {
	row, err := csv.NewReader(strings.NewReader(line)).Read()
	if err != nil || len(row) < 2 || len(row) > 128 {
		return errors.New("invalid mapped CSV header")
	}
	if err := validateHeader(row); err != nil {
		return err
	}
	for _, name := range fields {
		if !slices.Contains(row, name) {
			return errors.New("missing mapped CSV column")
		}
	}
	*c = row
	return nil
}

func validateHeader(row []string) error {
	seen := map[string]bool{}
	for i, name := range row {
		row[i] = strings.TrimSpace(strings.TrimPrefix(name, "\ufeff"))
		k := strings.ToLower(row[i])
		if len(k) > 96 || k == "" || seen[k] || strings.ContainsAny(name, "\n\r\x00") {
			return errors.New("invalid CSV header")
		}
		seen[k] = true
	}
	return nil
}

// The stream reader bounds the entire logical row and retains physical lines.
func (c *Columns) Convert(line string) (string, error) {
	r := csv.NewReader(strings.NewReader(line))
	row, e := r.Read()
	if e != nil {
		return line, e
	}
	if len(row) < 2 || len(row) > 128 {
		return line, errors.New("unrecognized CSV columns")
	}
	if *c == nil {
		if len(row) >= 23 && len(row[0]) >= 10 && row[0][4] == '-' {
			*c = strings.Fields("log_time user_name database_name process_id connection_from session_id session_line_num command_tag session_start_time virtual_transaction_id transaction_id error_severity sql_state_code message detail hint internal_query internal_query_pos context query query_pos location application_name backend_type leader_pid query_id")
			*c = (*c)[:min(len(row), len(*c))]
		} else {
			if err := validateHeader(row); err != nil {
				return line, err
			}
			*c = row
			return `{"action":"csv.header"}`, nil
		}
	}
	if len(*c) != len(row) {
		return line, errors.New("inconsistent CSV row")
	}
	m := map[string]string{}
	for i, k := range *c {
		m[k] = row[i]
	}
	b, e := json.Marshal(m)
	return string(b), e
}

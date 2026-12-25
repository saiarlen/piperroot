package detection

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// A narrow Sigma JSON profile, intentionally not a general Sigma compiler.
// Reject unsupported semantics instead of silently dropping constraints.
type sigmaTerm struct {
	field, op string
	values    []string
}
type sigmaMatch struct{ include, exclude []sigmaTerm }

func terms(selector map[string]json.RawMessage) ([]sigmaTerm, error) {
	if len(selector) == 0 || len(selector) > 16 {
		return nil, errors.New("Sigma selector requires 1 to 16 fields")
	}
	var out []sigmaTerm
	for name, raw := range selector {
		field, op, modified := strings.Cut(name, "|")
		key := map[string]string{"Image": "exe", "CommandLine": "cmd", "ParentImage": "parent_image", "User": "user", "ProcessId": "pid", "ParentProcessId": "ppid"}[field]
		if key == "" || modified && (op != "contains" && op != "startswith" && op != "endswith") {
			return nil, fmt.Errorf("unsupported Sigma field or modifier %q", name)
		}
		var values []string
		if len(raw) > 0 && raw[0] == '"' {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, err
			}
			values = []string{s}
		} else if err := json.Unmarshal(raw, &values); err != nil {
			return nil, err
		}
		if len(values) == 0 || len(values) > 32 {
			return nil, errors.New("invalid Sigma value list")
		}
		for i, s := range values {
			if len(s) == 0 || len(s) > 512 || strings.ContainsAny(s, "*?\\\x00") {
				return nil, errors.New("expected nonempty Sigma literal without wildcards or escapes")
			}
			values[i] = strings.ToLower(s)
		}
		out = append(out, sigmaTerm{key, op, values})
	}
	return out, nil
}

func parseSigma(b []byte) (Rule, error) {
	var raw struct {
		Title, ID, Description, Level, Status, Author, Date string
		Tags, References, Falsepositives                    []string
		Logsource                                           struct{ Product, Category string }
		Detection                                           struct {
			Selection, Filter map[string]json.RawMessage
			Condition         string
		}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e := dec.Decode(&raw); e != nil {
		return Rule{}, e
	}
	level := strings.ToUpper(raw.Level)
	switch level {
	case "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL":
	default:
		return Rule{}, errors.New("invalid Sigma level")
	}
	if dec.Decode(new(any)) != io.EOF || raw.Logsource.Product != "linux" || raw.Logsource.Category != "process_creation" || !id.MatchString(raw.ID) || len(raw.ID) > 74 || raw.Title == "" || len(raw.Title) > 512 || len(raw.Falsepositives) == 0 || raw.Falsepositives[0] == "" {
		return Rule{}, errors.New("expected one Linux process_creation Sigma object with ID, title, level and false positives")
	}
	if raw.Status != "" && raw.Status != "stable" && raw.Status != "test" && raw.Status != "experimental" {
		return Rule{}, errors.New("unsupported Sigma status")
	}
	var m sigmaMatch
	var err error
	m.include, err = terms(raw.Detection.Selection)
	if err != nil {
		return Rule{}, err
	}
	switch raw.Detection.Condition {
	case "selection":
		if raw.Detection.Filter != nil {
			return Rule{}, errors.New("unused Sigma filter")
		}
	case "selection and not filter":
		m.exclude, err = terms(raw.Detection.Filter)
		if err != nil {
			return Rule{}, err
		}
	default:
		return Rule{}, errors.New("unsupported Sigma condition")
	}
	r := Signal("SIGMA."+raw.ID, "Process", level, "Low", Safe(raw.Title), Safe(strings.Join(raw.Falsepositives, ", ")), "Check original process telemetry and local authorization. Snapshot observations cannot prove creation time")
	r.Required = "process"
	r.sigma = &m
	return r, nil
}
func selected(terms []sigmaTerm, fields map[string]string) bool {
	for _, term := range terms {
		value := strings.ToLower(fields[term.field])
		if value == "" {
			return false
		}
		hit := false
		for _, needle := range term.values {
			switch term.op {
			case "contains":
				hit = strings.Contains(value, needle)
			case "startswith":
				hit = strings.HasPrefix(value, needle)
			case "endswith":
				hit = strings.HasSuffix(value, needle)
			default:
				hit = value == needle
			}
			if hit {
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}
func (s *sigmaMatch) matches(fields map[string]string) bool {
	if fields["parse_warning"] != "" || !selected(s.include, fields) {
		return false
	}
	if len(s.exclude) == 0 {
		return true
	}
	for _, term := range s.exclude {
		if fields[term.field] == "" {
			return false
		}
	}
	return !selected(s.exclude, fields)
}

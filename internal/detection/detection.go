package detection

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"piperroot/internal/jsoncheck"
	"piperroot/rules"
	"regexp"
	"strings"
	"unicode"
)

const Anomaly = "Anomaly requiring investigation"
const Suspicious = "Suspicious activity"
const Strong = "Strong corroborating evidence"
const Attempt = "Attack attempt observed"
const Insufficient = "Insufficient evidence"

type Rule struct {
	sigma                                                                                                       *sigmaMatch
	ID                                                                                                          string
	Version                                                                                                     int
	Category, Required, Description, Severity, Confidence, Field, Regex, FalsePositive, Next, Status, Reference string
	MITRE                                                                                                       string `json:",omitempty"`
	re                                                                                                          *regexp.Regexp
}
type Engine map[string][]Rule

var id = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}$`)

func Build(custom string) (Engine, error) { return BuildWithHash(custom, nil) }
func BuildWithHash(custom string, digest *string) (Engine, error) {
	e := Engine{}
	seen := map[string]bool{}
	src := [][]byte{rules.Builtin}
	if custom != "" {
		f, err := os.Open(custom)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err != nil {
			return nil, err
		}
		if len(b) >= 1<<20 {
			return nil, errors.New("rule file exceeds limit")
		}
		if err = jsoncheck.Check(b); err != nil {
			return nil, err
		}
		if digest != nil {
			*digest = fmt.Sprintf("%x", sha256.Sum256(b))
		}
		src = append(src, b)
	}
	for index, b := range src {
		if index > 0 && strings.HasSuffix(custom, ".sigma.json") {
			r, err := parseSigma(b)
			if err != nil {
				return nil, err
			}
			if seen[r.ID] {
				return nil, errors.New("duplicate Sigma rule ID")
			}
			e["process"] = append(e["process"], r)
			continue
		}
		var items []Rule
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&items); err != nil {
			return nil, err
		}
		if d.Decode(new(any)) != io.EOF || len(items) > 512 {
			return nil, errors.New("invalid or excessive rules")
		}
		for _, r := range items {
			if !id.MatchString(r.ID) || seen[r.ID] || r.Version < 1 || r.Category == "" || r.Required == "" || r.Field == "" || r.Description == "" || r.FalsePositive == "" || r.Next == "" || r.Reference == "" || r.Regex == "" || len(r.Regex) > 2048 {
				return nil, fmt.Errorf("invalid or duplicate rule %q", r.ID)
			}
			switch r.Status {
			case Anomaly, Suspicious, Attempt, Insufficient:
			default:
				return nil, errors.New("invalid automated status")
			}
			switch r.Severity {
			case "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL":
			default:
				return nil, errors.New("invalid severity")
			}
			switch r.Confidence {
			case "Low", "Medium", "High":
			default:
				return nil, errors.New("invalid confidence")
			}
			seen[r.ID] = true
			re, err := regexp.Compile("(?i)" + r.Regex)
			if err != nil {
				return nil, err
			}
			r.re = re
			scopes := map[string]bool{}
			for _, s := range strings.Split(r.Required, ",") {
				if scopes[s] {
					return nil, fmt.Errorf("duplicate rule scope %q", s)
				}
				scopes[s] = true
				switch s {
				case "*", "metadata", "source", "application", "authentication", "persistence", "web", "system", "container", "process", "history", "network", "database":
				default:
					return nil, fmt.Errorf("unsupported rule scope %q", s)
				}
				if scopes["*"] && len(scopes) > 1 {
					return nil, errors.New("wildcard scope cannot be combined")
				}
				e[s] = append(e[s], r)
			}
		}
	}
	return e, nil
}
func (e Engine) Match(scope string, fields map[string]string) []Rule {
	var out []Rule
	for _, s := range []string{scope, "*"} {
		for _, r := range e[s] {
			if r.sigma != nil {
				if r.sigma.matches(fields) {
					out = append(out, r)
				}
				continue
			}
			if v, ok := fields[r.Field]; ok && v != "" && r.re.MatchString(v) {
				out = append(out, r)
			}
		}
	}
	return out
}
func Signal(id, category, level, confidence, reason, alternative, next string) Rule {
	return Rule{ID: id, Version: 1, Category: category, Severity: level, Confidence: confidence, Description: reason, FalsePositive: alternative, Next: next, Required: category, Status: Anomaly, Reference: "Manifest path, object hash and source record"}
}

var sensitive = regexp.MustCompile(`(?i)(?:\b(?:bearer|basic)\s+|(?:secret|password|passwd|api[_-]?key|access[_-]?key|token|sessionid|cookie|authorization|customer|credit.?card|private.?key|email|phone|address|full.?name)["' ]*[:=]|-----BEGIN|[a-z0-9]+://[^ /]+@|eyJ[a-z0-9_-]{8})`)
var private = regexp.MustCompile(`(?i)[\w.+-]+@[\w.-]+\.[a-z]{2,}|(?:[0-9][ -]?){12,19}|[a-z0-9_+=-]{40,}`)

func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s)
}

// CSVCell neutralizes spreadsheet formulas even after leading whitespace.
func CSVCell(s string) string {
	s = Clean(s)
	t := strings.TrimSpace(s)
	if len(t) > 0 && strings.ContainsAny(t[:1], "=+-@") {
		return "'" + s
	}
	return s
}
func Safe(s string) string {
	s = Clean(s)
	if sensitive.MatchString(s) {
		return "[sensitive field withheld]"
	}
	s = private.ReplaceAllString(s, "[redacted]")
	return Clip(s, 512)
}
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	v := []rune(s)
	if len(v) <= n {
		return s
	}
	return string(v[:max(0, n-1)]) + "…"
}

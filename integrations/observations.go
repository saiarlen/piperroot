package integrations

import (
	"encoding/json"
	"path"
	"piperroot/internal/jsoncheck"
	"regexp"
	"strconv"
	"strings"
)

// Only consume specifically named, already exported text records. Never run
// a scanner or infer that its diagnostic output establishes compromise.
type Observation struct {
	Module, Action string
	Fields         map[string]string
	Lead           string
}

var hunter = regexp.MustCompile(`^(?:\[[0-9]{2}:[0-9]{2}:[0-9]{2}\]\s*)?(?:Warning:\s*\S.*|.+\s+\[ Warning \])$`)
var checker = regexp.MustCompile(`^Checking .{1,240}\.\.\.\s*(INFECTED|Vulnerable|not infected|not found|nothing found|not tested)\s*$`)

func Supplement(name, raw string) (Observation, bool) {
	base := strings.TrimSuffix(path.Base(name), ".gz")
	o := Observation{Module: "system", Fields: map[string]string{}}
	text := strings.TrimSpace(raw)
	switch base {
	case "rkhunter.log":
		if hunter.MatchString(text) {
			o.Action = "rkhunter.warning"
			o.Lead = "ROOT.rkhunter"
		} else if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "[ OK ]") {
			o.Action = "rkhunter.ok"
		}
	case "chkrootkit.log":
		if match := checker.FindStringSubmatch(text); match != nil {
			o.Action = "chkrootkit." + strings.ReplaceAll(match[1], " ", "_")
			if match[1] == "INFECTED" || match[1] == "Vulnerable" {
				o.Lead = "ROOT.chkrootkit"
			}
		}
	case "volatility.psxview.jsonl":
		o.Module = "process"
		var row struct {
			PID                      int64
			Name                     string
			ImageFileName            string
			Pslist, Psscan, Thrdscan *bool
			ExitTime                 string
			Exit                     string `json:"Exit Time"`
		}
		if jsoncheck.Check([]byte(text)) != nil || json.Unmarshal([]byte(text), &row) != nil || row.PID < 1 || row.PID > 4294967295 || row.Pslist == nil || row.Psscan == nil || row.Thrdscan == nil {
			break
		}
		if row.Name == "" {
			row.Name = row.ImageFileName
		}
		if row.Name == "" {
			break
		}
		o.Action = "volatility.psxview"
		o.Fields = map[string]string{"pid": strconv.FormatInt(row.PID, 10), "name": row.Name, "pslist": strconv.FormatBool(*row.Pslist), "psscan": strconv.FormatBool(*row.Psscan), "thrdscan": strconv.FormatBool(*row.Thrdscan)}
		for _, exit := range []string{row.ExitTime, row.Exit} {
			if exit != "" && exit != "N/A" && exit != "-" {
				o.Fields["exit_time"] = exit
			}
		}
		if !*row.Pslist && *row.Psscan && *row.Thrdscan && o.Fields["exit_time"] == "" {
			o.Lead = "PROC.visibility"
		}
	default:
		return Observation{}, false
	}
	if o.Action == "" {
		o.Fields["parse_warning"] = "unsupported or incomplete supplemental report row"
	}
	return o, true
}

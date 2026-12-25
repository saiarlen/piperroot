package analysis

import (
	"sort"
	"strings"
)

type ModuleStatus struct {
	Module                    string
	Records, Unparsed, Issues int
	Status                    string
}

func (s *Summary) finishModules(unknown, issues map[string]int) {
	modules := strings.Fields("filesystem authentication web database process network system source application persistence container history archive")
	for _, k := range modules {
		n := s.Modules[k]
		if k == "filesystem" {
			n = int(s.Files)
		}
		if k == "archive" {
			n = s.ArchiveMembers
		}
		row := ModuleStatus{Module: k, Records: n, Unparsed: unknown[k], Issues: issues[k], Status: "Processed"}
		switch {
		case n == 0 && row.Issues == 0:
			row.Status = "No classified evidence"
		case row.Issues != 0 || row.Unparsed != 0:
			row.Status = "Partial"
		}
		s.Review = append(s.Review, row)
	}
	if issues["mixed"] > 0 {
		s.Review = append(s.Review, ModuleStatus{Module: "mixed", Issues: issues["mixed"], Status: "Partial"})
	}
	sort.Slice(s.Review, func(i, j int) bool { return s.Review[i].Module < s.Review[j].Module })
}

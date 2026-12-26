package timeline

import (
	d "piperroot/internal/detection"
	"piperroot/internal/malware"
	"piperroot/internal/sourcecode"
)

// SourceFindings scans text without interpreting it as a log record.
func SourceFindings(name, text string, eng d.Engine) []d.Rule {
	hits := codeIndicators(name, text, true, eng)
	return append(hits, eng.Match("source", map[string]string{"file": "/" + name, "text": text})...)
}

func codeIndicators(name, text string, source bool, eng d.Engine) []d.Rule {
	hits := malware.Decoded(eng, text)
	if source && malware.RequestExecution(name, text) {
		hits = append(hits, d.Signal("MAL.requestExecution", "Malware", "HIGH", "Medium", "A process or interpreter call directly references HTTP input", "Test fixture, sample code or intentionally restricted administration feature", "Review authorization and input validation. Check the access log and process evidence for execution."))
	}
	if sourcecode.RecursiveSpawn(text) {
		hits = append(hits, d.Signal("CODE.recursiveSpawn", "Malware", "HIGH", "Medium", "Shell function backgrounds two recursive calls", "Training material or a sandbox example", "Inspect the source without running it. Compare process counts and fork failures for the same host and time."))
	}
	return hits
}

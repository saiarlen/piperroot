package sourcecode

import "regexp"

// Match an entire shell function, including the same command on both
// sides of a background pipeline. Never execute or expand the input.
var recursivePipeline = regexp.MustCompile(`^\s*(?:function\s+)?([a-zA-Z_][a-zA-Z_0-9]*|:)\s*\(\s*\)\s*\{\s*([a-zA-Z_0-9:]+)\s*\|\s*([a-zA-Z_0-9:]+)\s*&\s*\}(?:\s*;|\s*$)`)

func RecursiveSpawn(line string) bool {
	if len(line) > 4096 {
		return false
	}
	v := recursivePipeline.FindStringSubmatch(line)
	return len(v) == 4 && v[1] == v[2] && v[1] == v[3]
}

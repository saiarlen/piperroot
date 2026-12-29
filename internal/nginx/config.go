package nginx

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"piperroot/configs"
	ev "piperroot/internal/evidence"
)

var rotation = regexp.MustCompile(`(?:\.\d+|[-.]\d{4}-?\d{2}-?\d{2})$`)
var formatName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
var builtIn = Compile(`'$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"'`)

type Binding struct {
	Format      *Format
	Scope, Name string
}
type Formats map[string]map[string]Binding
type ConfigInfo struct {
	Referenced                               bool
	Includes, Formats, AccessLogs, ErrorLogs int
}
type Discovery struct {
	Formats
	Configs map[string]*ConfigInfo
}

func (f Formats) Lookup(p, scope string) (Binding, bool) {
	_, b, ok := f.Source(p, scope)
	return b, ok
}

func (f Formats) Source(p, scope string) (string, Binding, bool) {
	for _, candidate := range []string{p, strings.TrimSuffix(p, ".gz"), rotation.ReplaceAllString(strings.TrimSuffix(p, ".gz"), "")} {
		if v, ok := f[scope][candidate]; ok {
			return candidate, v, true
		}
	}
	return "", Binding{}, false
}

type fragment struct {
	info       *ConfigInfo
	scope      string
	directives [][]string
	standalone [][]string
	top, http  [][]string
	blocks     []siteDirectives
}
type siteDirectives struct{ lines, direct [][]string }
type configLink struct{ target, scope string }
type includeRef struct{ file, pattern string }

const (
	MaxConfigFiles     = 512
	MaxConfigFileBytes = 1 << 20
	MaxConfigBytes     = 8 << 20
)

type Tree struct {
	parts           map[string]fragment
	links           map[string]configLink
	includes        map[includeRef][]string
	targets, masks  map[string]bool
	total           int64
	count           int
	mainSeen        bool
	limited, broken bool
}

func rootConfig(p string) bool {
	return p == "etc/nginx/nginx.conf" || p == "usr/local/nginx/conf/nginx.conf" || p == "nginx.conf"
}

func configRoot(p string) string {
	for _, prefix := range []string{"etc/nginx", "usr/local/nginx/conf"} {
		if strings.HasPrefix(p, prefix+"/") {
			return prefix
		}
	}
	return ""
}

// Home configs are eligible only beneath a user's configuration tree.
func IsHomeConfig(p string) bool {
	parts := strings.Split(p, "/")
	return fs.ValidPath(p) && len(parts) >= 4 && parts[0] == "home" && parts[2] == "conf" &&
		!strings.Contains(parts[len(parts)-1], ".log") && configName(parts[len(parts)-1])
}

func configName(name string) bool {
	return strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, ".inc") ||
		strings.Contains(name, ".conf_") || slices.Contains([]string{"mime.types", "fastcgi_params", "proxy_params", "scgi_params", "uwsgi_params"}, name)
}

func IsConfig(p string) bool {
	if rootConfig(p) {
		return true
	}
	if strings.Contains(path.Base(p), ".log") || strings.HasSuffix(p, ".gz") {
		return false
	}
	if configRoot(p) == "" {
		return IsHomeConfig(p)
	}
	return configName(path.Base(p)) || strings.Contains(p, "/sites-available/") ||
		strings.Contains(p, "/sites-enabled/") || strings.Contains(p, "/snippets/")
}

// ConfigLinkTarget checks a single link recorded in a system config tree.
// The collector opens the resulting path independently of the link.
func ConfigLinkTarget(alias, link string) (string, bool) {
	prefix := configRoot(alias)
	if prefix == "" || link == "" || len(link) > 1024 || strings.ContainsAny(link, "\x00\n\r\t$*?[]\\") {
		return "", false
	}
	if !path.IsAbs(link) {
		link = path.Join(path.Dir("/"+alias), link)
	}
	target := strings.TrimPrefix(path.Clean(link), "/")
	return target, target != alias && fs.ValidPath(target) && IsConfig(target) &&
		(configRoot(target) == prefix || IsHomeConfig(target))
}

// Stage only already copied configuration. No include can cause a host read.
func (t *Tree) Capture(ctx context.Context, dir string, a ev.Artifact, c configs.Config) error {
	if !IsConfig(a.Path) {
		return nil
	}
	if _, mapped := c.LogSources[a.Path]; mapped {
		return nil
	}
	if c.Mode == "targeted" && !slices.ContainsFunc(c.Paths, func(s string) bool {
		p := strings.TrimPrefix(s, "/")
		return p == "." || p == a.Path || strings.HasPrefix(a.Path, p+"/")
	}) {
		return nil
	}
	if c.Excluded(a.Path) {
		return nil
	}
	t.mainSeen = t.mainSeen || rootConfig(a.Path)
	// Resolve recorded aliases against captured objects during analysis.
	if a.Kind == "symlink" {
		if target, ok := ConfigLinkTarget(a.Path, a.Link); ok && c.SourceScopes[target] == c.SourceScopes[a.Path] {
			if len(t.links) >= MaxConfigFiles {
				t.limited = true
				return nil
			}
			if t.links == nil {
				t.links = make(map[string]configLink)
			}
			t.links[a.Path] = configLink{target, c.SourceScopes[a.Path]}
		}
		return nil
	}
	if a.Object == "" {
		return nil
	}
	if a.Issue != "" || a.Collected != a.Size {
		t.broken = true
		return nil
	}
	if len(a.Path) > 1024 || len(t.parts) >= MaxConfigFiles || a.Collected > MaxConfigFileBytes || t.total+a.Collected > MaxConfigBytes {
		t.limited = true
		return nil
	}
	t.total += a.Collected
	f, err := ev.Open(dir, a.Object, false)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(ev.Reader{Ctx: ctx, R: f}, MaxConfigFileBytes))
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != a.SHA256 {
		return fmt.Errorf("Nginx configuration digest mismatch for %q", a.Path)
	}
	part := fragment{scope: c.SourceScopes[a.Path]}
	list, err := parseDirectives(string(data), &part)
	if err != nil {
		t.broken = true
		return nil
	}
	if t.count+len(list) > 4096 {
		t.limited = true
		return nil
	}
	t.count += len(list)
	if t.parts == nil {
		t.parts = map[string]fragment{}
	}
	info := &ConfigInfo{}
	for _, args := range list {
		switch args[0] {
		case "access_log":
			info.AccessLogs++
		case "error_log":
			info.ErrorLogs++
		case "include":
			info.Includes++
		case "log_format":
			info.Formats++
		}
	}
	part.info, part.directives = info, list
	t.parts[a.Path] = part
	return nil
}

func literalPath(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) <= 1024 && fs.ValidPath(p[1:]) && p != "/." && !strings.ContainsAny(p, "\x00\n\r\t$*?[]\\")
}

// Pending returns uncaptured targets and same-directory include masks found
// by the last resolution pass. Only a live collector may acquire them.
func (t *Tree) Pending() (targets, masks []string) {
	return slices.Sorted(maps.Keys(t.targets)), slices.Sorted(maps.Keys(t.masks))
}

// MatchInclude follows the filesystem glob convention for hidden entries.
func MatchInclude(pattern, name string) (bool, error) {
	match, err := path.Match(pattern, name)
	if !match || !strings.Contains("/"+name, "/.") {
		return match, err
	}
	parts := strings.Split(pattern, "/")
	names := strings.Split(name, "/")
	if len(parts) != len(names) {
		return false, nil
	}
	for i, part := range parts {
		if strings.HasPrefix(names[i], ".") && !strings.HasPrefix(part, ".") {
			return false, nil
		}
	}
	return true, nil
}

// Resolve include masks against captured configuration names and link records.
// Separate Nginx installations have separate log_format namespaces.
func (t *Tree) Resolve() (Formats, []string) {
	t.targets, t.masks = make(map[string]bool), make(map[string]bool)
	t.includes = make(map[includeRef][]string)
	names := make([]string, 0, len(t.parts)+len(t.links))
	for p, f := range t.parts {
		f.info.Referenced = false
		names = append(names, p)
	}
	for alias := range t.links {
		names = append(names, alias)
	}
	slices.Sort(names)
	bindings := Formats{}
	var warnings []string
	missing, unsupported, conflict := false, false, false
	budget := 65536
	for _, main := range names {
		if !rootConfig(main) {
			continue
		}
		entry := main
		if link, ok := t.links[main]; ok {
			entry = link.target
			if t.parts[entry].info == nil {
				t.targets[entry] = true
				missing = true
				continue
			}
		}
		scope := t.parts[entry].scope
		if bindings[scope] == nil {
			bindings[scope] = map[string]Binding{}
		}
		result := bindings[scope]
		prefix := path.Dir(main)
		defs := map[string]*Format{"combined": builtIn}
		todo := []string{entry}
		visited := map[string]bool{}
		var outputs [][]string
		for len(todo) > 0 {
			p := todo[0]
			todo = todo[1:]
			if visited[p] {
				continue
			}
			visited[p] = true
			t.parts[p].info.Referenced = true
			for _, args := range t.parts[p].directives {
				switch args[0] {
				case "include":
					if len(args) != 2 || strings.ContainsAny(args[1], "\x00\n\r$\\") || len(args[1]) > 512 {
						unsupported = true
						continue
					}
					pattern, absolute := strings.CutPrefix(args[1], "/")
					if !fs.ValidPath(pattern) || pattern == "." {
						unsupported = true
						continue
					}
					if !absolute && prefix != "." {
						pattern = prefix + "/" + pattern
					}
					exact := !strings.ContainsAny(pattern, "*?[")
					homeFile := absolute && exact && configRoot(p) != "" && IsHomeConfig(pattern)
					external := absolute && IsHomeConfig(p) && path.Dir(pattern) == path.Dir(p)
					if prefix != "." && !strings.HasPrefix(pattern, prefix+"/") && !external && !homeFile {
						unsupported = true
						continue
					}
					if budget < len(names) {
						t.limited = true
						continue
					}
					budget -= len(names)
					ref := includeRef{p, args[1]}
					found := false
					for _, other := range names {
						link, linked := t.links[other]
						otherScope := t.parts[other].scope
						if linked {
							otherScope = link.scope
						}
						if otherScope != scope {
							continue
						}
						ok, e := MatchInclude(pattern, other)
						if e != nil {
							unsupported = true
							break
						}
						if ok {
							found = true
							destination := other
							if linked {
								destination = link.target
							}
							if t.parts[destination].info == nil {
								t.targets[destination] = true
								missing = true
								continue
							}
							t.includes[ref] = append(t.includes[ref], destination)
							if len(todo) >= 512 {
								t.limited = true
								break
							}
							if !visited[destination] {
								todo = append(todo, destination)
							}
						}
					}
					if external && !exact {
						t.masks[pattern] = true
					}
					if !found && exact {
						missing = true
						if homeFile || external && IsHomeConfig(pattern) {
							t.targets[pattern] = true
						}
					}
				case "log_format":
					if !formatName.MatchString(args[1]) {
						unsupported = true
						continue
					}
					if _, ok := defs[args[1]]; ok {
						conflict = true
						defs[args[1]] = nil
						continue
					}
					if len(defs) >= 128 {
						t.limited = true
						continue
					}
					defs[args[1]] = compile(args[2:])
				case "error_log", "access_log":
					if args[1] == "off" || args[1] == "stderr" {
						continue
					}
					if !literalPath(args[1]) {
						unsupported = true
						continue
					}
					outputs = append(outputs, args)
				}
			}
		}
		for _, args := range outputs {
			p := args[1][1:]
			if len(result) >= 512 {
				t.limited = true
				break
			}
			name := "combined"
			var format *Format
			if args[0] == "error_log" {
				name = "error"
				format = &Format{ErrorLog: true}
			} else {
				if len(args) > 2 && !strings.Contains(args[2], "=") && args[2] != "gzip" {
					name = args[2]
				}
				format = defs[name]
				if format == nil {
					unsupported = true
				}
			}
			if old, exists := result[p]; exists {
				if old.Name != name || old.Format == nil || format == nil || old.Format.ErrorLog != format.ErrorLog || !format.ErrorLog && old.Format != format {
					conflict = true
					old.Format = nil
					result[p] = old
				}
				continue
			}
			result[p] = Binding{format, scope, name}
		}
	}
	if conflict {
		warnings = append(warnings, "Multiple definitions or conflicting Nginx log bindings. Ambiguous formats withheld.")
	}
	if t.broken {
		warnings = append(warnings, "Incomplete or malformed Nginx configuration. Some bindings may be missing.")
	}
	if missing {
		warnings = append(warnings, "Nginx include did not match a captured configuration in this scope.")
	}
	if unsupported {
		warnings = append(warnings, "Unsupported Nginx format, include or log destination. Check configuration and explicit log mappings.")
	}
	if t.limited {
		warnings = append(warnings, "Nginx configuration discovery limit reached. Review the configuration separately.")
	}
	// Never choose a schema from a partial set of definitions after a limit.
	if t.limited {
		for _, result := range bindings {
			for p, b := range result {
				b.Format = nil
				result[p] = b
			}
		}
	}
	return bindings, warnings
}

// Sites uses the same include graph as log decoding. In a partial export
// without a main config, available-only vhosts cannot establish ownership.
func (t *Tree) Sites(visit func(string, [][]string, [][]string)) []string {
	_, warnings := t.Resolve()
	names := slices.Sorted(maps.Keys(t.parts))
	hasMain := t.mainSeen || slices.ContainsFunc(names, rootConfig)
	enabled := make(map[string]bool)
	remaining := 65536
	defaults := make(map[string][][]string)
	var mains []string
	for _, name := range names {
		if rootConfig(name) {
			mains = append(mains, name)
		}
	}
	for alias, link := range t.links {
		if rootConfig(alias) && t.parts[link.target].info != nil {
			mains = append(mains, link.target)
		}
	}
	slices.Sort(mains)
	for _, main := range slices.Compact(mains) {
		topFiles, httpFiles := map[string]bool{main: true}, make(map[string]bool)
		top := t.scopeLogs(main, t.parts[main].top, topFiles, &remaining)
		var http [][]string
		for _, p := range slices.Sorted(maps.Keys(topFiles)) {
			http = append(http, t.scopeLogs(p, t.parts[p].http, httpFiles, &remaining)...)
		}
		logs := append(http, missingLogs(http, top)...)
		for p := range httpFiles {
			topFiles[p] = true
		}
		for p := range topFiles {
			if _, assigned := defaults[p]; assigned {
				defaults[p] = nil
			} else {
				defaults[p] = logs
			}
		}
	}
	if !hasMain {
		for alias, link := range t.links {
			if path.Dir(alias) == "etc/nginx/sites-enabled" && path.Dir(link.target) == "etc/nginx/sites-available" {
				enabled[link.target] = true
			}
		}
	}
	for _, p := range names {
		f := t.parts[p]
		if !f.info.Referenced && !enabled[p] && (hasMain || strings.Contains(p, "/sites-available/") || IsHomeConfig(p)) {
			continue
		}
		for _, block := range f.blocks {
			var inherited [][]string
			lines := block.lines
			if f.info.Referenced && remaining >= 0 {
				lines = t.siteBlock(p, lines, &remaining)
				if lines[0][0] == "server" && len(defaults[p]) > 0 {
					direct := t.scopeLogs(p, block.direct, map[string]bool{p: true}, &remaining)
					if remaining >= 0 {
						inherited = missingLogs(direct, defaults[p])
					}
				}
			}
			visit("/"+p, lines, inherited)
		}
	}
	if remaining < 0 {
		warnings = append(warnings, "Nginx site include limit reached. Some site details may be missing.")
	}
	return warnings
}

func missingLogs(direct, defaults [][]string) [][]string {
	var inherited [][]string
	for _, log := range defaults {
		if !slices.ContainsFunc(direct, func(args []string) bool { return args[0] == log[0] }) {
			inherited = append(inherited, log)
		}
	}
	return inherited
}

// Only includes at this level can supply log defaults for the whole scope.
func (t *Tree) scopeLogs(file string, lines [][]string, seen map[string]bool, remaining *int) [][]string {
	var logs [][]string
	for _, args := range lines {
		*remaining -= 1
		if *remaining < 0 {
			return nil
		}
		switch args[0] {
		case "access_log", "error_log":
			logs = append(logs, args)
		case "include":
			for _, target := range t.includes[includeRef{file, args[1]}] {
				if !seen[target] {
					seen[target] = true
					logs = append(logs, t.scopeLogs(target, t.parts[target].top, seen, remaining)...)
				}
			}
		}
	}
	return logs
}

func (t *Tree) siteBlock(file string, block [][]string, remaining *int) [][]string {
	seen := map[string]bool{file: true}
	var extra [][]string
	var expand func(string, [][]string)
	expand = func(p string, directives [][]string) {
		for _, args := range directives {
			if args[0] != "include" {
				continue
			}
			for _, target := range t.includes[includeRef{p, args[1]}] {
				if seen[target] {
					continue
				}
				seen[target] = true
				snippet := t.parts[target].standalone
				if len(snippet) > *remaining {
					*remaining = -1
					return
				}
				*remaining -= len(snippet)
				extra = append(extra, snippet...)
				expand(target, snippet)
			}
		}
	}
	expand(file, block[1:])
	if len(extra) == 0 {
		return block
	}
	return append(slices.Clone(block), extra...)
}

func Discover(ctx context.Context, dir string, c configs.Config) (Discovery, []string, error) {
	var t Tree
	_, err := ev.Walk(ctx, dir, func(a ev.Artifact) error { return t.Capture(ctx, dir, a, c) })
	if err != nil {
		return Discovery{}, nil, err
	}
	formats, warnings := t.Resolve()
	out := Discovery{formats, map[string]*ConfigInfo{}}
	for p, f := range t.parts {
		out.Configs[p] = f.info
	}
	for p, link := range t.links {
		if f, ok := t.parts[link.target]; ok {
			out.Configs[p] = f.info
		}
	}
	if len(t.parts) > 0 && !slices.ContainsFunc(slices.Collect(maps.Keys(t.parts)), rootConfig) {
		warnings = append(warnings, "Nginx fragments present without a captured main configuration. No format bindings inferred.")
	}
	return out, warnings, nil
}

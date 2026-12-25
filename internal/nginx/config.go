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
	blocks     [][][]string
}
type Tree struct {
	parts           map[string]fragment
	links           map[string]string
	total           int64
	count           int
	limited, broken bool
}

func rootConfig(p string) bool {
	return p == "etc/nginx/nginx.conf" || p == "usr/local/nginx/conf/nginx.conf" || p == "nginx.conf"
}
func IsConfig(p string) bool {
	if rootConfig(p) {
		return true
	}
	if !strings.HasPrefix(p, "etc/nginx/") && !strings.HasPrefix(p, "usr/local/nginx/conf/") {
		return false
	}
	if strings.Contains(path.Base(p), ".log") || strings.HasSuffix(p, ".gz") {
		return false
	}
	return strings.Contains(p, "/sites-available/") || strings.HasSuffix(p, ".conf") || strings.HasSuffix(p, ".inc") || strings.Contains(p, "/sites-enabled/") || strings.Contains(p, "/snippets/")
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
	// Resolve only the conventional enabled-to-available link inside the
	// manifest. Never follow a symlink on the machine performing analysis.
	if a.Kind == "symlink" && path.Dir(a.Path) == "etc/nginx/sites-enabled" {
		target := a.Link
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(a.Path), target)
		}
		target = strings.TrimPrefix(target, "/")
		if path.Dir(target) == "etc/nginx/sites-available" && fs.ValidPath(target) && c.SourceScopes[target] == c.SourceScopes[a.Path] && len(t.links) < 512 {
			if t.links == nil {
				t.links = map[string]string{}
			}
			t.links[a.Path] = target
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
	if len(a.Path) > 1024 || len(t.parts) >= 512 || a.Collected > 1<<20 || t.total+a.Collected > 8<<20 {
		t.limited = true
		return nil
	}
	t.total += a.Collected
	f, err := ev.Open(dir, a.Object, false)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(ev.Reader{Ctx: ctx, R: f}, 1<<20))
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != a.SHA256 {
		return fmt.Errorf("Nginx configuration digest mismatch for %q", a.Path)
	}
	var blocks [][][]string
	list, err := parseDirectives(string(data), &blocks)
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
	t.parts[a.Path] = fragment{info, c.SourceScopes[a.Path], list, blocks}
	return nil
}

func literalPath(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) <= 1024 && fs.ValidPath(p[1:]) && p != "/." && !strings.ContainsAny(p, "\x00\n\r\t$*?[]\\")
}

// Resolve include masks against the sorted sealed names under the root's
// configuration directory. Never expand environment variables or symlinks.
// Separate Nginx installations have separate log_format namespaces.
func (t *Tree) Resolve() (Formats, []string) {
	for alias, target := range t.links {
		if f, ok := t.parts[target]; ok {
			t.parts[alias] = f
		}
	}
	names := slices.Sorted(maps.Keys(t.parts))
	bindings := Formats{}
	var warnings []string
	missing, unsupported, conflict := false, false, false
	budget := 65536
	for _, main := range names {
		if !rootConfig(main) {
			continue
		}
		scope := t.parts[main].scope
		if bindings[scope] == nil {
			bindings[scope] = map[string]Binding{}
		}
		result := bindings[scope]
		prefix := path.Dir(main)
		defs := map[string]*Format{"combined": builtIn}
		todo := []string{main}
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
					if prefix != "." && !strings.HasPrefix(pattern, prefix+"/") {
						unsupported = true
						continue
					}
					if budget < len(names) {
						t.limited = true
						continue
					}
					budget -= len(names)
					found := false
					for _, other := range names {
						if t.parts[other].scope != scope {
							continue
						}
						ok, e := path.Match(pattern, other)
						if e != nil {
							unsupported = true
							break
						}
						if ok {
							found = true
							if len(todo) >= 512 {
								t.limited = true
								break
							}
							if !visited[other] {
								todo = append(todo, other)
							}
						}
					}
					if !found {
						missing = true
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
func (t *Tree) Sites(visit func(string, [][]string)) {
	t.Resolve()
	names := slices.Sorted(maps.Keys(t.parts))
	hasMain := slices.ContainsFunc(names, rootConfig)
	for _, p := range names {
		f := t.parts[p]
		if !f.info.Referenced && (hasMain || strings.Contains(p, "/sites-available/")) {
			continue
		}
		if _, alias := t.links[p]; alias && hasMain {
			continue
		}
		for _, block := range f.blocks {
			visit("/"+p, block)
		}
	}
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
	if len(t.parts) > 0 && !slices.ContainsFunc(slices.Collect(maps.Keys(t.parts)), rootConfig) {
		warnings = append(warnings, "Nginx fragments present without a captured main configuration. No format bindings inferred.")
	}
	return out, warnings, nil
}

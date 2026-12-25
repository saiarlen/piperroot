package analysis

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"piperroot/integrations"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/sourcecode"
	tl "piperroot/internal/timeline"
	"strings"
)

func compare(ctx context.Context, tx *sql.Tx, o Options, event func(tl.Event) error, s *Summary) error {
	root, err := ev.Dir(o.Baseline)
	if err != nil {
		return err
	}
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	count := 0
	hashesOnly := false
	useAIDE := false
	previous := false
	put := func(a ev.Artifact) error {
		if a.Kind == "directory" {
			return nil
		}
		if !fs.ValidPath(a.Path) {
			return fmt.Errorf("invalid baseline path %q", a.Path)
		}
		count++
		if count > o.Config.MaxEntries {
			return errors.New("baseline entry limit")
		}
		b, _ := json.Marshal(a)
		_, e := tx.ExecContext(ctx, "INSERT INTO baseline VALUES(?,?)", a.Path, string(b))
		return e
	}
	if info.IsDir() {
		if _, e := os.Lstat(filepath.Join(root, "case.json")); e == nil {
			previous = true
			prior, e := ev.Verify(ctx, root, o.BaselinePin, nil)
			if e != nil {
				return e
			}
			if prior.CollectionID == s.Case.CollectionID {
				return errors.New("a case cannot be its own baseline")
			}
			s.BaselineSHA256 = prior.Pin
			sum, e := ev.Walk(ctx, root, put)
			if e != nil {
				return e
			}
			if sum != prior.ManifestSHA256 {
				return errors.New("baseline manifest changed")
			}
			if prior.Partial {
				s.Warnings = append(s.Warnings, "Baseline case is partial. File absence and hashes may be inconclusive.")
			}
		} else {
			if o.BaselinePin != "" {
				return errors.New("use a checksum manifest or verified case with --baseline-pin")
			}
			if root == "/" {
				return errors.New("supply a scoped independent release")
			}
			dev := ev.Meta(".", info).Device
			err = filepath.WalkDir(root, func(p string, x fs.DirEntry, e error) error {
				if e != nil {
					return e
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if x.IsDir() && x.Name() == ".git" {
					return filepath.SkipDir
				}
				i, e := x.Info()
				if e != nil {
					return e
				}
				name, e := filepath.Rel(root, p)
				if e != nil {
					return e
				}
				a := ev.Meta(name, i)
				if a.Device != dev {
					return fmt.Errorf("baseline mount boundary %q", name)
				}
				if a.Kind == "symlink" {
					a.Link, e = os.Readlink(p)
					if e != nil {
						return e
					}
				}
				if a.Kind == "file" {
					if a.Size > o.Config.MaxFile {
						return fmt.Errorf("baseline file size limit %q", name)
					}
					f, e := ev.Open(root, name, false)
					if e != nil {
						return e
					}
					defer f.Close()
					a.SHA256, e = ev.Hash(ev.Reader{Ctx: ctx, R: io.LimitReader(f, a.Size)})
					if e != nil {
						return e
					}
				}
				return put(a)
			})
		}
	} else {
		hashesOnly = true
		f, e := ev.Open(filepath.Dir(root), filepath.Base(root), false)
		if e != nil {
			return e
		}
		defer f.Close()
		h := sha256.New()
		sc := bufio.NewScanner(io.TeeReader(ev.Reader{Ctx: ctx, R: f}, h))
		useAIDE = strings.HasSuffix(strings.ToLower(root), ".aide")
		var aide integrations.AIDE
		if useAIDE {
			s.Warnings = append(s.Warnings, "AIDE baseline comparison covers regular-file SHA-256 only. Other object types and metadata excluded.")
		}
		for sc.Scan() {
			line := sc.Text()
			if useAIDE {
				name, digest, err := aide.Parse(line)
				if err != nil {
					return err
				}
				if name != "" {
					if err = put(ev.Artifact{Path: name, Kind: "file", SHA256: digest}); err != nil {
						return err
					}
				}
				continue
			}
			if len(line) < 67 {
				return errors.New("expected sha256sum format")
			}
			if _, e = hex.DecodeString(line[:64]); e != nil || line[64] != ' ' || (line[65] != ' ' && line[65] != '*') {
				return errors.New("invalid SHA-256 manifest")
			}
			name := strings.TrimPrefix(strings.TrimPrefix(line[66:], "./"), "/")
			if e = put(ev.Artifact{Path: name, Kind: "file", SHA256: strings.ToLower(line[:64])}); e != nil {
				return e
			}
		}
		err = sc.Err()
		if useAIDE && !aide.Complete() {
			return errors.New("incomplete AIDE database")
		}
		s.BaselineSHA256 = fmt.Sprintf("%x", h.Sum(nil))
		if o.BaselinePin != "" && !strings.EqualFold(o.BaselinePin, s.BaselineSHA256) {
			return errors.New("baseline checksum file digest mismatch")
		}
	}
	if err != nil {
		return err
	}
	if count == 0 {
		return errors.New("empty baseline")
	}
	rows, e := tx.QueryContext(ctx, `SELECT coalesce(i.body,''),coalesce(b.body,'') FROM inventory i FULL OUTER JOIN baseline b USING(path)`)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var left, right string
		var a, b ev.Artifact
		if e = rows.Scan(&left, &right); e != nil {
			return e
		}
		if left != "" {
			if e = json.Unmarshal([]byte(left), &a); e != nil {
				return e
			}
		}
		if right != "" {
			if e = json.Unmarshal([]byte(right), &b); e != nil {
				return e
			}
		}
		if useAIDE && a.Kind != "file" && right == "" {
			continue
		}
		if a.Kind == "directory" && right == "" {
			continue
		}
		var changes []string
		why := ""
		severity := "MEDIUM"
		switch {
		case left == "":
			a.Path = b.Path
			why = "Missing from acquired scope (possible deletion)"
		case right == "":
			why = "Added relative to supplied baseline"
			if a.Kind == "symlink" || a.Mode&0111 != 0 {
				severity = "HIGH"
			}
		default:
			if a.Kind != b.Kind {
				changes = append(changes, "type")
			}
			if !hashesOnly {
				if a.Mode != b.Mode {
					changes = append(changes, fmt.Sprintf("mode %o to %o", b.Mode, a.Mode))
				}
				if a.UID != b.UID || a.GID != b.GID {
					changes = append(changes, "ownership")
				}
				if a.Link != b.Link {
					changes = append(changes, "link target")
				}
			}
			if a.Kind == "file" {
				if a.SHA256 == "" || b.SHA256 == "" || a.Issue != "" || b.Issue != "" {
					changes = append(changes, "hash comparison unavailable")
				} else if a.SHA256 != b.SHA256 {
					changes = append(changes, "SHA-256")
					severity = "HIGH"
					if !hashesOnly && !previous && sourcecode.File(a.Path) && a.Size < 1<<20 && b.Size < 1<<20 {
						changes = append(changes, difference(root, o.Dir, a))
					}
				}
			}
			if len(changes) == 0 {
				continue
			}
			why = "Changed or unresolved " + strings.Join(changes, ", ")
		}
		r := d.Signal("BASE.delta", "Baseline", severity, "High", why, "Approved deployment, incomplete scope or platform differences", "Check release provenance, build manifest and deployment times")
		if left == "" || a.Kind == "" || strings.Contains(why, "comparison unavailable") {
			r.Status = d.Insufficient
			r.Confidence = "Low"
		}
		x := tl.Event{Module: "filesystem", Source: a.Path, Action: "comparison", SHA256: a.SHA256, Parsed: true, Fields: map[string]string{"file": d.Safe("/" + a.Path), "baseline_sha256": b.SHA256}, Hits: []d.Rule{r}}
		if !a.Mod.IsZero() {
			x.Time = a.Mod.Format(tl.Layout)
		}
		if e = event(x); e != nil {
			return e
		}
	}
	s.Warnings = append(s.Warnings, "Baseline provenance must be validated independently. Missing paths can reflect collection scope.")
	return rows.Err()
}
func difference(root, dir string, a ev.Artifact) string {
	base, e := ev.Open(root, a.Path, false)
	if e != nil {
		return "diff unavailable"
	}
	defer base.Close()
	raw, e := ev.Open(dir, a.Object, false)
	if e != nil {
		return "diff unavailable"
	}
	defer raw.Close()
	before, e := io.ReadAll(io.LimitReader(base, 1<<20))
	if e != nil {
		return "diff unavailable"
	}
	after, e := io.ReadAll(io.LimitReader(raw, 1<<20))
	if e != nil {
		return "diff unavailable"
	}
	x, y := bytes.Split(before, []byte("\n")), bytes.Split(after, []byte("\n"))
	i := 0
	for i < min(len(x), len(y)) && bytes.Equal(x[i], y[i]) {
		i++
	}
	j := 0
	for j < min(len(x), len(y))-i && bytes.Equal(x[len(x)-1-j], y[len(y)-1-j]) {
		j++
	}
	return fmt.Sprintf("first differing line %d, old span %d lines, new span %d lines", i+1, len(x)-i-j, len(y)-i-j)
}

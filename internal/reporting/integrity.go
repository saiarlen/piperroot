package reporting

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"piperroot/internal/analysis"
	ev "piperroot/internal/evidence"
	"strings"
)

type Seal struct {
	CaseSHA256, IndexSHA256 string
	Findings, Records       int64
	Files                   map[string]string
}

func (b *bundle) seal(ctx context.Context, s Seal) error {
	s.Files = map[string]string{}
	for _, f := range b.files {
		name := filepath.Base(f.Name())
		digest, e := ev.DigestContext(ctx, b.dir, name)
		if e != nil {
			return e
		}
		s.Files[name] = digest
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return ev.Save(filepath.Join(b.dir, "complete.json"), s)
}
func Verify(ctx context.Context, dir, caseDigest, pin string) (Seal, error) {
	var s Seal
	digest, e := ev.DigestContext(ctx, dir, "complete.json")
	if e != nil {
		return s, e
	}
	if pin != "" && !strings.EqualFold(pin, digest) {
		return s, errors.New("report digest differs from trusted pin")
	}
	if e = ev.Load(dir, "complete.json", &s); e != nil {
		return s, e
	}
	if s.CaseSHA256 != caseDigest || len(s.Files) == 0 || s.Files["findings.json"] == "" {
		return s, errors.New("unrecognized report or case digest mismatch")
	}
	return s, verifyFiles(ctx, dir, digest, s.Files)
}

func VerifyCorrelation(ctx context.Context, dir, pin string) (analysis.Multi, error) {
	var m analysis.Multi
	digest, err := ev.DigestContext(ctx, dir, "complete.json")
	if err != nil || !strings.EqualFold(digest, pin) {
		return m, errors.New("cross-case report pin mismatch")
	}
	if err = ev.Load(dir, "complete.json", &m); err != nil {
		return m, err
	}
	// Retain verification of old sealed JSON-only cases.
	hasCSV := len(m.Files) == 4 && m.Files["links.csv"] != "" && m.Files["timeline.csv"] != ""
	if len(m.Hosts) < 2 || (!hasCSV && len(m.Files) != 2) || m.Files["links.jsonl"] == "" || m.Files["timeline.jsonl"] == "" {
		return m, errors.New("invalid correlation report")
	}
	m.ReportPin = digest
	return m, verifyFiles(ctx, dir, digest, m.Files)
}
func verifyFiles(ctx context.Context, dir, digest string, files map[string]string) error {
	for name, want := range files {
		if name == "" || filepath.Base(name) != name || name == "complete.json" {
			return errors.New("invalid report entry")
		}
		got, e := ev.DigestContext(ctx, dir, name)
		if e != nil {
			return e
		}
		if got != want {
			return fmt.Errorf("report integrity mismatch for %q", name)
		}
	}
	d, e := ev.Open(dir, ".", true)
	if e != nil {
		return e
	}
	defer d.Close()
	for {
		names, err := d.Readdirnames(128)
		for _, n := range names {
			if n != "complete.json" && files[n] == "" {
				return fmt.Errorf("unexpected report entry %q", n)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if end, e := ev.DigestContext(ctx, dir, "complete.json"); e != nil || end != digest {
		return errors.New("report seal changed during verification")
	}
	return nil
}

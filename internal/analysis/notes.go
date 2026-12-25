package analysis

import (
	"errors"
	"io"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"strings"
	"time"
)

type Note struct {
	Finding                int64
	Time                   time.Time
	Operator, Note, Status string
}

func Notes(dir, run string, emit func(Note) error) error {
	if err := RunName(run); err != nil {
		return err
	}
	folder, e := ev.Open(dir, run, true)
	if e != nil {
		return e
	}
	defer folder.Close()
	for {
		names, err := folder.Readdirnames(128)
		for _, name := range names {
			if !strings.HasPrefix(name, "note-") || !strings.HasSuffix(name, ".json") {
				continue
			}
			var n Note
			if e = ev.Load(dir, run+"/"+name, &n); e != nil {
				return e
			}
			if n.Finding <= 0 || n.Operator == "" || n.Note == "" {
				return errors.New("invalid analyst note")
			}
			n.Operator = d.Safe(n.Operator)
			n.Note = d.Safe(n.Note)
			n.Status = d.Clean(n.Status)
			if e = emit(n); e != nil {
				return e
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

package collector

import (
	"errors"
	"os"
	ev "piperroot/internal/evidence"
)

func platformMeta(f *os.File, x *ev.Artifact) {}
func (a *acquisition) snapshot() error        { return errors.New("requires Linux") }
func openSiteHome() (*os.File, error)         { return nil, errors.New("requires Linux") }

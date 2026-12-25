package evidence

import (
	"golang.org/x/sys/unix"
	"syscall"
	"time"
)

func openComponent(fd int, p string, flags int) (int, error) { return unix.Openat(fd, p, flags, 0) }
func times(a *Artifact, s *syscall.Stat_t) {
	a.Change = time.Unix(s.Ctimespec.Sec, s.Ctimespec.Nsec).UTC()
	a.Access = time.Unix(s.Atimespec.Sec, s.Atimespec.Nsec).UTC()
	if s.Birthtimespec.Sec != 0 {
		t := time.Unix(s.Birthtimespec.Sec, s.Birthtimespec.Nsec).UTC()
		a.Birth = &t
	}
}

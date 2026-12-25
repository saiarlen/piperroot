package analysis

import (
	"errors"
	"sort"
	"strings"
	"time"
)

// ClockPeriod uses the observed UTC axis. Boundaries are half-open. Do not
// assign a repeated interval after a backward step to either clock epoch.
type ClockPeriod struct {
	StartUTC, EndUTC                      string
	CorrectionSeconds, UncertaintySeconds int
}

type calibration struct {
	first, last time.Time
	adjustment  time.Duration
	uncertainty int
}

func (s Source) periods() ([]calibration, error) {
	if len(s.ClockPeriods) == 0 {
		return nil, nil
	}
	if len(s.ClockPeriods) > 256 || s.ClockCorrectionSeconds != 0 || s.ClockUncertaintySeconds != 0 || s.ClockDriftPPM != 0 || s.ClockReferenceUTC != "" {
		return nil, errors.New("use up to 256 clock periods without a host-wide correction, uncertainty or drift")
	}
	periods := make([]calibration, 0, len(s.ClockPeriods))
	utc := func(raw string) (time.Time, bool) {
		t, err := time.Parse(time.RFC3339Nano, raw)
		return t, err == nil && strings.HasSuffix(raw, "Z") && t.Format(time.RFC3339Nano) == raw
	}
	for _, p := range s.ClockPeriods {
		start, ok1 := utc(p.StartUTC)
		end, ok2 := utc(p.EndUTC)
		if !ok1 || !ok2 || !start.Before(end) || len(periods) > 0 && start.Before(periods[len(periods)-1].last) || p.CorrectionSeconds < -86400 || p.CorrectionSeconds > 86400 || p.UncertaintySeconds < 0 || p.UncertaintySeconds > 86400 {
			return nil, errors.New("expected ordered, nonoverlapping UTC clock periods and bounded corrections and uncertainties")
		}
		periods = append(periods, calibration{start, end, time.Duration(p.CorrectionSeconds) * time.Second, p.UncertaintySeconds})
	}
	return periods, nil
}

func (s Source) adjust(stamp, reference time.Time, periods []calibration, r *Locator) time.Time {
	if len(periods) == 0 {
		adjusted := stamp.Add(time.Duration(s.ClockCorrectionSeconds) * time.Second)
		r.ClockErrorSeconds = s.clockError(adjusted, reference)
		return adjusted
	}
	i := sort.Search(len(periods), func(i int) bool { return stamp.Before(periods[i].last) })
	if i == len(periods) || stamp.Before(periods[i].first) {
		r.ClockGap = true
		return time.Time{}
	}
	r.ClockPeriod = i + 1
	r.ClockErrorSeconds = periods[i].uncertainty
	return stamp.Add(periods[i].adjustment)
}

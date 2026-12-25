package correlation

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	d "piperroot/internal/detection"
)

// Counts of local comparisons. One event can participate in several keys.
type LinkStats struct {
	ExcludedTraceRecords                                           int64
	SkippedAmbiguous, SkippedConflicts, SkippedCopies, SkippedTies int64
	RepeatedWithSession, EqualTimeLinks                            int64
}

// The ordinary entity stream needs only the preceding point per module.
// Keep it out of the window-function sort used for trace evidence.
const entityLinks = `SELECT scope,kind,value,event,sec,nano,module,source,hit,origin,record_hash,context_key,0,0,0,0,''
 FROM links WHERE kind NOT IN ('request_id','session')
 ORDER BY scope,kind,value,sec,nano,event`

// Compute neighbors across all sessions first. A conflicting session can
// make a request ambiguous even if the matching session has just one row.
// The second pass recovers a matching session hidden by a more recent one.
// Seconds and nanoseconds stay separate for dates outside UnixNano's range.
const traceLinks = `WITH observations AS (
 SELECT scope,kind,value,event,sec,nano,module,source,hit,origin,record_hash,context_key,
 lag(sec,1,0) OVER w,lag(nano,1,0) OVER w,lead(sec,1,0) OVER w,lead(nano,1,0) OVER w
 FROM links WHERE kind IN ('request_id','session')
 WINDOW w AS (PARTITION BY scope,kind,value,module ORDER BY sec,nano,event)
 )
 SELECT *,'' AS bucket FROM observations
 UNION ALL SELECT *,context_key AS bucket FROM observations WHERE kind='request_id' AND context_key<>''
 ORDER BY scope,kind,value,bucket,sec,nano,module,event DESC`

type linkPoint struct {
	id                                        int64
	module, source, origin, record, companion string
	hit                                       int
	at, prior, next                           time.Time
}

// The proposed pair fits the window. A neighbor of either endpoint is a
// plausible alternative if it falls in the union of the two windows.
func (p linkPoint) repeated(start, end time.Time) bool {
	return !p.prior.IsZero() && !p.prior.Before(start) || !p.next.IsZero() && !p.next.After(end)
}

type linkKey struct{ scope, kind, value, bucket string }

func matchLinks(ctx context.Context, tx *sql.Tx, query string, seconds int, add Add, stats *LinkStats) error {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	window := time.Duration(seconds) * time.Second
	var previous linkKey
	last := map[string]linkPoint{}
	for rows.Next() {
		var key linkKey
		var p linkPoint
		var sec, nano, ps, pn, ns, nn int64
		if err = rows.Scan(&key.scope, &key.kind, &key.value, &p.id, &sec, &nano, &p.module, &p.source, &p.hit, &p.origin, &p.record, &p.companion, &ps, &pn, &ns, &nn, &key.bucket); err != nil {
			return err
		}
		if key != previous {
			clear(last)
			previous = key
		}
		p.at = time.Unix(sec, nano).UTC()
		if ps > 0 {
			p.prior = time.Unix(ps, pn).UTC()
		}
		if ns > 0 {
			p.next = time.Unix(ns, nn).UTC()
		}
		k := key.kind
		trace := k == "request_id" || k == "session"
		if trace && last[p.module].at.Equal(p.at) {
			stats.SkippedTies++
			continue
		}
		for _, mod := range []string{"web", "authentication", "database", "process", "application", "persistence", "filesystem", "network", "container", "system", "history", "source"} {
			q, ok := last[mod]
			if !ok || p.module == mod || p.source == q.source || p.hit+q.hit == 0 {
				continue
			}
			gap := p.at.Sub(q.at)
			if gap > window {
				continue
			}
			differentRequests := k == "session" && p.companion != "" && q.companion != "" && p.companion != q.companion
			sameSession := k == "request_id" && p.companion != "" && p.companion == q.companion
			if k == "request_id" && key.bucket == "" && sameSession {
				continue
			}
			if q.origin != "" && q.origin == p.origin || p.record != "" && p.record == q.record {
				stats.SkippedCopies++
				continue
			}
			repeated := false
			if trace {
				start, end := q.at.Add(-window), p.at.Add(window)
				repeated = p.repeated(start, end) || q.repeated(start, end)
			}
			if k == "request_id" {
				if p.companion != "" && q.companion != "" && !sameSession {
					stats.SkippedConflicts++
					continue
				}
				if repeated && !sameSession {
					stats.SkippedAmbiguous++
					continue
				}
				if repeated {
					stats.RepeatedWithSession++
				}
			}
			r := d.Signal("LINK."+k, "Correlation", "MEDIUM", "Low", fmt.Sprintf("%s and %s records share %s with an observed separation of %s", q.module, p.module, k, gap), "NAT, shared identities, proxy headers, PID reuse, clock drift or routine activity", "Validate both raw records, host clocks, request lineage and authorization")
			if gap == 0 {
				stats.EqualTimeLinks++
				r.Description += ". Equal timestamps leave the order unresolved."
			}
			if repeated {
				if k == "request_id" {
					r.Description += ". The request ID recurs in the window. A matching session supports this pair."
				} else {
					r.Description += ". The session recurs in this window and may span multiple requests."
				}
			}
			if differentRequests {
				r.Description += ". Request IDs differ. Check for separate operations in one session."
			}
			if !repeated && !differentRequests && gap > 0 && (trace || k == "sha256") && p.hit >= 2 && q.hit >= 2 {
				r.Severity = "HIGH"
				r.Status = d.Strong
				r.Confidence = "High"
				r.Description += ". Both sources contain elevated indicators. Causality remains unverified."
			}
			if err = add(p.id, r, q.id); err != nil {
				return err
			}
		}
		last[p.module] = p
	}
	return rows.Err()
}

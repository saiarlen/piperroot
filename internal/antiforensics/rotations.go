package antiforensics

import (
	"context"
	"database/sql"
	"fmt"
	d "piperroot/internal/detection"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var rotation = regexp.MustCompile(`(?i)^(.+(?:\.log|/messages|/secure|/syslog)|syslog|messages|secure)(?:\.(\d{1,8}))?(?:\.gz)?$`)

func Rotation(p string) (string, int, bool) {
	v := rotation.FindStringSubmatch(p)
	if v == nil {
		return "", 0, false
	}
	n, _ := strconv.Atoi(v[2])
	return v[1], n, true
}

// Compare adjacent observed generations only. Never fill in missing history.
func CheckRotations(ctx context.Context, tx *sql.Tx, hours int, add func(int64, d.Rule, ...int64) error) error {
	rows, err := tx.QueryContext(ctx, `SELECT e.scope,r.family,r.generation,r.event,json_extract(c.body,'$.First'),json_extract(c.body,'$.Last')
 FROM rotations r JOIN events e ON e.id=r.event JOIN coverage c ON c.path=e.source
 WHERE coalesce(json_extract(c.body,'$.Member'),0)=0 ORDER BY e.scope,r.family,r.generation,r.event`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var priorScope, prior, first string
	var generation int
	var previous int64
	for rows.Next() {
		var scope, family, start, end string
		var gen int
		var event int64
		if err = rows.Scan(&scope, &family, &gen, &event, &start, &end); err != nil {
			return err
		}
		if priorScope == scope && prior == family && gen != generation {
			var reasons []string
			if gen > generation+1 {
				reasons = append(reasons, fmt.Sprintf("Missing numeric log generations %d through %d in the acquired scope", generation+1, gen-1))
			}
			t, e1 := time.Parse(time.RFC3339Nano, first)
			u, e2 := time.Parse(time.RFC3339Nano, end)
			if e1 == nil && e2 == nil && t.Sub(u).Hours() > float64(hours) {
				reasons = append(reasons, "Extended time gap across rotated sources")
			}
			if len(reasons) > 0 {
				r := Gap(strings.Join(reasons, ". "))
				r.ID = "AF.rotation"
				if err = add(event, r, previous); err != nil {
					return err
				}
			}
		}
		priorScope, prior, first, generation, previous = scope, family, start, gen, event
	}
	return rows.Err()
}

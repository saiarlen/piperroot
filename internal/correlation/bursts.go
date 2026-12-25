package correlation

import (
	"context"
	"database/sql"
	"fmt"
	d "piperroot/internal/detection"
	tl "piperroot/internal/timeline"
	"time"
)

// A circular buffer for one identity and query pattern bounds memory even
// with many users. Emit once at threshold and re-arm after the rate subsides.
func databaseBursts(ctx context.Context, tx *sql.Tx, threshold int, add Add) error {
	rows, err := tx.QueryContext(ctx, `SELECT source,username,ip,json_extract(body,'$.Fields.engine'),json_extract(body,'$.Fields.database'),json_extract(body,'$.Fields.query_pattern'),ts,id
 FROM events WHERE module='database' AND line>0 AND sec>0 AND username NOT IN ('','-','unknown','[redacted]','[sensitive field withheld]')
 AND json_extract(body,'$.Fields.engine') IS NOT NULL AND json_extract(body,'$.Fields.database') NOT IN ('','-','unknown','[redacted]','[sensitive field withheld]')
 AND json_extract(body,'$.Fields.query_pattern') IS NOT NULL
 AND json_extract(body,'$.Fields.operation') IN ('SELECT','INSERT','UPDATE','DELETE','MERGE','REPLACE')
 AND json_extract(body,'$.Fields.outcome')='success'
 AND json_extract(body,'$.Fields.time_basis') IS NULL AND json_extract(body,'$.Fields.parse_warning') IS NULL
 ORDER BY 1,2,3,4,5,6,7,8`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type entry struct {
		stamp time.Time
		event int64
	}
	ring := make([]entry, threshold)
	var last [6]string
	head, size := 0, 0
	for rows.Next() {
		var key [6]string
		var stamp string
		var id int64
		if err = rows.Scan(&key[0], &key[1], &key[2], &key[3], &key[4], &key[5], &stamp, &id); err != nil {
			return err
		}
		when, e := time.Parse(tl.Layout, stamp)
		if e != nil {
			return e
		}
		if key != last {
			head, size = 0, 0
			last = key
		}
		for size > 0 && when.Sub(ring[head].stamp) >= time.Minute {
			head = (head + 1) % threshold
			size--
		}
		above := size == threshold
		if above {
			head = (head + 1) % threshold
			size--
		}
		ring[(head+size)%threshold] = entry{when, id}
		size++
		if size == threshold && !above {
			rule := d.Signal("DB.queryBurst", "Database", "MEDIUM", "Medium", fmt.Sprintf("At least %d successful observations of one query pattern in 60 seconds", threshold), "Application polling, scheduled processing or shared service accounts", "Check query pattern, client identity and expected workload for this time")
			if e = add(id, rule, ring[head].event); e != nil {
				return e
			}
		}
	}
	return rows.Err()
}

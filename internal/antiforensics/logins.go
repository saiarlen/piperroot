package antiforensics

import (
	"context"
	"database/sql"
	d "piperroot/internal/detection"
)

// Require a single wtmp source with dated sessions on both sides of an
// explicit SSH timestamp. A recorded authentication need not open a TTY.
func CheckLogins(ctx context.Context, tx *sql.Tx, add func(int64, d.Rule, ...int64) error) error {
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS wtmp_lookup ON events(scope,username,sec,ip) WHERE action='wtmp.session'`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `
 WITH spans AS (
 SELECT e.scope,e.source,min(e.sec) first,max(e.sec) last FROM events e
 JOIN coverage c ON e.source=c.path
 WHERE e.action='wtmp.session' AND e.sec>0 AND c.issue='' AND json_extract(c.body,'$.Unknown')=0
 GROUP BY e.scope,e.source HAVING count(*)>=2
 )
 SELECT s.id,
 (SELECT w.id FROM events w WHERE w.action='wtmp.session' AND w.scope=s.scope AND w.username=s.username AND w.ip<>'' AND w.ip<>s.ip
 AND w.sec BETWEEN s.sec-120 AND s.sec+120 ORDER BY w.sec LIMIT 1),
 (SELECT w.id FROM events w WHERE w.action='wtmp.session' AND w.source=x.source AND w.sec=x.first LIMIT 1),
 (SELECT w.id FROM events w WHERE w.action='wtmp.session' AND w.source=x.source AND w.sec=x.last LIMIT 1)
 FROM events s JOIN spans x ON s.scope=x.scope AND s.sec BETWEEN x.first+120 AND x.last-120
 WHERE s.action='ssh.accepted' AND s.module='authentication' AND s.ip<>'' AND s.username<>'' AND s.source<>x.source
 AND json_extract(s.body,'$.Fields.time_basis') IS NULL AND json_extract(s.body,'$.Fields.parse_warning') IS NULL
 AND NOT EXISTS (SELECT 1 FROM events w WHERE w.action='wtmp.session' AND w.scope=s.scope AND w.username=s.username
 AND w.sec BETWEEN s.sec-120 AND s.sec+120 AND (w.ip=s.ip OR w.ip=''))
 GROUP BY s.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var event, first, last int64
		var other sql.NullInt64
		if err = rows.Scan(&event, &other, &first, &last); err != nil {
			return err
		}
		id, why := "AF.loginGap", "Accepted SSH login has no matching wtmp session within two minutes inside the observed accounting range"
		refs := []int64{first, last}
		if other.Valid {
			id, why = "AF.loginAddress", "Nearby wtmp session for this SSH account has a different address and no matching session was found"
			refs = append(refs, other.Int64)
		}
		r := d.Signal(id, "Anti-forensics", "LOW", "Low", why, "Non-interactive SSH, simultaneous sessions, rotation, clock differences or incomplete accounting", "Compare audit session identifiers, PAM records, retention and independent login telemetry before inferring tampering")
		if err = add(event, r, refs...); err != nil {
			return err
		}
	}
	return rows.Err()
}

package correlation

import (
	"context"
	"database/sql"
	"fmt"
	"piperroot/configs"
	d "piperroot/internal/detection"
)

type Add func(int64, d.Rule, ...int64) error

func Run(ctx context.Context, tx *sql.Tx, c configs.Config, add Add, stats *LinkStats) error {
	for _, query := range []string{entityLinks, traceLinks} {
		if err := matchLinks(ctx, tx, query, c.WindowSeconds, add, stats); err != nil {
			return err
		}
	}
	if err := databaseRuns(ctx, tx, c, add); err != nil {
		return err
	}
	if err := processRelations(ctx, tx, add); err != nil {
		return err
	}
	checks := []struct{ id, query, why, alt string }{
		{"SSH.multiple", `SELECT max(id),min(id),count(distinct ip) FROM events WHERE module='authentication' AND action='ssh.accepted' AND username<>'' AND ip<>'' AND sec>0 GROUP BY scope,username,sec/900 HAVING count(distinct ip)>=?`, "Same SSH account accepted from multiple addresses in one 15-minute interval. Session overlap is unknown", "Jump hosts, shared automation or VPN transitions"},
		{"PROC.fanout", `SELECT max(id),min(id),count(distinct pid) FROM events WHERE module='process' AND ppid NOT IN ('','0','1') AND sec>0 GROUP BY source,ppid,sec/60 HAVING count(distinct pid)>=?`, "Elevated child count under one parent within a minute. A fork bomb cannot be inferred from count alone", "Worker pool, build or application bug"},
		{"WEB.burst", `SELECT max(id),min(id),count(*) FROM events WHERE module='web' AND ip<>'' AND sec>0 GROUP BY scope,ip,sec/60 HAVING count(*)>=?`, "High request count from one address in a minute", "NAT, crawler, scheduled job or traffic spike"},
		{"WEB.session", `SELECT max(id),min(id),count(distinct ip) FROM events WHERE module='web' AND ip<>'' AND sec>0 AND json_extract(body,'$.Fields.session') IS NOT NULL GROUP BY scope,json_extract(body,'$.Fields.session'),sec/900 HAVING count(distinct ip)>=?`, "Session identifier observed from several addresses in a 15-minute interval", "Mobile roaming, proxy pools or shared test account"},
		{"DB.spike", `WITH hourly AS (SELECT source,sec/3600 AS hour,count(*) AS n,min(id) AS first,max(id) AS last FROM events WHERE module='database' AND sec>0 GROUP BY source,sec/3600), rates AS (SELECT *,avg(n) OVER (PARTITION BY source ORDER BY hour ROWS BETWEEN 24 PRECEDING AND 1 PRECEDING) AS mean,count(*) OVER (PARTITION BY source ORDER BY hour ROWS BETWEEN 24 PRECEDING AND 1 PRECEDING) AS samples FROM hourly) SELECT last,first,n FROM rates WHERE samples>=4 AND n>=? AND n>mean*5`, "Database log volume over five times the preceding hourly average", "Backup, batch operation, retention gap or increased logging"},
		{"WEB.denials", `SELECT max(id),min(id),count(*) FROM events WHERE module='web' AND ip<>'' AND sec>0 AND status IN ('401','403') GROUP BY scope,ip,sec/60 HAVING count(*)>=?`, "Burst of rejected requests consistent with automated authentication attempts", "Expired token or API retries"},
		{"WEB.distributed", `SELECT max(id),min(id),count(distinct ip) FROM events WHERE module='web' AND ip<>'' AND sec>0 AND status IN ('401','403','404') AND endpoint<>'' GROUP BY scope,endpoint,sec/60 HAVING count(distinct ip)>=?`, "Multiple clients receiving errors on the same endpoint per minute", "Broken link, public service disruption or shared API"},
		{"PROC.zombies", `SELECT max(id),min(id),count(distinct pid) FROM events WHERE module='process' AND action='zombie' AND sec>0 AND pid<>'' AND pid NOT GLOB '*[^0-9]*' AND json_extract(body,'$.Fields.state') GLOB 'Z*' GROUP BY scope,source,sec/60 HAVING count(distinct pid)>=?`, "Accumulation of zombie processes", "Transient parent cleanup delay"},
		{"NET.capture", `SELECT max(id),min(id),count(*) FROM events WHERE module='network' AND action='packet.observed' AND sec>0 GROUP BY source,ip,destination,sec/60 HAVING sum(CAST(json_extract(body,'$.Fields.ip_bytes') AS INTEGER))>=?`, "Large observed IP volume in a capture minute. Direction relative to the host, retransmissions and actual delivery are unknown", "Backup, mirror duplication or expected transfer"},
		{"NET.repeat", `SELECT max(id),min(id),count(*) FROM events WHERE module='network' AND action!='packet.observed' AND destination<>'' AND sec>0 GROUP BY scope,destination,sec/60 HAVING count(*)>=?`, "Repeated activity with one destination in a minute", "Connection pooling or service traffic"},
	}
	for _, check := range checks {
		args := []any{c.Burst}
		switch check.id {
		case "WEB.session", "SSH.multiple":
			args = []any{2}
		case "NET.capture":
			args = []any{c.LargeTransfer}
		case "PROC.fanout":
			args = []any{c.Fanout}
		case "PROC.zombies":
			args = []any{32}
		case "WEB.denials", "WEB.distributed":
			args = []any{max(c.FailureCount, 5)}
		}
		rs, e := tx.QueryContext(ctx, check.query, args...)
		if e != nil {
			return e
		}
		for rs.Next() {
			var id, related, n int64
			if e = rs.Scan(&id, &related, &n); e != nil {
				rs.Close()
				return e
			}
			r := d.Signal(check.id, "Correlation", "MEDIUM", "Medium", fmt.Sprintf("%s (count %d)", check.why, n), check.alt, "Compare raw events, entities and independent service records")
			if e = add(id, r, related); e != nil {
				rs.Close()
				return e
			}
		}
		if e = rs.Err(); e != nil {
			return e
		}
		rs.Close()
	}
	return nil
}

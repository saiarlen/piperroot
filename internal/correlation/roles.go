package correlation

import (
	"context"
	"database/sql"
	d "piperroot/internal/detection"
	"regexp"
)

// Only single-snapshot exports. Keep case-sensitive identities separate, and
// refuse redacted, truncated or unusual names rather than joining their display forms.
var catalogRole = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_.$-]{0,62}$")

type roleEdge struct {
	member           string
	event            int64
	inherit, setRole bool
}
type rolePath struct {
	role        string
	path        []int64
	requiresSet bool
}

func rolePaths(ctx context.Context, tx *sql.Tx, add Add) error {
	rows, e := tx.QueryContext(ctx, `SELECT scope,source,json_extract(body,'$.Fields.database'),coalesce(json_extract(body,'$.Fields.snapshot_id'),''),coalesce(json_extract(body,'$.AfterGapLine'),0),
 coalesce(json_extract(body,'$.Fields.inherit_option'),'unknown')<>'false',coalesce(json_extract(body,'$.Fields.set_option'),'unknown')<>'false',id,
 json_extract(body,'$.Fields.object'),json_extract(body,'$.Fields.attribute')
 FROM events WHERE module='database' AND line>0 AND (source='@live/postgresql.jsonl' OR source LIKE '%.catalog.jsonl' OR source LIKE '%.catalog.jsonl.gz')
 AND json_extract(body,'$.Fields.engine')='PostgreSQL' AND json_extract(body,'$.Action')='metadata.membership'
 AND json_extract(body,'$.Fields.parse_warning') IS NULL AND COALESCE(json_extract(body,'$.Fields.outcome'),'')<>'failure'
 AND json_extract(body,'$.Fields.database') IS NOT NULL AND json_extract(body,'$.Fields.object') IS NOT NULL
 AND json_extract(body,'$.Fields.attribute') IS NOT NULL ORDER BY 1,2,3,4,5,line,id`)
	if e != nil {
		return e
	}
	defer rows.Close()
	type group struct {
		scope, source, database, snapshot string
		gap                               int64
	}
	var previous group
	var incoming map[string][]roleEdge
	n := 0
	flush := func() error {
		// Traverse backwards. A SET step can precede inheritance, while
		// inheriting a role alone cannot confer its ability to SET another role.
		// Unknown options permit a structural lead, never an effective-access claim.
		seen := map[string]bool{} // true if every route found so far needs SET
		var queue []rolePath
		for _, root := range []string{"pg_read_all_data", "pg_write_all_data", "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program"} {
			queue = append(queue, rolePath{role: root})
			seen[root] = false
		}
		for len(queue) > 0 {
			if e := ctx.Err(); e != nil {
				return e
			}
			node := queue[0]
			queue = queue[1:]
			for _, edge := range incoming[node.role] {
				needsSet := node.requiresSet || !edge.inherit
				if needsSet && !edge.setRole {
					continue
				}
				prior, found := seen[edge.member]
				if found && (!prior || needsSet) {
					continue
				}
				seen[edge.member] = needsSet
				if len(node.path) >= 16 {
					return add(edge.event, d.Signal("DB.roleLimit", "Database", "LOW", "High", "Role path depth limit reached", "Deep organizational hierarchy", "Review unexpanded catalog edges manually"))
				}
				path := append([]int64{edge.event}, node.path...)
				if len(path) > 1 && !found {
					rule := d.Signal("DB.nestedMembership", "Database", "MEDIUM", "Medium", "Nested PostgreSQL membership leads to a broad data or server role", "Authorized group delegation or stale catalog", "Check each role edge, inheritance and applicable SET options. Membership alone cannot establish effective access")
					if e := add(edge.event, rule, node.path...); e != nil {
						return e
					}
				}
				queue = append(queue, rolePath{edge.member, path, needsSet})
			}
		}
		return nil
	}
	for rows.Next() {
		var current group
		var member, parent string
		var inherit, setRole bool
		var id int64
		if e := rows.Scan(&current.scope, &current.source, &current.database, &current.snapshot, &current.gap, &inherit, &setRole, &id, &member, &parent); e != nil {
			return e
		}
		if current != previous {
			if err := flush(); err != nil {
				return err
			}
			previous = current
			incoming = map[string][]roleEdge{}
			n = 0
		}
		if current.database == "" || !catalogRole.MatchString(member) || !catalogRole.MatchString(parent) || !catalogRole.MatchString(current.database) {
			continue
		}
		n++
		if n == 8193 {
			if err := add(id, d.Signal("DB.roleLimit", "Database", "LOW", "High", "Catalog exceeds 8192 membership edges", "Large role catalog", "Review remaining membership edges independently")); err != nil {
				return err
			}
		}
		if n <= 8192 {
			incoming[parent] = append(incoming[parent], roleEdge{member, id, inherit, setRole})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return flush()
}

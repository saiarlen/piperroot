package database

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	d "piperroot/internal/detection"
)

// MongoDiagnostic handles structured MongoDB slow-operation records. The
// caller has already checked duplicate JSON keys and nesting. Never flatten
// documents, selectors, command arguments or client identifiers into fields.
type MongoDiagnostic struct {
	Time   time.Time
	Fields map[string]string
	Hits   []d.Rule
}

type mongoFields map[string]json.RawMessage

func (m mongoFields) text(k string) string {
	var s string
	if json.Unmarshal(m[k], &s) != nil {
		return ""
	}
	return s
}
func (m mongoFields) object(k string) mongoFields {
	var x mongoFields
	if json.Unmarshal(m[k], &x) != nil {
		return nil
	}
	return x
}
func (m mongoFields) count(k string) (uint64, bool) {
	s := string(m[k])
	n, err := strconv.ParseUint(s, 10, 63)
	return n, err == nil
}

var mongoNamespace = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}[.][A-Za-z0-9_][A-Za-z0-9_.-]{0,119}$`)

func ParseMongoDiagnostic(raw string) (MongoDiagnostic, bool) {
	var r mongoFields
	if json.Unmarshal([]byte(raw), &r) != nil {
		return MongoDiagnostic{}, false
	}
	metadata := string(r["id"]) == "51800" && r.text("msg") == "client metadata"
	if !metadata && r.text("msg") != "Slow query" && string(r["id"]) != "51803" {
		return MongoDiagnostic{}, false
	}
	var result MongoDiagnostic
	bad := func(reason string) (MongoDiagnostic, bool) {
		return MongoDiagnostic{Time: result.Time, Fields: map[string]string{"engine": "MongoDB", "mongo_type": "unsupported", "parse_warning": reason}}, true
	}
	stamp, err := time.Parse(time.RFC3339Nano, r.object("t").text("$date"))
	if err != nil || stamp.IsZero() || (!metadata && (string(r["id"]) != "51803" || r.text("msg") != "Slow query")) || r["truncated"] != nil || r["atype"] != nil {
		return bad("incomplete or mixed MongoDB diagnostic")
	}
	result.Time = stamp
	a := r.object("attr")
	kind := a.text("type")
	ns := a.text("ns")
	c := a.object("command")
	peer, peerErr := netip.ParseAddrPort(a.text("remote"))
	validPeer := peerErr == nil && peer.Port() != 0 && peer.Addr().Zone() == ""
	if metadata {
		if r.text("c") != "NETWORK" || !validPeer || a.object("doc") == nil || a.text("client") == "" || a["command"] != nil || a["truncated"] != nil {
			return bad("invalid MongoDB client metadata")
		}
		result.Fields = map[string]string{"engine": "MongoDB", "mongo_type": "metadata", "ip": peer.Addr().Unmap().String(), "outcome": "unknown"}
		return result, true
	}
	if string(a["isFromUserConnection"]) == "false" {
		result.Fields = map[string]string{"engine": "MongoDB", "mongo_type": "internal", "outcome": "unknown"}
		return result, true
	}
	if r["outcome"] != nil || r["statement"] != nil || a["outcome"] != nil || a["result"] != nil || string(a["isFromUserConnection"]) != "true" || c == nil || a["truncated"] != nil ||
		a["errCode"] != nil || a["errMsg"] != nil || a["errName"] != nil || a["writeErrors"] != nil || a["ok"] != nil && string(a["ok"]) != "1" {
		return bad("unsupported or errored MongoDB client operation")
	}
	db, collection, _ := strings.Cut(ns, ".")
	elapsed, ok := a.count("durationMillis")
	if !validPeer || !ok {
		return bad("invalid MongoDB client or duration")
	}
	m := map[string]string{"engine": "MongoDB", "mongo_type": "client", "ip": peer.Addr().Unmap().String(), "database": d.Safe(db), "object": d.Safe(ns), "duration_ms": strconv.FormatUint(elapsed, 10), "outcome": "unknown"}
	result.Fields = m
	if collection == "$cmd" && kind == "command" && r.text("c") == "COMMAND" && c.text("$db") == db && mongoNamespace.MatchString(db+".command") {
		// Command summaries may accompany multiple individual write logs.
		// Keep the command, but never infer affected documents from it.
		op, target := mongoCommand(c, db)
		if op == "" {
			return bad("unsupported MongoDB command summary")
		}
		m["mongo_type"], m["operation"] = "command", op
		if target == "" {
			delete(m, "object")
		} else {
			m["object"] = d.Safe(db + "." + target)
		}
		return result, true
	}
	if !mongoNamespace.MatchString(ns) {
		return bad("invalid MongoDB namespace")
	}
	// Attribute only the counters that belong to this operation. Counts
	// describe work reported by the server, not a durable change or transfer.
	metrics := map[string]string{"nMatched": "documents_matched", "nModified": "documents_modified", "nUpserted": "documents_upserted", "ninserted": "documents_inserted", "ndeleted": "documents_deleted", "nreturned": "documents_returned"}
	values := map[string]uint64{}
	for k, field := range metrics {
		if a[k] == nil {
			continue
		}
		n, valid := a.count(k)
		if !valid {
			return bad("invalid MongoDB document count")
		}
		m[field] = strconv.FormatUint(n, 10)
		values[k] = n
	}
	if a["docsExamined"] != nil {
		n, valid := a.count("docsExamined")
		if !valid {
			return bad("invalid MongoDB scan count")
		}
		m["documents_examined"] = strconv.FormatUint(n, 10)
	}
	for _, key := range []string{"aggregate", "delete", "update", "findAndModify", "bulkWrite", "getMore", "count", "distinct", "mapReduce", "renameCollection", "dropDatabase", "create", "collMod", "createUser", "dropUser"} {
		if c[key] != nil {
			return bad("unsupported or mixed MongoDB command")
		}
	}
	var broad, write, schema bool
	var volume uint64
	commands := map[string]string{"insert": "INSERT", "find": "FIND", "drop": "DROP COLLECTION", "createIndexes": "CREATE INDEX", "dropIndexes": "DROP INDEX"}
	op := ""
	for key, label := range commands {
		if c[key] == nil {
			continue
		}
		if op != "" || kind != "command" || c.text(key) != collection || c.text("$db") != db {
			return bad("conflicting MongoDB command or namespace")
		}
		op = label
	}
	switch {
	case kind == "command" && r.text("c") == "COMMAND" && op != "":
		switch op {
		case "INSERT":
			n, valid := c.count("documents")
			if !valid && len(c["documents"]) > 0 && c["documents"][0] == '[' {
				var docs []json.RawMessage
				if json.Unmarshal(c["documents"], &docs) == nil && len(docs) > 0 {
					valid = true
					for _, doc := range docs {
						if len(doc) == 0 || doc[0] != '{' {
							valid = false
							break
						}
					}
					n = uint64(len(docs))
				}
			}
			value, seen := values["ninserted"]
			if !valid || n == 0 || !seen || len(values) != 1 || value > n {
				return bad("inconsistent MongoDB insert counts")
			}
			volume, write = value, true
		case "FIND":
			value, seen := values["nreturned"]
			if !seen || len(values) != 1 || c["filter"] != nil && c.object("filter") == nil {
				return bad("inconsistent MongoDB find counts")
			}
			volume = value
		default:
			if len(values) != 0 || op == "CREATE INDEX" && (len(c["indexes"]) == 0 || c["indexes"][0] != '[') || op == "DROP INDEX" && c.text("index") == "" {
				return bad("unexpected counts on MongoDB schema operation")
			}
			schema = true
		}
	case (kind == "update" || kind == "remove") && r.text("c") == "WRITE":
		selector := c.object("q")
		if selector == nil || kind == "remove" && (c["u"] != nil || c["multi"] != nil || c["upsert"] != nil) || kind == "update" && c["limit"] != nil || c["$db"] != nil && c.text("$db") != db {
			return bad("missing MongoDB selector or conflicting database")
		}
		write = true
		if kind == "update" {
			op = "UPDATE"
			multi, upsert := string(c["multi"]), string(c["upsert"])
			matched, hasMatch := values["nMatched"]
			modified, hasModified := values["nModified"]
			added, hasAdded := values["nUpserted"]
			if (multi != "true" && multi != "false") || (upsert != "true" && upsert != "false") || len(c.object("u")) == 0 || len(values) != 3 || !hasMatch || !hasModified || !hasAdded || modified > matched || multi == "false" && matched > 1 || added > 1 || added > 0 && (matched > 0 || upsert != "true") {
				return bad("invalid MongoDB update evidence")
			}
			broad = multi == "true" && len(selector) == 0
			volume = modified + added
		} else {
			op = "DELETE"
			limit, valid := c.count("limit")
			removed, seen := values["ndeleted"]
			if !valid || limit > 1 || !seen || len(values) != 1 || limit == 1 && removed > 1 {
				return bad("invalid MongoDB delete evidence")
			}
			broad = limit == 0 && len(selector) == 0
			volume = removed
		}
	default:
		return bad("unsupported MongoDB diagnostic command")
	}
	m["operation"] = op
	signal := func(id, level, reason, alternative string) {
		result.Hits = append(result.Hits, d.Signal(id, "Database", level, "Medium", reason, alternative, "Verify namespace, actor, write concern, audit records and approved activity"))
	}
	if write {
		signal("DB.mongoWrite", "LOW", "Document write operation reported", "Application traffic or maintenance")
	}
	if broad {
		m["selector_scope"] = "empty, multiple documents permitted"
		signal("DB.mongoBroadWrite", "HIGH", "Update or deletion permits multiple documents with an empty selector", "Planned refresh or cleanup, possibly no change")
	}
	if schema {
		signal("DB.mongoSchema", "MEDIUM", "Collection removal or index operation reported", "Planned migration or index maintenance")
	}
	if volume >= 10000 {
		signal("DB.mongoVolume", "HIGH", "At least 10000 documents reported inserted, changed, removed or returned in one operation", "Expected batch or large report")
	}
	return result, true
}

// Only project the command name and a validated namespace. Never retain
// selectors, update documents, driver details, sessions or values.
func mongoCommand(c mongoFields, db string) (op, target string) {
	for key := range c {
		switch key {
		case "$db", "lsid", "$clusterTime", "ordered", "writeConcern", "comment", "updates", "deletes", "slowms", "sampleRate", "filter", "cursor", "nameOnly", "authorizedCollections":
			continue
		case "update", "delete":
			target = c.text(key)
			var batch []json.RawMessage
			if !mongoNamespace.MatchString(db+"."+target) || json.Unmarshal(c[key+"s"], &batch) != nil || len(batch) == 0 {
				return "", ""
			}
			for _, item := range batch {
				if len(item) == 0 || item[0] != '{' {
					return "", ""
				}
			}
		case "listCollections":
			if string(c[key]) != "1" {
				return "", ""
			}
		case "profile":
			if n := string(c[key]); n != "-1" && n != "0" && n != "1" && n != "2" {
				return "", ""
			}
		default:
			return "", ""
		}
		if op != "" {
			return "", ""
		}
		op = key
	}
	if (op == "update") != (c["updates"] != nil) || (op == "delete") != (c["deletes"] != nil) {
		return "", ""
	}
	return op, target
}

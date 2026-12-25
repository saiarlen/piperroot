package database

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
)

// Build a bounded lexical shape for matching, never an executable statement.
// Quoted values, identifiers and comments cannot supply command keywords.
// Keep nested terms for read indicators but evaluate write filters at depth 0.
func sqlShape(q, engine string, m map[string]string) (target string) {
	delete(m, "unfiltered")
	delete(m, "ddl_kind")
	delete(m, "ddl_target")
	var text strings.Builder
	var top []string
	// Positions refer to top-level tokens in the first statement only.
	// Keep quoted identifiers opaque to keyword matching and query hashes.
	var names map[int]string
	var predicate []string
	depth, count := 0, 0
	mysql := engine == "MySQL" || engine == "MariaDB"
	invalid := func() {
		target = ""
		delete(m, "ddl_kind")
		delete(m, "ddl_target")
		m["parse_warning"] = "incomplete or unsupported SQL structure"
		delete(m, "unfiltered")
		delete(m, "operation")
		delete(m, "statement_count")
		delete(m, "sql_shape")
		m["text"] = ""
	}
	finish := func() {
		if len(top) == 0 {
			return
		}
		count++
		filter := predicate
		predicate = nil
		tokens := top
		tokensAtStart := tokens[0]
		top = nil
		if tokens[0] == "with" {
			for i, t := range tokens {
				if t == "select" || t == "insert" || t == "delete" || t == "update" || t == "merge" {
					tokens = tokens[i:]
					break
				}
			}
		}
		main := strings.Join(tokens, " ")
		if count == 1 {
			describeDDL(tokens, m)
			if match := ddl.FindStringSubmatch(main); match != nil {
				m["operation"] = strings.ToUpper(match[1])
			}
			if main == "begin" || main == "begin work" || main == "begin tran" || strings.HasPrefix(main+" ", "begin transaction ") || strings.HasPrefix(main+" ", "start transaction ") || strings.HasPrefix(main, "begin isolation level ") || main == "begin read only" || main == "begin immediate" || main == "begin exclusive" {
				m["operation"] = "BEGIN"
			}
			if strings.HasPrefix(main, "commit prepared ") || strings.HasPrefix(main, "rollback prepared ") {
				m["operation"] = "PREPARED RESOLUTION"
			}
			if tokens[0] == "rollback" && (strings.Contains(main, " to ") || engine == "SQL Server" && len(tokens) > 2 && (tokens[1] == "tran" || tokens[1] == "transaction")) {
				m["operation"] = "ROLLBACK TO"
			}
		}
		if count == 1 && tokensAtStart != "with" {
			switch tokens[0] {
			case "select":
				target = readObject(tokens, names, engine)
			case "update", "delete":
				target = impactObject(tokens, names, engine)
			case "insert", "replace":
				target = insertObject(tokens, names, engine)
			}
		}
		if tokens[0] != "delete" && tokens[0] != "update" {
			return
		}
		for j, s := range tokens {
			if s == "where" {
				// Use the bounded nested token stream, since top only
				// contains parentheses, without the predicate inside.
				if !unconditional(filter) {
					return
				}
				break
			}
			if s == "join" || s == "using" || s == "from" && j > 1 || s == "inner" || s == "cross" {
				return
			}
			if s == "limit" && j+1 < len(tokens) && tokens[j+1] != "=" || s == "top" && j == 1 && engine == "SQL Server" {
				return
			}
		}
		if tokens[0] == "delete" && len(tokens) > 2 && tokens[1] == "from" {
			m["unfiltered"] = main
		}
		if tokens[0] == "update" {
			for i, t := range tokens {
				if t == "set" && i >= 2 && i+1 < len(tokens) {
					m["unfiltered"] = "update target set value"
					break
				}
			}
		}
	}
	emit := func(s string) {
		if predicate != nil {
			if len(predicate) <= 128 {
				predicate = append(predicate, s)
			}
		} else if depth == 0 && s == "where" {
			predicate = make([]string, 0, 8)
		}
		if text.Len() > 0 {
			text.WriteByte(' ')
		}
		text.WriteString(s)
		if depth == 0 {
			top = append(top, s)
		}
	}
	for i, n := 0, 0; i < len(q); n++ {
		if n >= 100000 {
			invalid()
			return
		}
		c := q[i]
		if c <= ' ' {
			i++
			continue
		}
		if strings.HasPrefix(q[i:], "--") && (!mysql || i+2 == len(q) || q[i+2] <= ' ') || mysql && c == '#' {
			if end := strings.IndexByte(q[i:], '\n'); end >= 0 {
				i += end + 1
				continue
			}
			break
		}
		if strings.HasPrefix(q[i:], "/*") {
			if mysql && (strings.HasPrefix(q[i:], "/*!") || strings.HasPrefix(q[i:], "/*M!")) {
				invalid()
				return
			}
			i += 2
			level := 1
			for i < len(q) && level > 0 {
				if (engine == "PostgreSQL" || engine == "SQL Server") && strings.HasPrefix(q[i:], "/*") {
					level++
					i += 2
				} else if strings.HasPrefix(q[i:], "*/") {
					level--
					i += 2
				} else {
					i++
				}
			}
			if level != 0 {
				invalid()
				return
			}
			continue
		}
		if c == '$' && engine == "PostgreSQL" {
			j := i + 1
			for j < len(q) && j-i <= 64 && word(q[j]) && q[j] != '$' {
				j++
			}
			if j < len(q) && q[j] == '$' {
				tag := q[i : j+1]
				i = j + 1
				end := strings.Index(q[i:], tag)
				if end < 0 {
					invalid()
					return
				}
				i += end + len(tag)
				emit("?")
				continue
			}
		}
		if c == '\'' || c == '"' || c == 96 || c == '[' && (engine == "SQL Server" || engine == "SQLite") {
			closer := c
			if c == '[' {
				closer = ']'
			}
			escape := mysql || engine == "PostgreSQL" && i > 0 && (q[i-1] == 'E' || q[i-1] == 'e')
			i++
			begin := i
			closed := false
			for i < len(q) {
				if escape && q[i] == '\\' && i+1 < len(q) {
					i += 2
					continue
				}
				if q[i] == closer {
					if i+1 < len(q) && q[i+1] == closer {
						i += 2
						continue
					}
					value := "?"
					if c == '\'' && len(top) > 0 && top[len(top)-1] == "=" && i-begin <= 5 {
						switch mode := strings.ToLower(q[begin:i]); mode {
						case "off", "none", "0", "false":
							value = mode
						}
					}
					if count == 0 && depth == 0 && i-begin <= 128 && quotedName(engine, c) && simpleQuotedObject.MatchString(q[begin:i]) {
						if names == nil {
							names = map[int]string{}
						}
						names[len(top)] = q[begin:i]
					}
					emit(value)
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				invalid()
				return
			}
			continue
		}
		switch c {
		case '(':
			emit("(")
			depth++
			if depth > 256 {
				invalid()
				return
			}
		case ')':
			depth--
			if depth < 0 {
				invalid()
				return
			}
			emit(")")
		case ';':
			if depth == 0 {
				finish()
				text.WriteString(" ; ")
			}
		default:
			if word(c) {
				j := i + 1
				for j < len(q) && word(q[j]) {
					j++
				}
				lower := strings.ToLower(q[i:j])
				// MySQL-family table names can be case-sensitive. Retain
				// original spelling for identity checks, separately from SQL keywords.
				if mysql && count == 0 && depth == 0 && q[i:j] != lower && plainObject.MatchString(lower) {
					if names == nil {
						names = map[int]string{}
					}
					names[len(top)] = q[i:j]
				}
				emit(lower)
				i = j
				continue
			}
			emit(string(c))
		}
		i++
	}
	if depth != 0 {
		invalid()
		return
	}
	finish()
	m["text"] = text.String()
	if count > 0 {
		m["statement_count"] = fmt.Sprint(count)
		if count == 1 {
			tokens := strings.Fields(m["text"])
			for i, token := range tokens {
				if len(token) > 0 && token[0] >= '0' && token[0] <= '9' && strings.Trim(token, "0123456789") == "" {
					tokens[i] = "?"
				}
			}
			m["query_pattern"] = fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(tokens, " "))))[:24]
		}
		m["sql_shape"] = fmt.Sprintf("%x", sha256.Sum256([]byte(m["text"])))[:24]
	}
	if count > 1 {
		delete(m, "ddl_kind")
		delete(m, "ddl_target")
		m["operation"] = "BATCH"
		target = ""
	}
	return
}

// Only associate row counts with a single, syntactically simple target.
// Complex forms retain ordinary statement findings, without a table-wide claim.
var plainObject = regexp.MustCompile("^[a-z_][a-z0-9_$]*$")
var simpleQuotedObject = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_$]*$")

func quotedName(engine string, c byte) bool {
	switch engine {
	case "SQLite":
		return c == '[' || c == '"' || c == 96
	case "SQL Server":
		return c == '['
	case "PostgreSQL", "Oracle":
		return c == '"'
	case "MariaDB", "MySQL":
		return c == 96
	}
	return false
}

// Preserve the distinction between a quoted name and a literal, bind
// parameter or expression. Resolve at most one optional qualifier.
func objectAt(tokens []string, names map[int]string, pos int, engine string) (string, int) {
	name := func(i int) string {
		if i >= len(tokens) {
			return ""
		}
		if v := names[i]; v != "" {
			return v
		}
		if plainObject.MatchString(tokens[i]) {
			return tokens[i]
		}
		return ""
	}
	object := name(pos)
	if object == "" {
		return "", pos
	}
	pos++
	if pos < len(tokens) && tokens[pos] == "." {
		part := name(pos + 1)
		if part == "" {
			return "", pos
		}
		object += "." + part
		pos += 2
	}
	if pos < len(tokens) && tokens[pos] == "as" {
		switch engine {
		case "SQLite", "PostgreSQL", "MySQL", "MariaDB":
			if name(pos+1) == "" {
				return "", pos
			}
			pos += 2
		default:
			return "", pos
		}
	}
	return object, pos
}

// An INSERT or REPLACE target can support a writer policy, never a
// full-table impact inference. Only consider a single VALUES destination.
// The lexer has already checked balanced groups and hidden their content.
func insertObject(tokens []string, names map[int]string, engine string) string {
	mysql := engine == "MySQL" || engine == "MariaDB"
	if tokens[0] == "replace" && !mysql && engine != "SQLite" {
		return ""
	}
	pos := 1
	if engine == "SQLite" && tokens[0] == "insert" && len(tokens) > 2 && tokens[1] == "or" {
		switch tokens[2] {
		case "abort", "fail", "ignore", "replace", "rollback":
			pos = 3
		default:
			return ""
		}
	}
	if pos >= len(tokens) || tokens[pos] != "into" {
		return ""
	}
	target, pos := objectAt(tokens, names, pos+1, engine)
	if target == "" {
		return ""
	}
	// Optional column list. Require a complete row group after VALUES.
	if pos+1 < len(tokens) && tokens[pos] == "(" && tokens[pos+1] == ")" {
		pos += 2
	}
	if pos >= len(tokens) || tokens[pos] != "values" {
		return ""
	}
	for pos++; pos+1 < len(tokens); pos += 3 {
		if tokens[pos] != "(" || tokens[pos+1] != ")" {
			return ""
		}
		if pos+2 == len(tokens) {
			return target
		}
		if tokens[pos+2] != "," {
			return ""
		}
	}
	return ""
}

func impactObject(tokens []string, names map[int]string, engine string) string {
	pos := 1
	if tokens[0] == "delete" {
		if len(tokens) < 3 || tokens[1] != "from" {
			return ""
		}
		pos++
	}
	if engine == "SQLite" && tokens[0] == "update" && len(tokens) > 2 && tokens[1] == "or" {
		switch tokens[2] {
		case "abort", "fail", "ignore", "replace", "rollback":
			pos = 3
		default:
			return ""
		}
	}
	object, pos := objectAt(tokens, names, pos, engine)
	if object == "" {
		return ""
	}
	if tokens[0] == "update" {
		if pos+1 >= len(tokens) || tokens[pos] != "set" {
			return ""
		}
	} else if pos < len(tokens) && tokens[pos] != "where" && tokens[pos] != "returning" && tokens[pos] != "limit" && tokens[pos] != "order" {
		return ""
	}
	for _, token := range tokens[pos:] {
		if token == "join" || token == "using" || token == "from" {
			return ""
		}
	}
	return object
}

func readObject(tokens []string, names map[int]string, engine string) string {
	for i, t := range tokens {
		if t != "from" {
			continue
		}
		name, i := objectAt(tokens, names, i+1, engine)
		if name == "" {
			return ""
		}
		if i < len(tokens) {
			switch tokens[i] {
			case "order", "group", "where", "limit", "offset", "having", "into", "for", "fetch":
			default:
				return ""
			}
		}
		for _, k := range tokens[i:] {
			switch k {
			case "join", "union", "except", "intersect", "from":
				return ""
			}
		}
		return name
	}
	return ""
}

// Report the literal DDL verb and object family separately. Opaque names
// and routine bodies never become field names or executable instructions.
func describeDDL(tokens []string, m map[string]string) {
	if len(tokens) < 3 {
		return
	}
	switch tokens[0] {
	case "create", "drop", "alter", "truncate":
	default:
		return
	}
	i := 1
	if tokens[i] == "or" && (tokens[i+1] == "replace" || tokens[i+1] == "alter") {
		i += 2
	}
	for i < len(tokens) && (tokens[i] == "temp" || tokens[i] == "temporary" || tokens[i] == "unlogged" || tokens[i] == "materialized") {
		i++
	}
	if i >= len(tokens)-1 {
		return
	}
	switch tokens[i] {
	case "table", "view", "schema", "database", "procedure", "function", "trigger", "event", "extension", "package", "role", "user", "login", "index", "sequence", "policy":
	default:
		return
	}
	m["ddl_kind"] = tokens[i]
	i++
	if tokens[i] == "if" {
		i++
		if i < len(tokens) && tokens[i] == "not" {
			i++
		}
		if i >= len(tokens) || tokens[i] != "exists" {
			return
		}
		i++
	}
	if i >= len(tokens) || !plainObject.MatchString(tokens[i]) {
		return
	}
	name := tokens[i]
	if i+1 < len(tokens) && tokens[i+1] == "." {
		if i+2 >= len(tokens) || !plainObject.MatchString(tokens[i+2]) {
			return
		}
		name += "." + tokens[i+2]
	}
	m["ddl_target"] = name
}

func word(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '$' || b >= 128
}

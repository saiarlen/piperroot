package database

import "strconv"

// Evaluate only a small propositional fragment, never the original SQL.
// Unknown includes NULL, bound values and any column. Unsupported syntax,
// trailing clauses or excess depth invalidate the entire proof.
type truth uint8

const (
	unknown truth = iota
	no
	yes
)

type predicateReader struct {
	tokens  []string
	invalid bool
}

func unconditional(tokens []string) bool {
	if len(tokens) == 0 || len(tokens) > 128 {
		return false
	}
	p := predicateReader{tokens: tokens}
	return p.or(0) == yes && !p.invalid && len(p.tokens) == 0
}

func (p *predicateReader) take(value string) bool {
	if len(p.tokens) == 0 || p.tokens[0] != value {
		return false
	}
	p.tokens = p.tokens[1:]
	return true
}

func (p *predicateReader) or(depth int) truth {
	left := p.and(depth)
	for !p.invalid && p.take("or") {
		right := p.and(depth)
		switch {
		case left == yes || right == yes:
			left = yes
		case left != no || right != no:
			left = unknown
		}
	}
	return left
}

func (p *predicateReader) and(depth int) truth {
	left := p.atom(depth)
	for !p.invalid && p.take("and") {
		right := p.atom(depth)
		switch {
		case left == no || right == no:
			left = no
		case left != yes || right != yes:
			left = unknown
		}
	}
	return left
}

func (p *predicateReader) atom(depth int) truth {
	if depth >= 24 || len(p.tokens) == 0 {
		p.invalid = true
		return unknown
	}
	if p.take("(") {
		result := p.or(depth + 1)
		if !p.take(")") {
			p.invalid = true
		}
		return result
	}
	if p.take("not") {
		if len(p.tokens) == 0 || p.tokens[0] != "(" {
			p.invalid = true
			return unknown
		}
		switch p.atom(depth + 1) {
		case yes:
			return no
		case no:
			return yes
		}
		return unknown
	}
	if p.take("true") {
		return yes
	}
	// FALSE can be a column in some dialects. Do not invert an
	// unverified identifier into a positive constant.
	if p.take("false") || p.take("null") {
		return unknown
	}
	if len(p.tokens) < 3 {
		p.invalid = true
		return unknown
	}
	lhs, op := p.tokens[0], p.tokens[1]
	p.tokens = p.tokens[2:]
	if (op == "<" || op == ">" || op == "!") && p.take("=") {
		op += "="
	} else if op == "<" && p.take(">") {
		op = "<>"
	}
	if len(p.tokens) == 0 {
		p.invalid = true
		return unknown
	}
	rhs := p.tokens[0]
	p.tokens = p.tokens[1:]
	switch op {
	case "=", "!=", "<>", "<", ">", "<=", ">=":
	default:
		p.invalid = true
		return unknown
	}
	a, e1 := strconv.ParseUint(lhs, 10, 31)
	b, e2 := strconv.ParseUint(rhs, 10, 31)
	if e1 == nil && e2 == nil {
		if op == "=" && a == b || (op == "!=" || op == "<>") && a != b || op == "<" && a < b || op == ">" && a > b || op == "<=" && a <= b || op == ">=" && a >= b {
			return yes
		}
		return no
	}
	if e1 != nil && lhs != "?" && !plainObject.MatchString(lhs) || e2 != nil && rhs != "?" && !plainObject.MatchString(rhs) {
		p.invalid = true
	}
	return unknown
}

package nginx

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// Tokenize configuration as data. No command, expansion or include is
// evaluated by the OS. A malformed file contributes no partial directives.
func directives(data string) ([][]string, error) {
	return parseDirectives(data, nil)
}

func parseDirectives(data string, f *fragment) ([][]string, error) {
	blockDepth, httpDepth, count := 0, 0, 0
	invalid := errors.New("unsupported or malformed Nginx configuration")
	if !utf8.ValidString(data) || strings.IndexByte(data, 0) >= 0 || len(data) > 1<<20 {
		return nil, invalid
	}
	var out [][]string
	var args []string
	var token strings.Builder
	depth := 0
	var ignored [65]bool
	var quote byte
	started := false
	finish := func() {
		if started {
			args = append(args, token.String())
			token.Reset()
			started = false
		}
	}
	for i := 0; i < len(data); i++ {
		ch := data[i]
		if token.Len() > 8192 || len(args) > 128 || len(out) > 1024 {
			return nil, invalid
		}
		if ch == '\\' {
			i++
			if i == len(data) {
				return nil, invalid
			}
			next := data[i]
			switch next {
			case 'n':
				next = '\n'
			case 't':
				next = '\t'
			case 'r':
				next = '\r'
			case '\\', '\'', '"':
			default:
				token.WriteByte('\\')
			}
			token.WriteByte(next)
			started = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
				finish()
			} else {
				token.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case ' ', '\t', '\n', '\r':
			finish()
		case '#':
			if started {
				token.WriteByte(ch)
				continue
			}
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case '"', '\'':
			if started {
				return nil, invalid
			}
			quote = ch
			started = true
		case '$':
			started = true
			if i+1 < len(data) && data[i+1] == '{' {
				j := strings.IndexByte(data[i+2:], '}')
				if j <= 0 || j > 128 {
					return nil, invalid
				}
				token.WriteString(data[i : i+j+3])
				i += j + 2
			} else {
				token.WriteByte(ch)
			}
		case '{', '}', ';':
			finish()
			if ch == '}' {
				if depth == blockDepth {
					blockDepth = 0
				}
				if depth == httpDepth {
					httpDepth = 0
				}
				depth--
				if len(args) != 0 || depth < 0 {
					return nil, invalid
				}
				continue
			}
			if len(args) == 0 {
				return nil, invalid
			}
			if ch == '{' {
				depth++
				if depth > 64 {
					return nil, invalid
				}
				if f != nil && blockDepth == 0 && !ignored[depth-1] && (args[0] == "server" || args[0] == "upstream") {
					count++
					if count > 4096 {
						return nil, invalid
					}
					blockDepth = depth
					f.blocks = append(f.blocks, siteDirectives{lines: [][]string{args}})
				}
				if depth == 1 && args[0] == "http" {
					httpDepth = depth
				}
				// Tables such as map and geo contain data entries that can
				// look like directives. Stream and mail have different logs.
				switch args[0] {
				case "http", "server", "location", "if", "limit_except":
					ignored[depth] = ignored[depth-1]
				default:
					ignored[depth] = true
				}
			} else {
				if f != nil && blockDepth != 0 && len(args) > 1 && (!ignored[depth] || blockDepth == depth) {
					count++
					if count > 4096 {
						return nil, invalid
					}
					block := &f.blocks[len(f.blocks)-1]
					block.lines = append(block.lines, args)
					if depth == blockDepth {
						block.direct = append(block.direct, args)
					}
				}
				if ignored[depth] {
					args = nil
					continue
				}
				if f != nil && blockDepth == 0 && len(args) > 1 {
					switch args[0] {
					case "include", "server_name", "root", "alias", "access_log", "error_log", "fastcgi_pass", "proxy_pass", "uwsgi_pass", "grpc_pass":
						if len(f.standalone) >= 1024 {
							return nil, invalid
						}
						f.standalone = append(f.standalone, args)
					}
					if args[0] == "include" || args[0] == "access_log" || args[0] == "error_log" {
						switch {
						case depth == 0:
							f.top = append(f.top, args)
						case depth == httpDepth:
							f.http = append(f.http, args)
						}
					}
				}
				switch args[0] {
				case "log_format", "access_log", "error_log", "include":
					if len(args) < 2 {
						return nil, invalid
					}
					out = append(out, args)
				}
			}
			args = nil
		default:
			started = true
			token.WriteByte(ch)
		}
	}
	if depth != 0 || quote != 0 || started || len(args) != 0 || len(out) > 1024 {
		return nil, invalid
	}
	return out, nil
}

// RuntimePath recognizes single output destinations only. A line with a
// second directive, script, variable, or ambiguous quoting stays reviewable.
func RuntimePath(line string) bool {
	body, tail, ok := strings.Cut(line, ";")
	tail = strings.TrimSpace(tail)
	if !ok || (tail != "" && !strings.HasPrefix(tail, "#")) || strings.ContainsAny(body, "\n\r\x00{}#$\\\"'") {
		return false
	}
	parts := strings.Fields(body)
	if len(parts) < 2 || !literalPath(parts[1]) {
		return false
	}
	switch parts[0] {
	case "pid":
		return len(parts) == 2
	case "access_log", "error_log":
		return len(parts) == 2 || len(parts) == 3 && formatName.MatchString(parts[2])
	case "client_body_temp_path", "proxy_temp_path", "fastcgi_temp_path", "uwsgi_temp_path", "scgi_temp_path":
		if len(parts) > 5 {
			return false
		}
		for _, level := range parts[2:] {
			if len(level) != 1 || level[0] < '1' || level[0] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

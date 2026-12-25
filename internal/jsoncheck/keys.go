// Package jsoncheck rejects ambiguous keys in policy inputs before decoding.
package jsoncheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

func Check(data []byte) error { return check(data, false) }

// MongoLockModes permits distinct lowercase and uppercase lock modes only
// in attr.locks.<resource>.acquireCount. No other namespace is relaxed.
// Use exclusively for diagnostic readers that discard the lock counters.
func MongoLockModes(data []byte) error { return check(data, true) }

func check(data []byte, mongo bool) error {
	invalid := errors.New("invalid JSON, excessive nesting or repeated object key")
	if !utf8.Valid(data) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func(int, bool) bool
	value = func(depth int, locks bool) bool {
		if depth > 32 {
			return false
		}
		t, e := d.Token()
		if e != nil {
			return false
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return true
		}
		if delim != '{' && delim != '[' {
			return false
		}
		seen := map[string]bool{}
		for d.More() {
			next := false
			if delim == '{' {
				k, err := d.Token()
				s, ok := k.(string)
				if locks {
					switch depth {
					case 0:
						next = s == "attr"
					case 1:
						next = s == "locks"
					case 2:
						next = true
					case 3:
						next = s == "acquireCount"
					}
				}
				if !(locks && depth == 4 && (s == "r" || s == "w")) {
					s = strings.ToUpper(s)
				}
				if err != nil || !ok || seen[s] {
					return false
				}
				seen[s] = true
			}
			if !value(depth+1, next) {
				return false
			}
		}
		_, e = d.Token()
		return e == nil
	}
	if !value(0, mongo) {
		return invalid
	}
	if _, e := d.Token(); e != io.EOF {
		return invalid
	}
	return nil
}

package engine

import "strings"

// sanitizeJSONEscapes fixes the one malformation models reliably produce
// in JSON that carries Windows paths: single backslashes inside strings
// ("\DosDevices\..." - "\D" is not a valid JSON escape). Inside strings, a
// backslash not followed by a valid escape character gets doubled. Valid
// escapes (including \uXXXX) pass through untouched. Deterministic
// parsing repair - no content is added, removed, or interpreted.
func sanitizeJSONEscapes(s string) string {
	const valid = `\"\/bfnrt`
	var b strings.Builder
	inString := false
	for j := 0; j < len(s); j++ {
		c := s[j]
		b.WriteByte(c)
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '\\' && j+1 < len(s) {
			next := s[j+1]
			if strings.IndexByte(valid, next) >= 0 {
				// \u needs four hex digits to be a real escape
				if next == 'u' && j+5 < len(s) && !isHex4(s[j+2:j+6]) {
					b.WriteByte('\\')
					continue // doubled; the run continues after
				}
				b.WriteByte(next)
				j++
				continue
			}
			// Invalid escape: double the backslash, keep the next char for
			// the next loop iteration.
			b.WriteByte('\\')
			continue
		}
		if c == '"' {
			inString = false
		}
	}
	return b.String()
}

func isHex4(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// scanJSON finds the index of the '}' that closes the JSON object whose
// '{' is at s[start]. It is STRING-AWARE: braces and quotes inside JSON
// strings do not count toward the balance - a plan's scripts carry
// PowerShell blocks and C# bodies full of '{' and '}', and a naive
// counter breaks on the first one. Returns -1 when the object never
// closes (a truncated reply).
func scanJSON(s string, start int) int {
	depth := 0
	inString := false
	escaped := false
	for j := start; j < len(s); j++ {
		c := s[j]
		if escaped {
			escaped = false
			continue
		}
		if inString {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

// unbalancedJSONAt reports whether the text starts a JSON object that
// never closes - the signature of a reply truncated at an output cap.
func unbalancedJSONAt(text string) bool {
	i := strings.Index(text, "{")
	return i >= 0 && scanJSON(text, i) < 0
}

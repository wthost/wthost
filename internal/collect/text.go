package collect

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// EscapeInvalidUTF8 returns s with every byte that is not part of a valid
// UTF-8 sequence written as \xNN, and reports whether there were any.
//
// Encoding invalid UTF-8 as JSON would silently turn each such byte into
// U+FFFD, so two different values could look the same in a snapshot and a
// diff would miss the change. Escaped text cannot be told apart from text
// that really contains "\xNN", which is rare enough in host files to accept.
func EscapeInvalidUTF8(s string) (string, bool) {
	if utf8.ValidString(s) {
		return s, false
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String(), true
}

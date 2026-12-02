package collect

import "testing"

func TestEscapeInvalidUTF8(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		escaped bool
	}{
		{"ascii", "john", "john", false},
		{"valid multibyte", "Jürgen Ölçer", "Jürgen Ölçer", false},
		{"valid replacement character", "a�b", "a�b", false},
		{"latin-1 byte", "J\xfcrgen", `J\xfcrgen`, true},
		{"truncated sequence", "a\xc3", `a\xc3`, true},
		{"mixed", "ü\xff\xfeü", `ü\xff\xfeü`, true},
		{"empty", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, escaped := EscapeInvalidUTF8(tt.in)
			if got != tt.want || escaped != tt.escaped {
				t.Errorf("EscapeInvalidUTF8(%q) = %q, %v; want %q, %v", tt.in, got, escaped, tt.want, tt.escaped)
			}
		})
	}
}

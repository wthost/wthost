package sudo

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/wthost/wthost/internal/collect"
)

// parse parses the content of a sudoers file. path is the name used in
// warnings. Lines that cannot be parsed are reported and skipped.
func parse(path, content string, warn func(error)) Data {
	d := Data{Defaults: []Defaults{}, Rules: []Rule{}}
	for _, l := range splitLines(content) {
		lineErr := func(format string, args ...any) error {
			return fmt.Errorf("%s:%d: %s", path, l.number, fmt.Sprintf(format, args...))
		}
		text, escaped := collect.EscapeInvalidUTF8(l.text)
		if escaped {
			warn(lineErr(`invalid UTF-8 written as \xNN`))
		}
		text = strings.TrimSpace(text)

		// Include directives start with "#", so they are checked before
		// comments are removed.
		if fields := strings.Fields(text); len(fields) > 0 && slices.Contains(directives, fields[0]) {
			warn(lineErr("%s is not supported yet, line skipped", fields[0]))
			continue
		}
		text = strings.TrimSpace(stripComment(text))
		if text == "" {
			continue
		}

		switch first := strings.Fields(text)[0]; {
		case isDefaults(text):
			def, err := parseDefaults(text)
			if err != nil {
				warn(lineErr("invalid Defaults: %v", err))
				continue
			}
			def.Line = l.number
			d.Defaults = append(d.Defaults, def)
		case slices.Contains(aliasKinds, first):
			warn(lineErr("%s is not supported yet, line skipped", first))
		default:
			rules, err := parseRule(text)
			if err != nil {
				warn(lineErr("invalid rule: %v", err))
				continue
			}
			for i := range rules {
				rules[i].Line = l.number
			}
			d.Rules = append(d.Rules, rules...)
		}
	}
	return d
}

// directives are the keywords that include other files.
var directives = []string{"#include", "#includedir", "@include", "@includedir"}

// aliasKinds are the keywords that define aliases.
var aliasKinds = []string{"User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "Cmd_Alias"}

// logicalLine is a line of sudoers, with the lines that continue it
// joined. number is the line where it starts.
type logicalLine struct {
	number int
	text   string
}

// splitLines splits content into lines, joining those that continue on the
// next line.
func splitLines(content string) []logicalLine {
	var lines []logicalLine
	var current strings.Builder
	start, number, joining := 0, 0, false
	for line := range strings.Lines(content) {
		number++
		if !joining {
			start = number
			current.Reset()
		}
		text, more := continued(strings.TrimRight(line, "\r\n"))
		current.WriteString(text)
		joining = more
		if more {
			current.WriteByte(' ')
			continue
		}
		lines = append(lines, logicalLine{number: start, text: current.String()})
	}
	if joining {
		lines = append(lines, logicalLine{number: start, text: current.String()})
	}
	return lines
}

// continued reports whether a line continues on the next one, which it
// does when it ends with a backslash, maybe followed by blanks, that is not
// itself escaped. A comment always ends with its line. text is the line
// without the backslash.
func continued(line string) (text string, more bool) {
	if stripComment(line) != line {
		return line, false
	}
	text = strings.TrimRight(line, " \t")
	if backslashes := len(text) - len(strings.TrimRight(text, `\`)); backslashes%2 == 0 {
		return line, false
	}
	return text[:len(text)-1], true
}

// stripComment removes a comment from a line. "#" followed by a digit is a
// user or group ID, as in "#1000" or "%#27", not a comment.
func stripComment(s string) string {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case c == '#' && !quoted:
			if i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
				continue
			}
			return s[:i]
		}
	}
	return s
}

// defaultsScopes maps the character after "Defaults" to its scope.
var defaultsScopes = map[byte]DefaultsScope{
	':': ScopeUser,
	'@': ScopeHost,
	'>': ScopeRunAs,
	'!': ScopeCommand,
}

// isDefaults reports whether a line is a Defaults line.
func isDefaults(s string) bool {
	rest, ok := strings.CutPrefix(s, "Defaults")
	if !ok {
		return false
	}
	if rest == "" || rest[0] == ' ' || rest[0] == '\t' {
		return true
	}
	_, ok = defaultsScopes[rest[0]]
	return ok
}

// parseDefaults parses a Defaults line, such as
// `Defaults:john,%admin !authenticate, env_keep += "HOME"`.
func parseDefaults(s string) (Defaults, error) {
	rest := strings.TrimPrefix(s, "Defaults")
	d := Defaults{Scope: ScopeGlobal}
	if rest != "" {
		if scope, ok := defaultsScopes[rest[0]]; ok {
			d.Scope = scope
			var targets string
			targets, rest = cutList(rest[1:])
			d.Targets = splitItems(targets)
			if len(d.Targets) == 0 {
				return Defaults{}, fmt.Errorf("nothing after %q", s[:len("Defaults")+1])
			}
		}
	}
	for _, item := range splitItems(rest) {
		d.Settings = append(d.Settings, parseSetting(item))
	}
	if len(d.Settings) == 0 {
		return Defaults{}, errors.New("no settings")
	}
	return d, nil
}

// cutList cuts a list such as "john, %admin" from the start of s. The list
// ends at a space that has no comma before or after it.
func cutList(s string) (list, rest string) {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && (c == ' ' || c == '\t'):
			before := strings.TrimRight(s[:i], " \t")
			after := strings.TrimLeft(s[i:], " \t")
			if strings.HasSuffix(before, ",") || strings.HasPrefix(after, ",") {
				continue
			}
			return s[:i], after
		}
	}
	return s, ""
}

// splitItems splits s at the commas that are not quoted or escaped. Items
// are trimmed, and empty ones are dropped.
func splitItems(s string) []string {
	var items []string
	add := func(item string) {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	quoted, start := false, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				add(s[start:i])
				start = i + 1
			}
		}
	}
	add(s[start:])
	return items
}

// parseSetting parses a setting such as "!authenticate" or
// `env_keep += "HOME"`. Quotes around a value are removed.
func parseSetting(item string) Setting {
	var s Setting
	for strings.HasPrefix(item, "!") {
		s.Negated = !s.Negated
		item = strings.TrimSpace(item[1:])
	}
	name, value, ok := strings.Cut(item, "=")
	if !ok {
		s.Name = item
		return s
	}
	s.Op = "="
	if n := len(name); n > 0 && (name[n-1] == '+' || name[n-1] == '-') {
		s.Op = name[n-1:] + "="
		name = name[:n-1]
	}
	s.Name = strings.TrimSpace(name)
	s.Value = unquote(strings.TrimSpace(value))
	return s
}

// unquote removes the double quotes around s, if it has them.
func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

type tokenKind int

const (
	tokWord tokenKind = iota
	tokComma
	tokEqual
	tokColon
	tokOpen
	tokClose
)

// punctuation maps the characters that are tokens of their own.
var punctuation = map[byte]tokenKind{
	',': tokComma,
	'=': tokEqual,
	':': tokColon,
	'(': tokOpen,
	')': tokClose,
}

type token struct {
	kind tokenKind
	text string
}

// tokenize splits a user specification into words and punctuation. A
// backslash before a special character makes it part of a word; before
// other characters, such as in a regular expression, it is kept.
func tokenize(s string) ([]token, error) {
	var tokens []token
	var word strings.Builder
	inWord, quoted := false, false
	flush := func() {
		if inWord {
			tokens = append(tokens, token{kind: tokWord, text: word.String()})
			word.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		_, isPunct := punctuation[c]
		switch {
		case quoted && c == '\\' && i+1 < len(s):
			i++
			if s[i] != '"' && s[i] != '\\' {
				word.WriteByte('\\')
			}
			word.WriteByte(s[i])
		case quoted:
			word.WriteByte(c)
			quoted = c != '"'
		case c == '\\' && i+1 < len(s):
			i++
			if !strings.ContainsRune(",:=()\\\" \t#", rune(s[i])) {
				word.WriteByte('\\')
			}
			word.WriteByte(s[i])
			inWord = true
		case c == '"':
			word.WriteByte(c)
			inWord, quoted = true, true
		case c == ' ' || c == '\t':
			flush()
		case c == ':' && inWord && strings.HasSuffix(word.String(), "%"):
			// "%:" starts the name of a non-Unix group.
			word.WriteByte(c)
		case isPunct:
			flush()
			tokens = append(tokens, token{kind: punctuation[c]})
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	if quoted {
		return nil, errors.New("missing closing quote")
	}
	flush()
	return tokens, nil
}

// parser reads the tokens of a user specification.
type parser struct {
	tokens []token
	pos    int
}

// kindAt returns the kind of the token at offset from the current one, and
// false if there is none.
func (p *parser) kindAt(offset int) (tokenKind, bool) {
	if p.pos+offset >= len(p.tokens) {
		return 0, false
	}
	return p.tokens[p.pos+offset].kind, true
}

// accept consumes the next token if it is of the given kind.
func (p *parser) accept(kind tokenKind) bool {
	if k, ok := p.kindAt(0); ok && k == kind {
		p.pos++
		return true
	}
	return false
}

// word consumes the next token if it is a word, and returns its text.
func (p *parser) word() (string, bool) {
	if k, ok := p.kindAt(0); ok && k == tokWord {
		p.pos++
		return p.tokens[p.pos-1].text, true
	}
	return "", false
}

// list reads a comma-separated list of words. A "!" written apart from
// the item it negates is joined to it, and quotes around an item are
// removed.
func (p *parser) list(what string) ([]string, error) {
	var items []string
	for {
		item, ok := p.word()
		for ok && strings.Trim(item, "!") == "" {
			var next string
			next, ok = p.word()
			item += next
		}
		if !ok {
			return nil, fmt.Errorf("expected %s", what)
		}
		// A name with spaces may be quoted, as in `"%domain admins"`.
		bangs := len(item) - len(strings.TrimLeft(item, "!"))
		items = append(items, item[:bangs]+unquote(item[bangs:]))
		if !p.accept(tokComma) {
			return items, nil
		}
	}
}

// parseRule parses a user specification such as
// "%sudo ALL=(ALL:ALL) NOPASSWD: /usr/bin/apt, /usr/bin/systemctl".
func parseRule(s string) ([]Rule, error) {
	tokens, err := tokenize(s)
	if err != nil {
		return nil, err
	}
	p := &parser{tokens: tokens}
	users, err := p.list("user list")
	if err != nil {
		return nil, err
	}
	var rules []Rule
	for {
		hosts, err := p.list("host list")
		if err != nil {
			return nil, err
		}
		if !p.accept(tokEqual) {
			return nil, errors.New(`expected "=" after the host list`)
		}
		commands, err := p.commands()
		if err != nil {
			return nil, err
		}
		rules = append(rules, Rule{Users: users, Hosts: hosts, Commands: commands})
		if p.pos == len(p.tokens) {
			return rules, nil
		}
		if !p.accept(tokColon) {
			return nil, errors.New("unexpected text after a command")
		}
	}
}

// tagPairs are the tags of a command, each with the tag that undoes it.
var tagPairs = [][2]string{
	{"PASSWD", "NOPASSWD"},
	{"EXEC", "NOEXEC"},
	{"SETENV", "NOSETENV"},
	{"LOG_INPUT", "NOLOG_INPUT"},
	{"LOG_OUTPUT", "NOLOG_OUTPUT"},
	{"MAIL", "NOMAIL"},
	{"FOLLOW", "NOFOLLOW"},
	{"INTERCEPT", "NOINTERCEPT"},
}

// tagPair returns the index of the pair that tag belongs to, or -1.
func tagPair(tag string) int {
	return slices.IndexFunc(tagPairs, func(pair [2]string) bool {
		return pair[0] == tag || pair[1] == tag
	})
}

// commandOptions are the settings that may be given before a command.
var commandOptions = []string{
	"CWD", "CHROOT", "ROLE", "TYPE", "TIMEOUT", "NOTBEFORE", "NOTAFTER", "APPARMOR_PROFILE",
}

// digestKinds are the checksums that a command may be required to match.
var digestKinds = []string{"sha224", "sha256", "sha384", "sha512"}

// commands reads the commands of a rule up to the end or to the ":" that
// starts another host list. The run-as list and the tags of a command
// apply to the commands after it, until they are changed.
func (p *parser) commands() ([]Command, error) {
	var commands []Command
	var runAs *RunAs
	tags := make([]string, len(tagPairs))
	for {
		var c Command
		if p.accept(tokOpen) {
			r, err := p.runAs()
			if err != nil {
				return nil, err
			}
			runAs = r
		}
		if err := p.prefixes(&c, tags); err != nil {
			return nil, err
		}

		first, ok := p.word()
		for ok && strings.HasPrefix(first, "!") {
			c.Negated = !c.Negated
			first = first[1:]
			if first == "" {
				first, ok = p.word()
			}
		}
		if !ok {
			return nil, errors.New("expected a command")
		}
		words := []string{first}
		for arg, ok := p.word(); ok; arg, ok = p.word() {
			words = append(words, arg)
		}
		c.Command = strings.Join(words, " ")
		c.RunAs = runAs
		for _, tag := range tags {
			if tag != "" {
				c.Tags = append(c.Tags, tag)
			}
		}
		commands = append(commands, c)
		if !p.accept(tokComma) {
			return commands, nil
		}
	}
}

// runAs reads a run-as list after "(", such as "root:wheel)", "ALL)" or
// ":wheel)".
func (p *parser) runAs() (*RunAs, error) {
	r := &RunAs{}
	var err error
	if k, ok := p.kindAt(0); ok && k == tokWord {
		if r.Users, err = p.list("run-as user list"); err != nil {
			return nil, err
		}
	}
	if p.accept(tokColon) {
		if k, ok := p.kindAt(0); ok && k == tokWord {
			if r.Groups, err = p.list("run-as group list"); err != nil {
				return nil, err
			}
		}
	}
	if !p.accept(tokClose) {
		return nil, errors.New(`expected ")" after the run-as list`)
	}
	return r, nil
}

// prefixes reads the options, tags and digest that may come before a
// command, in that order. tags is updated in place.
func (p *parser) prefixes(c *Command, tags []string) error {
	for {
		if k, ok := p.kindAt(0); !ok || k != tokWord {
			return nil
		}
		word := p.tokens[p.pos].text
		next, _ := p.kindAt(1)
		switch {
		case next == tokEqual && slices.Contains(commandOptions, word):
			p.pos += 2
			value, ok := p.word()
			if !ok {
				return fmt.Errorf("expected a value for %s", word)
			}
			c.Options = append(c.Options, word+"="+value)
		case next == tokColon && tagPair(word) >= 0:
			p.pos += 2
			tags[tagPair(word)] = word
		case next == tokColon && slices.Contains(digestKinds, word):
			p.pos += 2
			value, ok := p.word()
			if !ok {
				return fmt.Errorf("expected a %s checksum", word)
			}
			// A base64 checksum may end with "=" as padding.
			for p.accept(tokEqual) {
				value += "="
			}
			c.Digest = word + ":" + value
		default:
			return nil
		}
	}
}

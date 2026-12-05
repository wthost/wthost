package sudo

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/wthost/wthost/internal/collect/users"
)

// account is what matching needs to know about a user.
type account struct {
	name  string
	local bool
	uid   uint32
	gid   uint32
	// gids are the IDs of the primary and supplementary groups.
	gids map[uint32]bool
}

// resolver matches the items of sudoers lists against accounts.
type resolver struct {
	path string
	// groups maps a group name to its ID. The first group of a name wins.
	groups map[string]uint32
	// noGroups is true when /etc/group could not be read, so that group
	// names are unknown.
	noGroups bool
	warn     func(error)
	warned   map[string]bool
}

// warnOnce reports a problem with a line once, however many accounts are
// matched against it.
func (r *resolver) warnOnce(line int, format string, args ...any) {
	msg := fmt.Sprintf("%s:%d: %s", r.path, line, fmt.Sprintf(format, args...))
	if !r.warned[msg] {
		r.warned[msg] = true
		r.warn(fmt.Errorf("%s", msg))
	}
}

// resolve returns the rules of d that apply to each user, in the order of
// the rules and then of /etc/passwd. Users named in a rule but missing
// from /etc/passwd, such as LDAP users, come after the local users.
func resolve(path string, d Data, u users.Data, warn func(error)) []Access {
	r := &resolver{path: path, groups: map[string]uint32{}, noGroups: u.Groups == nil,
		warn: warn, warned: map[string]bool{}}
	if r.noGroups {
		warn(errors.New("group names not resolved: /etc/group could not be read"))
	}
	for _, g := range u.Groups {
		if _, ok := r.groups[g.Name]; !ok {
			r.groups[g.Name] = g.GID
		}
	}

	accounts := make([]account, 0, len(u.Users))
	for _, user := range u.Users {
		a := account{name: user.Name, local: true, uid: user.UID, gid: user.GID,
			gids: map[uint32]bool{user.GID: true}}
		for _, g := range u.Groups {
			if slices.Contains(g.Members, user.Name) {
				a.gids[g.GID] = true
			}
		}
		accounts = append(accounts, a)
	}
	root := account{name: "root", local: true, gids: map[uint32]bool{0: true}}
	if i := slices.IndexFunc(accounts, func(a account) bool { return a.name == "root" }); i >= 0 {
		root = accounts[i]
	}

	for _, def := range d.Defaults {
		if def.Scope != ScopeGlobal && def.Scope != ScopeUser && slices.ContainsFunc(def.Settings, isAuthenticate) {
			r.warnOnce(def.Line, "authenticate in a %s Defaults is not evaluated", def.Scope)
		}
	}

	effective := []Access{}
	for _, rule := range d.Rules {
		asRoot, allCommands := false, false
		for _, c := range rule.Commands {
			if isAlias(c.Command) {
				r.warnOnce(rule.Line, "Cmnd_Alias %s is not supported yet", c.Command)
			}
			if c.Negated || !r.runsAsRoot(c.RunAs, root, rule.Line) {
				continue
			}
			asRoot = true
			allCommands = allCommands || c.Command == "ALL"
		}
		var hosts []string
		if !slices.Equal(rule.Hosts, []string{"ALL"}) {
			hosts = rule.Hosts
		}

		for _, a := range slices.Concat(accounts, r.otherUsers(rule, accounts)) {
			matched, via, group := r.matchList(rule.Users, a, rule.Line)
			if !matched {
				continue
			}
			authenticate := r.authenticate(d.Defaults, a)
			noPasswd := slices.ContainsFunc(rule.Commands, func(c Command) bool {
				return !c.Negated && (slices.Contains(c.Tags, "NOPASSWD") ||
					!authenticate && !slices.Contains(c.Tags, "PASSWD"))
			})
			effective = append(effective, Access{
				User:        a.name,
				Line:        rule.Line,
				Via:         via,
				Group:       group,
				Hosts:       hosts,
				AsRoot:      asRoot,
				AllCommands: allCommands,
				NoPasswd:    noPasswd,
			})
		}
	}
	return effective
}

// otherUsers returns the users that a rule names but that are not in
// /etc/passwd.
func (r *resolver) otherUsers(rule Rule, accounts []account) []account {
	var others []account
	for _, item := range rule.Users {
		if item == "" || strings.IndexAny(item, "!%#+") == 0 || item == "ALL" || isAlias(item) {
			continue
		}
		named := func(a account) bool { return a.name == item }
		if slices.ContainsFunc(accounts, named) || slices.ContainsFunc(others, named) {
			continue
		}
		r.warnOnce(rule.Line, `user "%s" is not in /etc/passwd`, item)
		others = append(others, account{name: item, gids: map[uint32]bool{}})
	}
	return others
}

// matchList matches an account against a list of users. As in sudo, the
// last item that matches decides, so "ALL, !john" matches everyone but
// john. via and group tell how the deciding item matched.
func (r *resolver) matchList(list []string, a account, line int) (matched bool, via Via, group string) {
	for _, raw := range list {
		item := strings.TrimLeft(raw, "!")
		negated := (len(raw)-len(item))%2 == 1
		if v, g, ok := r.matchItem(item, a, line); ok {
			matched, via, group = !negated, v, g
		}
	}
	return matched, via, group
}

// matchItem matches an account against one item of a user list.
func (r *resolver) matchItem(item string, a account, line int) (Via, string, bool) {
	switch {
	case item == "ALL":
		return ViaAll, "", true
	case strings.HasPrefix(item, "%:"):
		r.warnOnce(line, "non-Unix group %s is not resolved", item)
	case strings.HasPrefix(item, "%#"):
		gid, err := strconv.ParseUint(item[2:], 10, 32)
		if err != nil {
			r.warnOnce(line, "invalid group ID %s", item)
			return "", "", false
		}
		return r.matchGroup(a, uint32(gid), item[1:])
	case strings.HasPrefix(item, "%"):
		gid, ok := r.groups[item[1:]]
		if !ok && r.noGroups {
			return "", "", false
		}
		if !ok {
			r.warnOnce(line, "group %s is not in /etc/group", item[1:])
			return "", "", false
		}
		return r.matchGroup(a, gid, item[1:])
	case strings.HasPrefix(item, "+"):
		r.warnOnce(line, "netgroup %s is not resolved", item)
	case strings.HasPrefix(item, "#"):
		uid, err := strconv.ParseUint(item[1:], 10, 32)
		if err != nil {
			r.warnOnce(line, "invalid user ID %s", item)
			return "", "", false
		}
		return ViaUID, "", a.local && a.uid == uint32(uid)
	case isAlias(item):
		r.warnOnce(line, "alias %s is not supported yet", item)
	default:
		return ViaUser, "", item == a.name
	}
	return "", "", false
}

// matchGroup reports whether an account is in the group with the given ID.
func (r *resolver) matchGroup(a account, gid uint32, name string) (Via, string, bool) {
	switch {
	case !a.gids[gid]:
		return "", "", false
	case a.gid == gid:
		return ViaPrimaryGroup, name, true
	default:
		return ViaGroup, name, true
	}
}

// runsAsRoot reports whether a command with the given run-as list may be
// run as root. Without a list, or with "()", sudo runs commands as root.
// With only groups, as in "(:wheel)", it runs them as the invoking user.
func (r *resolver) runsAsRoot(runAs *RunAs, root account, line int) bool {
	if runAs == nil || len(runAs.Users) == 0 && len(runAs.Groups) == 0 {
		return true
	}
	matched, _, _ := r.matchList(runAs.Users, root, line)
	return matched
}

// authenticate reports whether sudo asks an account for its password,
// from the global Defaults and then those for users, in file order.
func (r *resolver) authenticate(defaults []Defaults, a account) bool {
	authenticate := true
	for _, scope := range []DefaultsScope{ScopeGlobal, ScopeUser} {
		for _, d := range defaults {
			if d.Scope != scope {
				continue
			}
			if scope == ScopeUser {
				if matched, _, _ := r.matchList(d.Targets, a, d.Line); !matched {
					continue
				}
			}
			for _, s := range d.Settings {
				if isAuthenticate(s) {
					authenticate = !s.Negated
				}
			}
		}
	}
	return authenticate
}

func isAuthenticate(s Setting) bool {
	return s.Name == "authenticate" && s.Op == ""
}

// aliasName matches the name of an alias: upper case letters, digits and
// underscores, starting with a letter.
var aliasName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// isAlias reports whether a list item is the name of an alias. ALL is a
// keyword, not an alias.
func isAlias(item string) bool {
	return item != "ALL" && aliasName.MatchString(item)
}

package users

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wthost/wthost/internal/collect"
)

// The range of regular user IDs that useradd uses when /etc/login.defs does
// not set one.
const (
	defaultUIDMin = 1000
	defaultUIDMax = 60000
)

// Data is the content of the users section. Accounts and groups are listed in
// the order of their files.
type Data struct {
	// UIDMin and UIDMax are the range of IDs that useradd gives to regular
	// users, from /etc/login.defs. They are kept so that a snapshot can be
	// judged without access to the host.
	UIDMin uint32 `json:"uid_min"`
	UIDMax uint32 `json:"uid_max"`
	Users  []User `json:"users"`
	// Groups is null if /etc/group could not be read, and an empty list if
	// it holds no valid groups.
	Groups []Group `json:"groups"`
}

// User is a local account from /etc/passwd. Accounts from other sources,
// such as LDAP, are not included.
type User struct {
	Name string `json:"name"`
	UID  uint32 `json:"uid"`
	// GID is the ID of the primary group.
	GID   uint32 `json:"gid"`
	Gecos string `json:"gecos,omitempty"`
	Home  string `json:"home"`
	// Shell is empty when the account uses the default shell, /bin/sh.
	Shell string `json:"shell,omitempty"`
	// System is true when UID is outside UIDMin..UIDMax.
	System bool `json:"system"`
	// LoginShell is false when the shell is nologin or false, which refuse
	// interactive logins.
	LoginShell bool `json:"login_shell"`
	// Password is left out when it is kept in /etc/shadow and that could not
	// be read.
	Password *Password `json:"password,omitempty"`
	// AccountExpires is the date, in YYYY-MM-DD form, from which the account
	// can no longer be used.
	AccountExpires string `json:"account_expires,omitempty"`
}

// PasswordState tells whether an account can log in with a password. The
// password hash itself is never stored.
type PasswordState string

const (
	// PasswordSet means the account has a usable password.
	PasswordSet PasswordState = "set"
	// PasswordLocked means no password is accepted, because the field starts
	// with "!" or "*". Other methods, such as SSH keys, may still work.
	PasswordLocked PasswordState = "locked"
	// PasswordEmpty means the account has no password: where PAM allows it,
	// anyone can log in without one.
	PasswordEmpty PasswordState = "empty"
)

// Password describes the password of an account.
type Password struct {
	State PasswordState `json:"state"`
	// LastChanged is the date of the last change, in YYYY-MM-DD form. It is
	// empty when password aging is disabled.
	LastChanged string `json:"last_changed,omitempty"`
	// MustChange is true when the password has to be changed at the next
	// login.
	MustChange bool `json:"must_change,omitempty"`
}

// Group is a local group from /etc/group.
type Group struct {
	Name string `json:"name"`
	GID  uint32 `json:"gid"`
	// Members lists the users that have this group as a supplementary group.
	// Users whose primary group it is are not listed.
	Members []string `json:"members"`
}

// Collector collects the users section.
type Collector struct {
	fsys fs.FS
	// euid is the effective user ID, which decides whether a permission
	// error comes with a hint to run as root.
	euid int
}

// New returns a collector that reads from fsys, the root directory of the
// host.
func New(fsys fs.FS) *Collector {
	return &Collector{fsys: fsys, euid: os.Geteuid()}
}

// Name returns the name of the section.
func (c *Collector) Name() string { return "users" }

// Collect returns the section, with its data as Data. It only fails if
// /etc/passwd cannot be read.
func (c *Collector) Collect(context.Context) (collect.Result, error) {
	var warnings []string
	warn := func(err error) {
		warnings = append(warnings, err.Error())
	}

	d := Data{UIDMin: defaultUIDMin, UIDMax: defaultUIDMax}
	c.readLoginDefs(&d, warn)

	users, err := c.readUsers(d.UIDMin, d.UIDMax, warn)
	if err != nil {
		return collect.Result{Warnings: warnings}, err
	}
	d.Users = users

	shadow, err := c.readShadow(warn)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) && c.euid != 0 {
			err = fmt.Errorf("%w (run as root to collect password states)", err)
		}
		warn(err)
	} else {
		applyShadow(d.Users, shadow, warn)
	}

	d.Groups, err = c.readGroups(warn)
	if err != nil {
		warn(err)
	}
	return collect.Result{Data: d, Warnings: warnings}, nil
}

// readLoginDefs sets the range of regular user IDs, if /etc/login.defs sets
// it. A missing file is not an error, since useradd then uses the defaults.
func (c *Collector) readLoginDefs(d *Data, warn func(error)) {
	name := "etc/login.defs"
	content, err := fs.ReadFile(c.fsys, name)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		warn(collect.PathError(name, err))
		return
	}
	number := 0
	for line := range strings.Lines(string(content)) {
		number++
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		var target *uint32
		switch fields[0] {
		case "UID_MIN":
			target = &d.UIDMin
		case "UID_MAX":
			target = &d.UIDMax
		default:
			continue
		}
		id, err := parseLoginDefsNumber(fields[1])
		if err != nil {
			warn(fmt.Errorf("/%s:%d: invalid %s %q, using %d", name, number, fields[0], fields[1], *target))
			continue
		}
		*target = id
	}
	// useradd refuses to work with such a range, so it says nothing about
	// which accounts are system accounts.
	if d.UIDMin > d.UIDMax {
		warn(fmt.Errorf("/%s: UID_MIN %d is greater than UID_MAX %d, using %d..%d",
			name, d.UIDMin, d.UIDMax, defaultUIDMin, defaultUIDMax))
		d.UIDMin, d.UIDMax = defaultUIDMin, defaultUIDMax
	}
}

// parseLoginDefsNumber parses a number of /etc/login.defs the way useradd
// does: hexadecimal after "0x", octal after a leading "0", otherwise
// decimal. Go's own prefixes and "_" separators are not accepted.
func parseLoginDefsNumber(s string) (uint32, error) {
	digits, base := s, 10
	switch {
	case len(s) > 2 && (s[:2] == "0x" || s[:2] == "0X"):
		digits, base = s[2:], 16
	case len(s) > 1 && s[0] == '0':
		digits, base = s[1:], 8
	}
	n, err := strconv.ParseUint(digits, base, 32)
	return uint32(n), err
}

// record is one line of a colon-separated file such as /etc/passwd.
type record struct {
	number int
	fields []string
}

// readRecords returns the records of a colon-separated file. Blank lines and
// comments are skipped, and invalid UTF-8 is escaped. Entries that refer to
// NIS ("+" or "-") are reported and skipped, since they are not resolved.
func (c *Collector) readRecords(name string, warn func(error)) ([]record, error) {
	content, err := fs.ReadFile(c.fsys, name)
	if err != nil {
		return nil, collect.PathError(name, err)
	}
	var records []record
	number := 0
	for line := range strings.Lines(string(content)) {
		number++
		line = strings.TrimRight(line, "\r\n")
		if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if line[0] == '+' || line[0] == '-' {
			warn(fmt.Errorf("/%s:%d: NIS entry not resolved", name, number))
			continue
		}
		line, escaped := collect.EscapeInvalidUTF8(line)
		if escaped {
			warn(fmt.Errorf(`/%s:%d: invalid UTF-8 written as \xNN`, name, number))
		}
		records = append(records, record{number: number, fields: strings.Split(line, ":")})
	}
	return records, nil
}

// invalidLine reports a line that cannot be parsed. The line itself is not
// shown, since a line of /etc/shadow holds a password hash.
func invalidLine(name string, number int, reason string) error {
	return fmt.Errorf("/%s:%d: invalid line: %s", name, number, reason)
}

func (c *Collector) readUsers(uidMin, uidMax uint32, warn func(error)) ([]User, error) {
	name := "etc/passwd"
	records, err := c.readRecords(name, warn)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, len(records))
	seen := make(map[string]bool, len(records))
	for _, r := range records {
		f := r.fields
		if len(f) != 7 {
			warn(invalidLine(name, r.number, fmt.Sprintf("%d fields, want 7", len(f))))
			continue
		}
		if f[0] == "" {
			warn(invalidLine(name, r.number, "empty user name"))
			continue
		}
		uid, uidErr := parseID(f[2])
		gid, gidErr := parseID(f[3])
		if uidErr != nil || gidErr != nil {
			warn(invalidLine(name, r.number, "invalid UID or GID"))
			continue
		}
		if seen[f[0]] {
			warn(fmt.Errorf(`/%s:%d: duplicate user "%s"`, name, r.number, f[0]))
		}
		seen[f[0]] = true

		u := User{
			Name:       f[0],
			UID:        uid,
			GID:        gid,
			Gecos:      f[4],
			Home:       f[5],
			Shell:      f[6],
			System:     uid < uidMin || uid > uidMax,
			LoginShell: isLoginShell(f[6]),
		}
		// "x" means the password is in /etc/shadow. Anything else is the
		// password itself, and /etc/shadow is then not used for it.
		if f[1] != "x" {
			u.Password = &Password{State: passwordState(f[1])}
		}
		users = append(users, u)
	}
	return users, nil
}

// nonLoginShells are the programs used as shells by accounts that must not
// get an interactive session: they refuse the login, or run one command
// and exit.
var nonLoginShells = []string{"nologin", "false", "true", "sync", "halt", "shutdown"}

// isLoginShell reports whether shell allows interactive logins. An empty
// shell means /bin/sh.
func isLoginShell(shell string) bool {
	if shell == "" {
		return true
	}
	return !slices.Contains(nonLoginShells, path.Base(shell))
}

// passwordState classifies the password field of /etc/passwd or
// /etc/shadow.
func passwordState(field string) PasswordState {
	switch {
	case field == "":
		return PasswordEmpty
	case field[0] == '!' || field[0] == '*':
		return PasswordLocked
	default:
		return PasswordSet
	}
}

// shadowEntry is what is kept from a line of /etc/shadow.
type shadowEntry struct {
	number         int
	password       Password
	accountExpires string
}

// readShadow returns the entries of /etc/shadow by user name. When a name is
// listed twice, the first entry is used, as the C library does.
func (c *Collector) readShadow(warn func(error)) (map[string]shadowEntry, error) {
	name := "etc/shadow"
	records, err := c.readRecords(name, warn)
	if err != nil {
		return nil, err
	}
	entries := make(map[string]shadowEntry, len(records))
	for _, r := range records {
		f := r.fields
		if len(f) != 9 {
			warn(invalidLine(name, r.number, fmt.Sprintf("%d fields, want 9", len(f))))
			continue
		}
		if _, ok := entries[f[0]]; ok {
			warn(fmt.Errorf(`/%s:%d: duplicate user "%s", using the first entry`, name, r.number, f[0]))
			continue
		}

		// An invalid date only loses that date, since the state of the
		// password matters more.
		e := shadowEntry{number: r.number, password: Password{State: passwordState(f[1])}}
		if f[2] != "" {
			days, err := parseDay(f[2])
			switch {
			case err != nil:
				warn(fmt.Errorf("/%s:%d: invalid date of last change, left out", name, r.number))
			case days == 0:
				// This is how an administrator forces a new password.
				e.password.MustChange = true
			default:
				e.password.LastChanged = dayToDate(days)
			}
		}
		if f[7] != "" {
			days, err := parseDay(f[7])
			if err != nil {
				warn(fmt.Errorf("/%s:%d: invalid expiration date, left out", name, r.number))
			} else {
				if days == 0 {
					warn(fmt.Errorf("/%s:%d: expiration date 0 means no expiration to some programs "+
						"and 1970-01-01 to others; shown as 1970-01-01", name, r.number))
				}
				e.accountExpires = dayToDate(days)
			}
		}
		entries[f[0]] = e
	}
	return entries, nil
}

// applyShadow fills in the password details of users whose password is in
// /etc/shadow, and reports users that are missing from one of the files.
func applyShadow(users []User, shadow map[string]shadowEntry, warn func(error)) {
	used := make(map[string]bool, len(shadow))
	for i := range users {
		u := &users[i]
		e, ok := shadow[u.Name]
		used[u.Name] = true
		if u.Password != nil {
			continue
		}
		if !ok {
			warn(fmt.Errorf(`/etc/shadow: no entry for user "%s"`, u.Name))
			continue
		}
		password := e.password
		u.Password = &password
		u.AccountExpires = e.accountExpires
	}
	// Sorted by line, so that the warnings are the same in every snapshot.
	var unused []string
	for name := range shadow {
		if !used[name] {
			unused = append(unused, name)
		}
	}
	slices.SortFunc(unused, func(a, b string) int { return shadow[a].number - shadow[b].number })
	for _, name := range unused {
		warn(fmt.Errorf(`/etc/shadow:%d: user "%s" is not in /etc/passwd`, shadow[name].number, name))
	}
}

func (c *Collector) readGroups(warn func(error)) ([]Group, error) {
	name := "etc/group"
	records, err := c.readRecords(name, warn)
	if err != nil {
		return nil, err
	}
	groups := make([]Group, 0, len(records))
	seen := make(map[string]bool, len(records))
	for _, r := range records {
		f := r.fields
		if len(f) != 4 {
			warn(invalidLine(name, r.number, fmt.Sprintf("%d fields, want 4", len(f))))
			continue
		}
		gid, err := parseID(f[2])
		if f[0] == "" || err != nil {
			warn(invalidLine(name, r.number, "empty group name or invalid GID"))
			continue
		}
		if seen[f[0]] {
			warn(fmt.Errorf(`/%s:%d: duplicate group "%s"`, name, r.number, f[0]))
		}
		seen[f[0]] = true
		members := []string{}
		for member := range strings.SplitSeq(f[3], ",") {
			if member = strings.TrimSpace(member); member != "" {
				members = append(members, member)
			}
		}
		groups = append(groups, Group{Name: f[0], GID: gid, Members: members})
	}
	return groups, nil
}

// parseID parses a user or group ID, which is an unsigned 32-bit number.
func parseID(s string) (uint32, error) {
	id, err := strconv.ParseUint(s, 10, 32)
	return uint32(id), err
}

// parseDay parses a date of /etc/shadow, which is a number of days since
// 1970-01-01.
func parseDay(s string) (int64, error) {
	days, err := strconv.ParseInt(s, 10, 32)
	if err == nil && days < 0 {
		return 0, fmt.Errorf("negative day %d", days)
	}
	return days, err
}

// dayToDate converts a number of days since 1970-01-01 to a date in
// YYYY-MM-DD form.
func dayToDate(days int64) string {
	return time.Unix(days*24*60*60, 0).UTC().Format(time.DateOnly)
}

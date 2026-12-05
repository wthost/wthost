package sudo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/wthost/wthost/internal/collect"
	"github.com/wthost/wthost/internal/collect/users"
)

// Data is the content of the sudo section.
type Data struct {
	// Defaults lists the Defaults lines in file order.
	Defaults []Defaults `json:"defaults"`
	// Rules lists the user specifications in file order. A line with
	// several host lists, separated by ":", gives one rule for each.
	Rules []Rule `json:"rules"`
	// Effective lists who can use sudo, resolved from the rules, the
	// Defaults and the local accounts and groups. It is null if
	// /etc/passwd could not be read.
	Effective []Access `json:"effective"`
}

// DefaultsScope tells to what a Defaults line applies.
type DefaultsScope string

// The scopes of Defaults, from the character that follows "Defaults".
const (
	ScopeGlobal  DefaultsScope = "global"
	ScopeUser    DefaultsScope = "user"    // Defaults:
	ScopeHost    DefaultsScope = "host"    // Defaults@
	ScopeRunAs   DefaultsScope = "runas"   // Defaults>
	ScopeCommand DefaultsScope = "command" // Defaults!
)

// Defaults is a Defaults line, as written.
type Defaults struct {
	Line  int           `json:"line"`
	Scope DefaultsScope `json:"scope"`
	// Targets lists the users, hosts, run-as users or commands that the
	// line applies to. It is empty for the global scope.
	Targets  []string  `json:"targets,omitempty"`
	Settings []Setting `json:"settings"`
}

// Setting is one setting of a Defaults line.
type Setting struct {
	Name string `json:"name"`
	// Negated is true for "!name", which turns a flag off.
	Negated bool `json:"negated,omitempty"`
	// Op is "=", "+=" or "-=". It is empty for a flag.
	Op    string `json:"op,omitempty"`
	Value string `json:"value,omitempty"`
}

// Rule is a user specification: the users that may run the commands on
// the hosts. Items of the lists are kept as written, with a leading "!"
// for a negated item.
type Rule struct {
	Line     int       `json:"line"`
	Users    []string  `json:"users"`
	Hosts    []string  `json:"hosts"`
	Commands []Command `json:"commands"`
}

// Command is one command of a rule, with the run-as list and tags that
// apply to it.
type Command struct {
	// RunAs is nil when the rule gives none, which means root.
	RunAs *RunAs `json:"runas,omitempty"`
	// Tags are the tags in effect for the command, such as NOPASSWD,
	// including those carried over from earlier commands of the rule.
	Tags []string `json:"tags,omitempty"`
	// Options are settings such as CWD=/tmp, as written before the
	// command.
	Options []string `json:"options,omitempty"`
	// Digest is the checksum that the command must match, such as
	// "sha256:...".
	Digest string `json:"digest,omitempty"`
	// Negated is true for "!command", which takes the command away.
	Negated bool   `json:"negated,omitempty"`
	Command string `json:"command"`
}

// RunAs is the list of users and groups that commands may be run as.
type RunAs struct {
	Users  []string `json:"users,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// Via tells how a user matched the user list of a rule.
type Via string

// The ways a user can match a rule.
const (
	ViaAll          Via = "all"           // ALL
	ViaUser         Via = "user"          // name
	ViaUID          Via = "uid"           // #uid
	ViaGroup        Via = "group"         // %group or %#gid, as a member
	ViaPrimaryGroup Via = "primary_group" // %group or %#gid, as primary group
)

// Access is a rule that applies to a user.
type Access struct {
	User string `json:"user"`
	// Line is the line of the rule.
	Line int `json:"line"`
	Via  Via `json:"via"`
	// Group is the group through which the user matched.
	Group string `json:"group,omitempty"`
	// Hosts is set when the rule is not for all hosts. It is not compared
	// with the name of this host.
	Hosts []string `json:"hosts,omitempty"`
	// AsRoot is true when at least one command may be run as root.
	AsRoot bool `json:"as_root"`
	// AllCommands is true when any command may be run as root.
	AllCommands bool `json:"all_commands"`
	// NoPasswd is true when at least one command runs without asking for
	// the user's password, through the NOPASSWD tag or Defaults
	// !authenticate.
	NoPasswd bool `json:"no_passwd"`
}

// Collector collects the sudo section.
type Collector struct {
	fsys fs.FS
}

// New returns a collector that reads from fsys, the root directory of the
// host.
func New(fsys fs.FS) *Collector {
	return &Collector{fsys: fsys}
}

// Name returns the name of the section.
func (c *Collector) Name() string { return "sudo" }

// Collect returns the section, with its data as Data.
func (c *Collector) Collect(ctx context.Context) (collect.Result, error) {
	name := "etc/sudoers"
	content, err := fs.ReadFile(c.fsys, name)
	if errors.Is(err, fs.ErrNotExist) {
		return collect.Result{}, collect.Skip("/etc/sudoers not found, sudo is not installed")
	}
	if err != nil {
		return collect.Result{}, collect.PathError(name, err)
	}

	var warnings []string
	warn := func(err error) {
		warnings = append(warnings, err.Error())
	}
	d := parse("/"+name, string(content), warn)

	// Problems with these files are reported by the users section.
	accounts, err := users.New(c.fsys).Collect(ctx)
	if err != nil {
		warn(fmt.Errorf("effective list not resolved: %w", err))
	} else {
		d.Effective = resolve("/"+name, d, accounts.Data.(users.Data), warn)
	}
	return collect.Result{Data: d, Warnings: warnings}, nil
}

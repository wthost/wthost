package sudo

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/wthost/wthost/internal/collect"
)

// accounts are the users and groups of every test: john is a member of
// sudo, jane has sudo as her primary group and bob is in no group.
func host(sudoers string) fstest.MapFS {
	return fstest.MapFS{
		"etc/passwd": file("root:x:0:0:root:/root:/bin/bash\n" +
			"john:x:1000:1000::/home/john:/bin/bash\n" +
			"jane:x:1001:27::/home/jane:/bin/bash\n" +
			"bob:x:1002:1002::/home/bob:/bin/bash\n"),
		"etc/group":   file("root:x:0:\nsudo:x:27:john\njohn:x:1000:\nbob:x:1002:\n"),
		"etc/sudoers": file(sudoers),
	}
}

func file(content string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(content)}
}

// denyFS returns a permission error for one file, as /etc/sudoers does for
// users other than root.
type denyFS struct {
	fs.FS
	denied string
}

func (d denyFS) Open(name string) (fs.File, error) {
	if name == d.denied {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return d.FS.Open(name)
}

func collectFrom(t *testing.T, fsys fs.FS) (Data, []string) {
	t.Helper()
	got, err := New(fsys).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return got.Data.(Data), got.Warnings
}

func checkWarnings(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("warnings:\n got %q\nwant %q", got, want)
	}
}

// lineOf returns the number of the first line of content that starts with
// prefix.
func lineOf(t *testing.T, content, prefix string) int {
	t.Helper()
	for i, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, prefix) {
			return i + 1
		}
	}
	t.Fatalf("no line starts with %q", prefix)
	return 0
}

// ubuntu is the default /etc/sudoers of Ubuntu 24.04, with some of its
// comments left out.
const ubuntu = "#\n" +
	"# This file MUST be edited with the 'visudo' command as root.\n" +
	"#\n" +
	"Defaults\tenv_reset\n" +
	"Defaults\tmail_badpass\n" +
	"Defaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\"\n" +
	"\n" +
	"# This fixes CVE-2005-4890 and possibly breaks some versions of kdesu\n" +
	"# (#1011624, https://bugs.launchpad.net/ubuntu/+source/kdesu/+bug/1011624)\n" +
	"Defaults\tuse_pty\n" +
	"\n" +
	"# This preserves proxy settings from user environments of root\n" +
	"# equivalent users (group sudo)\n" +
	"#Defaults:%sudo env_keep += \"http_proxy https_proxy ftp_proxy all_proxy no_proxy\"\n" +
	"\n" +
	"# User privilege specification\n" +
	"root\tALL=(ALL:ALL) ALL\n" +
	"\n" +
	"# Members of the admin group may gain root privileges\n" +
	"%admin ALL=(ALL) ALL\n" +
	"\n" +
	"# Allow members of group sudo to execute any command\n" +
	"%sudo\tALL=(ALL:ALL) ALL\n" +
	"\n" +
	"# See sudoers(5) for more information on \"@include\" directives:\n" +
	"\n" +
	"@includedir /etc/sudoers.d\n"

func TestUbuntu(t *testing.T) {
	d, warnings := collectFrom(t, host(ubuntu))

	wantDefaults := []Defaults{
		{Line: lineOf(t, ubuntu, "Defaults\tenv_reset"), Scope: ScopeGlobal, Settings: []Setting{{Name: "env_reset"}}},
		{Line: lineOf(t, ubuntu, "Defaults\tmail_badpass"), Scope: ScopeGlobal, Settings: []Setting{{Name: "mail_badpass"}}},
		{Line: lineOf(t, ubuntu, "Defaults\tsecure_path"), Scope: ScopeGlobal, Settings: []Setting{{
			Name: "secure_path", Op: "=",
			Value: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin",
		}}},
		{Line: lineOf(t, ubuntu, "Defaults\tuse_pty"), Scope: ScopeGlobal, Settings: []Setting{{Name: "use_pty"}}},
	}
	if !reflect.DeepEqual(d.Defaults, wantDefaults) {
		t.Errorf("defaults:\n got %+v\nwant %+v", d.Defaults, wantDefaults)
	}

	rootLine := lineOf(t, ubuntu, "root")
	adminLine := lineOf(t, ubuntu, "%admin")
	sudoLine := lineOf(t, ubuntu, "%sudo")
	all := []Command{{RunAs: &RunAs{Users: []string{"ALL"}, Groups: []string{"ALL"}}, Command: "ALL"}}
	wantRules := []Rule{
		{Line: rootLine, Users: []string{"root"}, Hosts: []string{"ALL"}, Commands: all},
		{Line: adminLine, Users: []string{"%admin"}, Hosts: []string{"ALL"},
			Commands: []Command{{RunAs: &RunAs{Users: []string{"ALL"}}, Command: "ALL"}}},
		{Line: sudoLine, Users: []string{"%sudo"}, Hosts: []string{"ALL"}, Commands: all},
	}
	if !reflect.DeepEqual(d.Rules, wantRules) {
		t.Errorf("rules:\n got %+v\nwant %+v", d.Rules, wantRules)
	}

	wantEffective := []Access{
		{User: "root", Line: rootLine, Via: ViaUser, AsRoot: true, AllCommands: true},
		{User: "john", Line: sudoLine, Via: ViaGroup, Group: "sudo", AsRoot: true, AllCommands: true},
		{User: "jane", Line: sudoLine, Via: ViaPrimaryGroup, Group: "sudo", AsRoot: true, AllCommands: true},
	}
	if !reflect.DeepEqual(d.Effective, wantEffective) {
		t.Errorf("effective:\n got %+v\nwant %+v", d.Effective, wantEffective)
	}

	checkWarnings(t, warnings, []string{
		"/etc/sudoers:27: @includedir is not supported yet, line skipped",
		"/etc/sudoers:20: group admin is not in /etc/group",
	})
}

// rhel is the default /etc/sudoers of RHEL 9, with some of its comments
// left out.
const rhel = "## Sudoers allows particular users to run various commands as\n" +
	"## the root user, without needing the root password.\n" +
	"# Defaults specification\n" +
	"Defaults   !visiblepw\n" +
	"Defaults    always_set_home\n" +
	"Defaults    env_keep =  \"COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS\"\n" +
	"Defaults    env_keep += \"MAIL QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE\"\n" +
	"Defaults    secure_path = /sbin:/bin:/usr/sbin:/usr/bin\n" +
	"## Allow root to run any commands anywhere\n" +
	"root\tALL=(ALL) \tALL\n" +
	"## Allows people in group wheel to run all commands\n" +
	"%wheel\tALL=(ALL)\tALL\n" +
	"## Same thing without a password\n" +
	"# %wheel\tALL=(ALL)\tNOPASSWD: ALL\n" +
	"## Allows members of the users group to shutdown this system\n" +
	"# %users  localhost=/sbin/shutdown -h now\n" +
	"## Read drop-in files from /etc/sudoers.d (the # here does not mean a comment)\n" +
	"#includedir /etc/sudoers.d\n"

func TestRHEL(t *testing.T) {
	d, warnings := collectFrom(t, host(rhel))

	var got []Setting
	for _, def := range d.Defaults {
		if def.Scope != ScopeGlobal || len(def.Targets) != 0 {
			t.Errorf("line %d: scope %q, targets %q", def.Line, def.Scope, def.Targets)
		}
		got = append(got, def.Settings...)
	}
	want := []Setting{
		{Name: "visiblepw", Negated: true},
		{Name: "always_set_home"},
		{Name: "env_keep", Op: "=", Value: "COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS"},
		{Name: "env_keep", Op: "+=", Value: "MAIL QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE"},
		{Name: "secure_path", Op: "=", Value: "/sbin:/bin:/usr/sbin:/usr/bin"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("settings:\n got %+v\nwant %+v", got, want)
	}

	if len(d.Rules) != 2 || d.Rules[0].Users[0] != "root" || d.Rules[1].Users[0] != "%wheel" {
		t.Errorf("rules = %+v, want root and %%wheel", d.Rules)
	}
	checkWarnings(t, warnings, []string{
		"/etc/sudoers:18: #includedir is not supported yet, line skipped",
		"/etc/sudoers:12: group wheel is not in /etc/group",
	})
}

func TestParseRule(t *testing.T) {
	root := &RunAs{Users: []string{"root"}}
	tests := []struct {
		name string
		line string
		want []Rule
	}{
		{
			name: "run-as list and tags carry over",
			line: "john ALL = (root) NOPASSWD: /usr/bin/apt, (www-data) NOEXEC: /bin/cat, PASSWD: /bin/rm -rf /tmp",
			want: []Rule{{Users: []string{"john"}, Hosts: []string{"ALL"}, Commands: []Command{
				{RunAs: root, Tags: []string{"NOPASSWD"}, Command: "/usr/bin/apt"},
				{RunAs: &RunAs{Users: []string{"www-data"}}, Tags: []string{"NOPASSWD", "NOEXEC"}, Command: "/bin/cat"},
				{RunAs: &RunAs{Users: []string{"www-data"}}, Tags: []string{"PASSWD", "NOEXEC"}, Command: "/bin/rm -rf /tmp"},
			}}},
		},
		{
			name: "lists with negation and spaces",
			line: "ALL , !john,! jane  web1, web2=ALL",
			want: []Rule{{Users: []string{"ALL", "!john", "!jane"}, Hosts: []string{"web1", "web2"},
				Commands: []Command{{Command: "ALL"}}}},
		},
		{
			name: "several host lists",
			line: "%#27 web1 = (:wheel) /bin/ls : db1 = /bin/cat",
			want: []Rule{
				{Users: []string{"%#27"}, Hosts: []string{"web1"},
					Commands: []Command{{RunAs: &RunAs{Groups: []string{"wheel"}}, Command: "/bin/ls"}}},
				{Users: []string{"%#27"}, Hosts: []string{"db1"}, Commands: []Command{{Command: "/bin/cat"}}},
			},
		},
		{
			name: "options, digest and escapes",
			line: `john ALL = CWD=/tmp sha256:abc= /bin/echo a\,b \.x`,
			want: []Rule{{Users: []string{"john"}, Hosts: []string{"ALL"}, Commands: []Command{
				{Options: []string{"CWD=/tmp"}, Digest: "sha256:abc=", Command: `/bin/echo a,b \.x`},
			}}},
		},
		{
			name: "negated commands",
			line: "john ALL = (ALL) ALL, !/usr/bin/su, ! /usr/bin/passwd root",
			want: []Rule{{Users: []string{"john"}, Hosts: []string{"ALL"}, Commands: []Command{
				{RunAs: &RunAs{Users: []string{"ALL"}}, Command: "ALL"},
				{RunAs: &RunAs{Users: []string{"ALL"}}, Negated: true, Command: "/usr/bin/su"},
				{RunAs: &RunAs{Users: []string{"ALL"}}, Negated: true, Command: "/usr/bin/passwd root"},
			}}},
		},
		{
			name: "quoted items",
			line: `"%domain admins", !"carl" ALL = /bin/echo "a\"b"`,
			want: []Rule{{Users: []string{"%domain admins", "!carl"}, Hosts: []string{"ALL"},
				Commands: []Command{{Command: `/bin/echo "a"b"`}}}},
		},
		{
			name: "empty run-as list",
			line: "john ALL = () /bin/ls",
			want: []Rule{{Users: []string{"john"}, Hosts: []string{"ALL"},
				Commands: []Command{{RunAs: &RunAs{}, Command: "/bin/ls"}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseRule(tt.line)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("\n got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestLines(t *testing.T) {
	sudoers := "#1002 ALL = /bin/ls, \\\n" +
		"  /bin/cat # files\n" +
		"%#27 ALL = /bin/id\n" +
		"Defaults:john,  %sudo !lecture, \\\n" +
		"  passwd_tries = 5\n" +
		"bob ALL = /bin/\xff\r\n" +
		"# a comment ends with its line \\\n" +
		"jane ALL = /bin/a\n" +
		"jane ALL = /bin/b, \\ \t\n" +
		"  /bin/c\n" +
		"jane ALL = /bin/echo a\\\\\n" +
		"jane ALL = /bin/d\n"
	d, warnings := collectFrom(t, host(sudoers))

	jane := func(line int, commands ...string) Rule {
		r := Rule{Line: line, Users: []string{"jane"}, Hosts: []string{"ALL"}}
		for _, c := range commands {
			r.Commands = append(r.Commands, Command{Command: c})
		}
		return r
	}
	want := []Rule{
		{Line: 1, Users: []string{"#1002"}, Hosts: []string{"ALL"},
			Commands: []Command{{Command: "/bin/ls"}, {Command: "/bin/cat"}}},
		{Line: 3, Users: []string{"%#27"}, Hosts: []string{"ALL"}, Commands: []Command{{Command: "/bin/id"}}},
		{Line: 6, Users: []string{"bob"}, Hosts: []string{"ALL"}, Commands: []Command{{Command: `/bin/\xff`}}},
		jane(8, "/bin/a"),
		jane(9, "/bin/b", "/bin/c"),
		jane(11, `/bin/echo a\`),
		jane(12, "/bin/d"),
	}
	if !reflect.DeepEqual(d.Rules, want) {
		t.Errorf("rules:\n got %+v\nwant %+v", d.Rules, want)
	}
	wantDefaults := []Defaults{{Line: 4, Scope: ScopeUser, Targets: []string{"john", "%sudo"},
		Settings: []Setting{{Name: "lecture", Negated: true}, {Name: "passwd_tries", Op: "=", Value: "5"}}}}
	if !reflect.DeepEqual(d.Defaults, wantDefaults) {
		t.Errorf("defaults:\n got %+v\nwant %+v", d.Defaults, wantDefaults)
	}
	checkWarnings(t, warnings, []string{`/etc/sudoers:6: invalid UTF-8 written as \xNN`})
}

func TestInvalidLines(t *testing.T) {
	sudoers := "john ALL\n" +
		"john ALL = (root /bin/ls\n" +
		"john ALL = \"/bin/ls\n" +
		"john ALL = /bin/ls extra : \n" +
		"john ALL = /bin/ls ) x\n" +
		"Defaults:\n" +
		"Defaults\n" +
		"User_Alias ADMINS = john, jane\n" +
		"john ALL = CWD= /bin/ls\n" +
		"bob ALL = ALL\n"
	d, warnings := collectFrom(t, host(sudoers))

	if len(d.Rules) != 1 || d.Rules[0].Line != 10 {
		t.Errorf("rules = %+v, want only the rule of line 10", d.Rules)
	}
	checkWarnings(t, warnings, []string{
		`/etc/sudoers:1: invalid rule: expected "=" after the host list`,
		`/etc/sudoers:2: invalid rule: expected ")" after the run-as list`,
		"/etc/sudoers:3: invalid rule: missing closing quote",
		"/etc/sudoers:4: invalid rule: expected host list",
		"/etc/sudoers:5: invalid rule: unexpected text after a command",
		`/etc/sudoers:6: invalid Defaults: nothing after "Defaults:"`,
		"/etc/sudoers:7: invalid Defaults: no settings",
		"/etc/sudoers:8: User_Alias is not supported yet, line skipped",
		"/etc/sudoers:9: invalid rule: expected a command",
	})
}

func TestEffective(t *testing.T) {
	tests := []struct {
		name     string
		sudoers  string
		want     []Access
		warnings []string
	}{
		{
			name:    "NOPASSWD",
			sudoers: "%sudo ALL=(ALL:ALL) NOPASSWD: ALL\n",
			want: []Access{
				{User: "john", Line: 1, Via: ViaGroup, Group: "sudo", AsRoot: true, AllCommands: true, NoPasswd: true},
				{User: "jane", Line: 1, Via: ViaPrimaryGroup, Group: "sudo", AsRoot: true, AllCommands: true, NoPasswd: true},
			},
		},
		{
			name:    "last match wins",
			sudoers: "ALL, !john ALL=(ALL) /usr/bin/id\n",
			want: []Access{
				{User: "root", Line: 1, Via: ViaAll, AsRoot: true},
				{User: "jane", Line: 1, Via: ViaAll, AsRoot: true},
				{User: "bob", Line: 1, Via: ViaAll, AsRoot: true},
			},
		},
		{
			name:    "group by ID",
			sudoers: "%#27 ALL=(ALL) ALL\n",
			want: []Access{
				{User: "john", Line: 1, Via: ViaGroup, Group: "#27", AsRoot: true, AllCommands: true},
				{User: "jane", Line: 1, Via: ViaPrimaryGroup, Group: "#27", AsRoot: true, AllCommands: true},
			},
		},
		{
			name: "run-as lists",
			sudoers: "bob ALL=(www-data) ALL\n" +
				"bob ALL=(#0) ALL\n" +
				"bob ALL=(:adm) ALL\n" +
				"bob ALL=(ALL, !root) ALL\n" +
				"#1002 ALL=() /usr/bin/id\n",
			want: []Access{
				{User: "bob", Line: 1, Via: ViaUser},
				{User: "bob", Line: 2, Via: ViaUser, AsRoot: true, AllCommands: true},
				{User: "bob", Line: 3, Via: ViaUser},
				{User: "bob", Line: 4, Via: ViaUser},
				{User: "bob", Line: 5, Via: ViaUID, AsRoot: true},
			},
		},
		{
			name:    "negated commands",
			sudoers: "bob ALL=(ALL) !/usr/bin/su\nbob ALL=(ALL) ALL, !/usr/bin/su\n",
			want: []Access{
				{User: "bob", Line: 1, Via: ViaUser},
				{User: "bob", Line: 2, Via: ViaUser, AsRoot: true, AllCommands: true},
			},
		},
		{
			name: "authenticate",
			sudoers: "Defaults:john authenticate\n" +
				"Defaults !authenticate\n" +
				"%sudo ALL=(ALL) ALL\n" +
				"bob ALL=(ALL) PASSWD: /bin/ls, /bin/cat\n" +
				"bob ALL=(ALL) PASSWD: /bin/ls, NOPASSWD: /bin/cat\n",
			want: []Access{
				{User: "john", Line: 3, Via: ViaGroup, Group: "sudo", AsRoot: true, AllCommands: true},
				{User: "jane", Line: 3, Via: ViaPrimaryGroup, Group: "sudo", AsRoot: true, AllCommands: true, NoPasswd: true},
				{User: "bob", Line: 4, Via: ViaUser, AsRoot: true},
				{User: "bob", Line: 5, Via: ViaUser, AsRoot: true, NoPasswd: true},
			},
		},
		{
			name:     "authenticate for hosts",
			sudoers:  "Defaults@web1 !authenticate\nbob ALL=(ALL) ALL\n",
			want:     []Access{{User: "bob", Line: 2, Via: ViaUser, AsRoot: true, AllCommands: true}},
			warnings: []string{"/etc/sudoers:1: authenticate in a host Defaults is not evaluated"},
		},
		{
			name:    "quoted and repeated users",
			sudoers: "\"%sudo\", \"\", carl, carl ALL=(ALL) ALL\n",
			want: []Access{
				{User: "john", Line: 1, Via: ViaGroup, Group: "sudo", AsRoot: true, AllCommands: true},
				{User: "jane", Line: 1, Via: ViaPrimaryGroup, Group: "sudo", AsRoot: true, AllCommands: true},
				{User: "carl", Line: 1, Via: ViaUser, AsRoot: true, AllCommands: true},
			},
			warnings: []string{`/etc/sudoers:1: user "carl" is not in /etc/passwd`},
		},
		{
			name:    "hosts",
			sudoers: "bob web1, web2 = (ALL) ALL\n",
			want: []Access{{User: "bob", Line: 1, Via: ViaUser, Hosts: []string{"web1", "web2"},
				AsRoot: true, AllCommands: true}},
		},
		{
			name:    "unresolved users",
			sudoers: "alice, +admins, ADMINS, %:domain_admins, %missing ALL=(ALL) ADMIN_CMDS\n",
			want:    []Access{{User: "alice", Line: 1, Via: ViaUser, AsRoot: true}},
			warnings: []string{
				"/etc/sudoers:1: Cmnd_Alias ADMIN_CMDS is not supported yet",
				`/etc/sudoers:1: user "alice" is not in /etc/passwd`,
				"/etc/sudoers:1: netgroup +admins is not resolved",
				"/etc/sudoers:1: alias ADMINS is not supported yet",
				"/etc/sudoers:1: non-Unix group %:domain_admins is not resolved",
				"/etc/sudoers:1: group missing is not in /etc/group",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, warnings := collectFrom(t, host(tt.sudoers))
			if !reflect.DeepEqual(d.Effective, tt.want) {
				t.Errorf("effective:\n got %+v\nwant %+v", d.Effective, tt.want)
			}
			checkWarnings(t, warnings, tt.warnings)
		})
	}
}

func TestNotCollected(t *testing.T) {
	fsys := host("root ALL=(ALL) ALL\n")

	delete(fsys, "etc/sudoers")
	_, err := New(fsys).Collect(context.Background())
	var skip *collect.SkipError
	if !errors.As(err, &skip) || skip.Reason != "/etc/sudoers not found, sudo is not installed" {
		t.Errorf("missing file: err = %v, want a skip", err)
	}

	fsys = host("root ALL=(ALL) ALL\n")
	_, err = New(denyFS{FS: fsys, denied: "etc/sudoers"}).Collect(context.Background())
	if !errors.Is(err, fs.ErrPermission) || !strings.HasPrefix(err.Error(), "/etc/sudoers: ") {
		t.Errorf("denied: err = %v, want a permission error for /etc/sudoers", err)
	}
}

func TestWithoutGroup(t *testing.T) {
	fsys := host("%sudo ALL=(ALL) ALL\n%#27 ALL=(ALL) ALL\n")
	delete(fsys, "etc/group")
	d, warnings := collectFrom(t, fsys)

	// Only the primary group is known, and only by its ID.
	want := []Access{{User: "jane", Line: 2, Via: ViaPrimaryGroup, Group: "#27", AsRoot: true, AllCommands: true}}
	if !reflect.DeepEqual(d.Effective, want) {
		t.Errorf("effective:\n got %+v\nwant %+v", d.Effective, want)
	}
	checkWarnings(t, warnings, []string{"group names not resolved: /etc/group could not be read"})
}

func TestWithoutPasswd(t *testing.T) {
	fsys := host("root ALL=(ALL) ALL\n")
	delete(fsys, "etc/passwd")
	d, warnings := collectFrom(t, fsys)
	checkWarnings(t, warnings, []string{"effective list not resolved: /etc/passwd: file does not exist"})

	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"effective":null`; !strings.Contains(string(data), want) {
		t.Errorf("JSON = %s, want it to contain %s", data, want)
	}
}

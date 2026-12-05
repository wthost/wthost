package users

import (
	"context"
	"encoding/json"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// host returns the files of a typical host, with a second account that has
// UID 0, an account without a login shell and a group without members.
func host() fstest.MapFS {
	return fstest.MapFS{
		"etc/login.defs": file("# comment\nUID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\nGID_MIN 1000\n"),
		"etc/passwd": file("root:x:0:0:root:/root:/bin/bash\n" +
			"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
			"john:x:1000:1000:John Smith,,,:/home/john:/bin/bash\n" +
			"toor:x:0:0::/root:\n" +
			"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"),
		"etc/shadow": file("root:!:20000:0:99999:7:::\n" +
			"daemon:*:20000:0:99999:7:::\n" +
			"john:$y$j9T$salt$hash:20500:0:99999:7::21000:\n" +
			"toor::0:0:99999:7:::\n" +
			"nobody:*::0:99999:7:::\n"),
		"etc/group": file("root:x:0:\nsudo:x:27:john\ndocker:x:999:\njohn:x:1000:\n"),
	}
}

func file(content string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(content)}
}

// denyFS returns a permission error for one file, as /etc/shadow does for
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

// collectFrom runs the collector on fsys as the given effective user and
// returns its data and warnings.
func collectFrom(t *testing.T, fsys fs.FS, euid int) (Data, []string) {
	t.Helper()
	c := New(fsys)
	c.euid = euid
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return got.Data.(Data), got.Warnings
}

// checkWarnings checks that there is exactly one warning for each wanted text.
func checkWarnings(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("warnings = %q, want %q", got, want)
	}
	for i := range want {
		if !strings.Contains(got[i], want[i]) {
			t.Errorf("warning = %q, want it to contain %q", got[i], want[i])
		}
	}
}

func TestCollect(t *testing.T) {
	want := Data{
		UIDMin: 1000,
		UIDMax: 60000,
		Users: []User{
			{Name: "root", UID: 0, GID: 0, Gecos: "root", Home: "/root", Shell: "/bin/bash",
				System: true, LoginShell: true,
				Password: &Password{State: PasswordLocked, LastChanged: "2024-10-04"}},
			{Name: "daemon", UID: 1, GID: 1, Gecos: "daemon", Home: "/usr/sbin", Shell: "/usr/sbin/nologin",
				System: true, LoginShell: false,
				Password: &Password{State: PasswordLocked, LastChanged: "2024-10-04"}},
			{Name: "john", UID: 1000, GID: 1000, Gecos: "John Smith,,,", Home: "/home/john", Shell: "/bin/bash",
				System: false, LoginShell: true,
				Password:       &Password{State: PasswordSet, LastChanged: "2026-02-16"},
				AccountExpires: "2027-07-01"},
			{Name: "toor", UID: 0, GID: 0, Home: "/root",
				System: true, LoginShell: true,
				Password: &Password{State: PasswordEmpty, MustChange: true}},
			{Name: "nobody", UID: 65534, GID: 65534, Gecos: "nobody", Home: "/nonexistent", Shell: "/usr/sbin/nologin",
				System: true, LoginShell: false,
				Password: &Password{State: PasswordLocked}},
		},
		Groups: []Group{
			{Name: "root", GID: 0, Members: []string{}},
			{Name: "sudo", GID: 27, Members: []string{"john"}},
			{Name: "docker", GID: 999, Members: []string{}},
			{Name: "john", GID: 1000, Members: []string{}},
		},
	}
	got, warnings := collectFrom(t, host(), 0)
	checkWarnings(t, warnings)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("data = %+v\nwant %+v", got, want)
	}
}

func TestCollectEncoding(t *testing.T) {
	got, _ := collectFrom(t, host(), 0)
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	// The hash must never reach the snapshot.
	if strings.Contains(s, "$y$") {
		t.Errorf("password hash in %s", s)
	}
	// An empty group is an empty list, not a missing one.
	if !strings.Contains(s, `{"name":"docker","gid":999,"members":[]}`) {
		t.Errorf("empty group not encoded as an empty list: %s", s)
	}
}

func TestShadowNotReadable(t *testing.T) {
	tests := []struct {
		name string
		euid int
		want string
	}{
		{"not root", 1000, "/etc/shadow: permission denied (run as root to collect password states)"},
		{"root", 0, "/etc/shadow: permission denied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, warnings := collectFrom(t, denyFS{host(), "etc/shadow"}, tt.euid)
			checkWarnings(t, warnings, tt.want)
			if tt.euid == 0 && strings.Contains(warnings[0], "run as root") {
				t.Errorf("warning = %q, want no hint to run as root", warnings[0])
			}
			for _, u := range got.Users {
				if u.Password != nil || u.AccountExpires != "" {
					t.Errorf("user %q has shadow data without /etc/shadow", u.Name)
				}
			}
			if len(got.Users) != 5 || len(got.Groups) != 4 {
				t.Errorf("got %d users and %d groups, want 5 and 4", len(got.Users), len(got.Groups))
			}
		})
	}
}

func TestPasswordInPasswd(t *testing.T) {
	fsys := host()
	fsys["etc/passwd"] = file("open::1001:1001::/home/open:/bin/bash\n" +
		"legacy:$1$salt$hash:1002:1002::/home/legacy:/bin/bash\n" +
		"locked:!$1$salt$hash:1003:1003::/home/locked:/bin/bash\n")
	// These entries must not be used, since the passwords are in /etc/passwd.
	fsys["etc/shadow"] = file("open:$y$hash:20500:0:99999:7::21000:\n" +
		"legacy::20500:0:99999:7:::\nlocked:::::::21000:\n")

	got, warnings := collectFrom(t, fsys, 0)
	checkWarnings(t, warnings)
	want := map[string]PasswordState{"open": PasswordEmpty, "legacy": PasswordSet, "locked": PasswordLocked}
	for _, u := range got.Users {
		if u.Password == nil || *u.Password != (Password{State: want[u.Name]}) || u.AccountExpires != "" {
			t.Errorf("user %q: password = %+v, expires %q; want only state %q",
				u.Name, u.Password, u.AccountExpires, want[u.Name])
		}
	}
}

func TestInvalidLines(t *testing.T) {
	fsys := host()
	fsys["etc/passwd"] = file("root:x:0:0:root:/root:/bin/bash\n" +
		"\n" +
		"short:x:1001:1001\n" +
		"baduid:x:-1:1001::/home/baduid:/bin/bash\n" +
		"+@netgroup::::::\n" +
		"j\xfcrgen:x:1002:1002:J\xfcrgen:/home/j\xfcrgen:/bin/bash\n" +
		"root:x:1003:1003::/home/root2:/bin/bash\n" +
		"ghost:x:1004:1004::/home/ghost:/bin/bash\n")
	fsys["etc/shadow"] = file("root:!:20000:0:99999:7:::\n" +
		"root:$y$second:20000:0:99999:7:::\n" +
		"j\xfcrgen::abc:0:99999:7::xyz:\n" +
		"orphan:!:20000:0:99999:7:::\n" +
		"broken:$y$secret\n")
	fsys["etc/group"] = file("sudo:x:27:root,,j\xfcrgen\nbad:x:27\nsudo:x:27:ghost\n")

	got, warnings := collectFrom(t, fsys, 0)
	// Problems found while reading a file come before those found while
	// parsing its lines.
	checkWarnings(t, warnings,
		"/etc/passwd:5: NIS entry not resolved",
		`/etc/passwd:6: invalid UTF-8 written as \xNN`,
		"/etc/passwd:3: invalid line: 4 fields, want 7",
		"/etc/passwd:4: invalid line: invalid UID or GID",
		`/etc/passwd:7: duplicate user "root"`,
		`/etc/shadow:3: invalid UTF-8 written as \xNN`,
		`/etc/shadow:2: duplicate user "root", using the first entry`,
		"/etc/shadow:3: invalid date of last change, left out",
		"/etc/shadow:3: invalid expiration date, left out",
		"/etc/shadow:5: invalid line: 2 fields, want 9",
		`/etc/shadow: no entry for user "ghost"`,
		`/etc/shadow:4: user "orphan" is not in /etc/passwd`,
		`/etc/group:1: invalid UTF-8 written as \xNN`,
		"/etc/group:2: invalid line: 3 fields, want 4",
		`/etc/group:3: duplicate group "sudo"`,
	)
	for _, w := range warnings {
		if strings.Contains(w, "secret") {
			t.Errorf("warning %q shows a line of /etc/shadow", w)
		}
	}

	names := make([]string, len(got.Users))
	for i, u := range got.Users {
		names[i] = u.Name
	}
	wantNames := []string{"root", `j\xfcrgen`, "root", "ghost"}
	if !reflect.DeepEqual(names, wantNames) {
		t.Errorf("users = %q, want %q", names, wantNames)
	}
	if got.Users[1].Gecos != `J\xfcrgen` || got.Users[1].Home != `/home/j\xfcrgen` {
		t.Errorf("user = %+v, want invalid UTF-8 escaped in every field", got.Users[1])
	}
	// Invalid dates must not hide an account that has no password.
	if p := got.Users[1].Password; p == nil || *p != (Password{State: PasswordEmpty}) {
		t.Errorf("user with invalid dates: password = %+v, want only state %q", p, PasswordEmpty)
	}
	// Both entries named root get the first line of /etc/shadow.
	if got.Users[2].Password == nil || got.Users[2].Password.State != PasswordLocked {
		t.Errorf("second root: password = %+v, want locked", got.Users[2].Password)
	}
	wantGroups := []Group{
		{Name: "sudo", GID: 27, Members: []string{"root", `j\xfcrgen`}},
		{Name: "sudo", GID: 27, Members: []string{"ghost"}},
	}
	if !reflect.DeepEqual(got.Groups, wantGroups) {
		t.Errorf("groups = %+v, want %+v", got.Groups, wantGroups)
	}
}

func TestLoginDefs(t *testing.T) {
	tests := []struct {
		name      string
		content   *fstest.MapFile
		min, max  uint32
		warning   []string
		johnIsSys bool
	}{
		{"missing", nil, 1000, 60000, nil, false},
		{"custom range", file("UID_MIN 500\nUID_MAX 999\n"), 500, 999, nil, true},
		{"hexadecimal and octal", file("UID_MIN 0x1F4\nUID_MAX 01747\n"), 500, 999, nil, true},
		{"inverted range", file("UID_MIN 1000\nUID_MAX 0500\n"), 1000, 60000,
			[]string{"/etc/login.defs: UID_MIN 1000 is greater than UID_MAX 320, using 1000..60000"}, false},
		{"forms useradd rejects", file("UID_MIN 1_000\nUID_MIN 0o17\nUID_MAX 0b101\nUID_MAX 09\n"), 1000, 60000,
			[]string{
				`/etc/login.defs:1: invalid UID_MIN "1_000", using 1000`,
				`/etc/login.defs:2: invalid UID_MIN "0o17", using 1000`,
				`/etc/login.defs:3: invalid UID_MAX "0b101", using 60000`,
				`/etc/login.defs:4: invalid UID_MAX "09", using 60000`,
			}, false},
		{"invalid value", file("UID_MIN lots\n"), 1000, 60000,
			[]string{`/etc/login.defs:1: invalid UID_MIN "lots", using 1000`}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := host()
			delete(fsys, "etc/login.defs")
			if tt.content != nil {
				fsys["etc/login.defs"] = tt.content
			}
			got, warnings := collectFrom(t, fsys, 0)
			checkWarnings(t, warnings, tt.warning...)
			if got.UIDMin != tt.min || got.UIDMax != tt.max {
				t.Errorf("range = %d..%d, want %d..%d", got.UIDMin, got.UIDMax, tt.min, tt.max)
			}
			if got.Users[2].System != tt.johnIsSys {
				t.Errorf("john: system = %v, want %v", got.Users[2].System, tt.johnIsSys)
			}
		})
	}
}

func TestShadowDates(t *testing.T) {
	fsys := host()
	fsys["etc/passwd"] = file("forced:x:1001:1001::/home/forced:/bin/bash\n" +
		"zero:x:1002:1002::/home/zero:/bin/bash\n" +
		"negative:x:1003:1003::/home/negative:/bin/bash\n")
	fsys["etc/shadow"] = file("forced:$y$hash:00:0:99999:7:::\n" +
		"zero:$y$hash:20000:0:99999:7::0:\n" +
		"negative:$y$hash:-1:0:99999:7::-5:\n")

	got, warnings := collectFrom(t, fsys, 0)
	checkWarnings(t, warnings,
		"/etc/shadow:2: expiration date 0 means no expiration to some programs and 1970-01-01 to others",
		"/etc/shadow:3: invalid date of last change, left out",
		"/etc/shadow:3: invalid expiration date, left out",
	)
	want := []struct {
		password Password
		expires  string
	}{
		{Password{State: PasswordSet, MustChange: true}, ""},
		{Password{State: PasswordSet, LastChanged: "2024-10-04"}, "1970-01-01"},
		{Password{State: PasswordSet}, ""},
	}
	for i, w := range want {
		u := got.Users[i]
		if u.Password == nil || *u.Password != w.password || u.AccountExpires != w.expires {
			t.Errorf("user %q: password = %+v, expires %q; want %+v, %q",
				u.Name, u.Password, u.AccountExpires, w.password, w.expires)
		}
	}
}

func TestIsLoginShell(t *testing.T) {
	tests := map[string]bool{
		"":                  true,
		"/bin/bash":         true,
		"/usr/bin/zsh":      true,
		"/usr/sbin/nologin": false,
		"/sbin/nologin":     false,
		"/bin/false":        false,
		"/bin/true":         false,
		"/bin/sync":         false,
		"/sbin/halt":        false,
		"/sbin/shutdown":    false,
	}
	for shell, want := range tests {
		if got := isLoginShell(shell); got != want {
			t.Errorf("isLoginShell(%q) = %v, want %v", shell, got, want)
		}
	}
}

func TestGroupsEncoding(t *testing.T) {
	tests := []struct {
		name  string
		group *fstest.MapFile
		want  string
	}{
		{"not readable", nil, `"groups":null`},
		{"no valid groups", file("bad\n"), `"groups":[]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := host()
			delete(fsys, "etc/group")
			if tt.group != nil {
				fsys["etc/group"] = tt.group
			}
			got, _ := collectFrom(t, fsys, 0)
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), tt.want) {
				t.Errorf("data = %s, want it to contain %s", raw, tt.want)
			}
		})
	}
}

func TestMissingFiles(t *testing.T) {
	t.Run("passwd", func(t *testing.T) {
		fsys := host()
		delete(fsys, "etc/passwd")
		_, err := New(fsys).Collect(context.Background())
		if err == nil || !strings.Contains(err.Error(), "/etc/passwd") {
			t.Errorf("err = %v, want an error about /etc/passwd", err)
		}
	})
	t.Run("group", func(t *testing.T) {
		fsys := host()
		delete(fsys, "etc/group")
		got, warnings := collectFrom(t, fsys, 0)
		checkWarnings(t, warnings, "/etc/group: file does not exist")
		if got.Groups != nil {
			t.Errorf("groups = %+v, want none", got.Groups)
		}
	})
}

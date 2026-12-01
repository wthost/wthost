package system

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// host returns the files of a typical host.
func host() fstest.MapFS {
	return fstest.MapFS{
		"proc/sys/kernel/hostname":  file("web-01\n"),
		"proc/sys/kernel/osrelease": file("6.8.0-45-generic\n"),
		"proc/stat":                 file("cpu  1 2 3\ncpu0 1 2 3\nintr 1 0\nctxt 5\nbtime 1796109046\nprocesses 9\n"),
		"proc/cpuinfo": file("processor\t: 0\nmodel name\t: AMD EPYC 7B13 Processor\n\n" +
			"processor\t: 1\nmodel name\t: AMD EPYC 7B13 Processor\n"),
		"proc/meminfo": file("MemTotal:        2048 kB\nMemFree:         1024 kB\nSwapTotal:          0 kB\n"),
		"etc/os-release": file("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\n" +
			"VERSION_ID=\"24.04\"\nID=ubuntu\n"),
		"etc/localtime": symlink("/usr/share/zoneinfo/Europe/Istanbul"),

		"usr/share/zoneinfo/Europe/Istanbul":         file("TZif2"),
		"usr/share/zoneinfo/Etc/UTC":                 file("TZif2"),
		"usr/share/zoneinfo/America/Argentina/Salta": file("TZif2"),
	}
}

func file(content string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(content)}
}

func symlink(target string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink}
}

// collectFrom runs the collector on fsys and returns its data and warnings.
func collectFrom(t *testing.T, fsys fs.FS) (Data, []string) {
	t.Helper()
	got, err := New(fsys).Collect(context.Background())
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
	bootTime := time.Date(2026, 12, 1, 7, 10, 46, 0, time.UTC)
	want := Data{
		Hostname: "web-01",
		OS:       &OS{ID: "ubuntu", VersionID: "24.04", Name: "Ubuntu 24.04.1 LTS"},
		Kernel:   "6.8.0-45-generic",
		BootTime: &bootTime,
		Timezone: "Europe/Istanbul",
		CPU:      &CPU{Model: "AMD EPYC 7B13 Processor", Count: 2},
		Memory:   &Memory{TotalBytes: 2048 * 1024, SwapBytes: 0},
	}
	got, warnings := collectFrom(t, host())
	checkWarnings(t, warnings)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("data = %+v, want %+v", got, want)
	}
}

func TestMissingSources(t *testing.T) {
	tests := []struct {
		file    string
		key     string
		warning string
	}{
		{"proc/sys/kernel/hostname", "hostname", "/proc/sys/kernel/hostname: file does not exist"},
		{"proc/sys/kernel/osrelease", "kernel", "/proc/sys/kernel/osrelease: file does not exist"},
		{"proc/stat", "boot_time", "/proc/stat: file does not exist"},
		{"proc/cpuinfo", "cpu", "/proc/cpuinfo: file does not exist"},
		{"proc/meminfo", "memory", "/proc/meminfo: file does not exist"},
		{"etc/os-release", "os", "/etc/os-release: file does not exist"},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			fsys := host()
			delete(fsys, tt.file)
			got, warnings := collectFrom(t, fsys)
			checkWarnings(t, warnings, tt.warning)

			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			if _, ok := fields[tt.key]; ok {
				t.Errorf("data contains %q: %s", tt.key, raw)
			}
			// All fields but the missing one.
			if len(fields) != 6 {
				t.Errorf("data has %d fields, want 6: %s", len(fields), raw)
			}
		})
	}
}

func TestNothingReadable(t *testing.T) {
	result, err := New(fstest.MapFS{}).Collect(context.Background())
	if err == nil {
		t.Errorf("Collect succeeded with %+v, want an error", result.Data)
	}
	if len(result.Warnings) != 6 {
		t.Errorf("warnings = %q, want 6", result.Warnings)
	}

	// A single fact is enough.
	fsys := fstest.MapFS{"proc/sys/kernel/osrelease": file("6.8.0-45-generic\n")}
	if got, _ := collectFrom(t, fsys); got.Kernel == "" {
		t.Errorf("data = %+v, want it to contain the kernel", got)
	}
}

func TestInvalidSources(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		content string
		warning string
	}{
		{"empty hostname", "proc/sys/kernel/hostname", "\n", "/proc/sys/kernel/hostname: file is empty"},
		{"empty kernel", "proc/sys/kernel/osrelease", "", "/proc/sys/kernel/osrelease: file is empty"},
		{"no boot time", "proc/stat", "cpu 1 2\n", "/proc/stat: no btime"},
		{"bad boot time", "proc/stat", "btime soon\n", `/proc/stat: invalid btime "soon"`},
		{"no processors", "proc/cpuinfo", "flags : fpu\n", "/proc/cpuinfo: no processors"},
		{"no total memory", "proc/meminfo", "SwapTotal: 0 kB\n", "/proc/meminfo: no MemTotal"},
		{"no swap", "proc/meminfo", "MemTotal: 1 kB\n", "/proc/meminfo: no SwapTotal"},
		{"bad memory", "proc/meminfo", "MemTotal: lots kB\nSwapTotal: 0 kB\n", `/proc/meminfo: invalid MemTotal "lots kB"`},
		{"other memory unit", "proc/meminfo", "MemTotal: 1 MB\nSwapTotal: 0 kB\n", `/proc/meminfo: invalid MemTotal "1 MB"`},
		{"unnamed OS", "etc/os-release", "HOME_URL=https://example.com\n", "/etc/os-release: no ID or name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := host()
			fsys[tt.file] = file(tt.content)
			_, warnings := collectFrom(t, fsys)
			checkWarnings(t, warnings, tt.warning)
		})
	}
}

func TestOSRelease(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		want     OS
		warnings []string
	}{
		{"unquoted", "ID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME=Alpine\n", OS{"alpine", "3.20.3", "Alpine"}, nil},
		{"single quotes", "ID='debian'\nPRETTY_NAME='Debian \\$ GNU/Linux'\n", OS{"debian", "", `Debian \$ GNU/Linux`}, nil},
		{"escapes", `ID=x` + "\n" + `PRETTY_NAME="a \"b\" \$c \\ \` + "`" + `"`, OS{"x", "", "a \"b\" $c \\ `"}, nil},
		{"comments and blank lines", "# comment\n\n  ID=x  \n", OS{"x", "", ""}, nil},
		{"CRLF", "ID=x\r\nVERSION_ID=\"1\"\r\n", OS{"x", "1", ""}, nil},
		{"name without pretty name", "ID=x\nNAME=X\n", OS{"x", "", "X"}, nil},
		{"last assignment wins", "ID=x\nID=y\n", OS{"y", "", ""}, nil},
		{"empty value", "ID=x\nVERSION_ID=\n", OS{"x", "", ""}, nil},
		{"not an assignment", "ID=x\ngarbage\n", OS{"x", "", ""}, []string{`/etc/os-release:2: invalid line "garbage"`}},
		{"space before equals sign", "ID=x\nNAME =X\n", OS{"x", "", ""}, []string{`/etc/os-release:2: invalid line "NAME =X"`}},
		{"empty key", "ID=x\n=X\n", OS{"x", "", ""}, []string{"/etc/os-release:2: invalid line"}},
		{"unterminated quote", "ID=x\nNAME=\"X\n", OS{"x", "", ""}, []string{`/etc/os-release:2: invalid line "NAME=\"X"`}},
		{"lone quote", "ID=x\nNAME=\"\n", OS{"x", "", ""}, []string{"/etc/os-release:2: invalid line"}},
		{"text after closing quote", "ID=x\nNAME=\"X\"Y\n", OS{"x", "", ""}, []string{"/etc/os-release:2: invalid line"}},
		{"escaped closing quote", "ID=x\nNAME=\"X\\\"\n", OS{"x", "", ""}, []string{"/etc/os-release:2: invalid line"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := host()
			fsys["etc/os-release"] = file(tt.content)
			got, warnings := collectFrom(t, fsys)
			checkWarnings(t, warnings, tt.warnings...)
			if got.OS == nil || *got.OS != tt.want {
				t.Errorf("OS = %+v, want %+v", got.OS, tt.want)
			}
		})
	}
}

func TestOSReleaseFallback(t *testing.T) {
	fsys := host()
	delete(fsys, "etc/os-release")
	fsys["usr/lib/os-release"] = file("ID=fedora\n")
	got, warnings := collectFrom(t, fsys)
	checkWarnings(t, warnings)
	if got.OS == nil || got.OS.ID != "fedora" {
		t.Errorf("OS = %+v, want fedora", got.OS)
	}

	// The file in /etc takes precedence.
	fsys["etc/os-release"] = file("ID=ubuntu\n")
	if got, _ := collectFrom(t, fsys); got.OS == nil || got.OS.ID != "ubuntu" {
		t.Errorf("OS = %+v, want ubuntu", got.OS)
	}
}

func TestTimezone(t *testing.T) {
	tests := []struct {
		name      string
		localtime *fstest.MapFile
		want      string
		warnings  []string
	}{
		{"relative link", symlink("../usr/share/zoneinfo/Etc/UTC"), "Etc/UTC", nil},
		{"zone with two parts", symlink("/usr/share/zoneinfo/America/Argentina/Salta"), "America/Argentina/Salta", nil},
		{"missing", nil, "UTC", nil},
		{"copied file", file("TZif2"), "", []string{"/etc/localtime: not a symbolic link"}},
		{"link to elsewhere", symlink("/etc/mytime"), "", []string{`/etc/localtime: unexpected link target "/etc/mytime"`}},
		{"dangling link", symlink("/usr/share/zoneinfo/Europe/Nowhere"), "", []string{`/etc/localtime: link target "/usr/share/zoneinfo/Europe/Nowhere" does not exist`}},
		{"link without a zone", symlink("/usr/share/zoneinfo/"), "", []string{"/etc/localtime: unexpected link target"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := host()
			delete(fsys, "etc/localtime")
			if tt.localtime != nil {
				fsys["etc/localtime"] = tt.localtime
			}
			got, warnings := collectFrom(t, fsys)
			checkWarnings(t, warnings, tt.warnings...)
			if got.Timezone != tt.want {
				t.Errorf("timezone = %q, want %q", got.Timezone, tt.want)
			}
		})
	}
}

// TestCPUWithoutModel covers ARM, where the kernel does not report a model.
func TestCPUWithoutModel(t *testing.T) {
	fsys := host()
	fsys["proc/cpuinfo"] = file("processor\t: 0\nBogoMIPS\t: 50.00\nCPU part\t: 0xd0c\n")
	got, warnings := collectFrom(t, fsys)
	checkWarnings(t, warnings)
	if got.CPU == nil || *got.CPU != (CPU{Count: 1}) {
		t.Errorf("CPU = %+v, want one CPU without a model", got.CPU)
	}
}

func TestPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	dir := t.TempDir()
	if err := os.CopyFS(dir, host()); err != nil {
		t.Fatal(err)
	}
	path := dir + "/proc/meminfo"
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}

	got, warnings := collectFrom(t, os.DirFS(dir))
	checkWarnings(t, warnings, "/proc/meminfo: permission denied")
	if got.Memory != nil || got.Timezone != "Europe/Istanbul" {
		t.Errorf("data = %+v, want it to lack only the memory", got)
	}
}

// TestThisHost checks the collector against the files of a real kernel.
func TestThisHost(t *testing.T) {
	got, _ := collectFrom(t, os.DirFS("/"))
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != hostname {
		t.Errorf("hostname = %q, want %q", got.Hostname, hostname)
	}
	if got.Kernel == "" {
		t.Error("no kernel")
	}
	if got.BootTime == nil || got.BootTime.After(time.Now()) {
		t.Errorf("boot time = %v, want a time in the past", got.BootTime)
	}
	if got.CPU == nil || got.CPU.Count == 0 {
		t.Errorf("CPU = %+v, want at least one", got.CPU)
	}
	if got.Memory == nil || got.Memory.TotalBytes == 0 {
		t.Errorf("memory = %+v, want some", got.Memory)
	}
}

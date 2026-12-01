package system

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/wthost/wthost/internal/collect"
)

// Data is the content of the system section. Facts that could not be
// determined are left out, and the warnings of the section say why.
type Data struct {
	Hostname string `json:"hostname,omitempty"`
	OS       *OS    `json:"os,omitempty"`
	// Kernel is the kernel release, as printed by "uname -r".
	Kernel string `json:"kernel,omitempty"`
	// BootTime is stored instead of the uptime, which would differ in every
	// snapshot. The kernel adjusts it when the clock is corrected, so it can
	// move slightly without a reboot.
	BootTime *time.Time `json:"boot_time,omitempty"`
	// Timezone is a name from the time zone database, such as "Etc/UTC".
	Timezone string  `json:"timezone,omitempty"`
	CPU      *CPU    `json:"cpu,omitempty"`
	Memory   *Memory `json:"memory,omitempty"`
}

// OS identifies the operating system. Rolling releases have no VersionID.
type OS struct {
	ID        string `json:"id,omitempty"`
	VersionID string `json:"version_id,omitempty"`
	Name      string `json:"name,omitempty"`
}

// CPU describes the processors of the host.
type CPU struct {
	// Model is empty on architectures where the kernel does not report it.
	Model string `json:"model,omitempty"`
	// Count is the number of online logical CPUs.
	Count int `json:"count"`
}

// Memory holds memory sizes as seen by the kernel, so TotalBytes is slightly
// less than the installed memory.
type Memory struct {
	TotalBytes uint64 `json:"total_bytes"`
	SwapBytes  uint64 `json:"swap_bytes"`
}

// Collector collects the system section.
type Collector struct {
	fsys fs.FS
}

// New returns a collector that reads from fsys, the root directory of the
// host.
func New(fsys fs.FS) *Collector {
	return &Collector{fsys: fsys}
}

// Name returns the name of the section.
func (c *Collector) Name() string { return "system" }

// Collect returns the section, with its data as Data. Every fact comes from a
// different source, so it only fails if none of them could be read.
func (c *Collector) Collect(context.Context) (collect.Result, error) {
	var d Data
	var warnings []string
	warn := func(err error) {
		if err != nil {
			warnings = append(warnings, err.Error())
		}
	}

	var err error
	d.Hostname, err = c.readValue("proc/sys/kernel/hostname")
	warn(err)
	var invalidLines []error
	d.OS, invalidLines, err = c.readOS()
	for _, e := range invalidLines {
		warn(e)
	}
	warn(err)
	d.Kernel, err = c.readValue("proc/sys/kernel/osrelease")
	warn(err)
	d.BootTime, err = c.readBootTime()
	warn(err)
	d.Timezone, err = c.readTimezone()
	warn(err)
	d.CPU, err = c.readCPU()
	warn(err)
	d.Memory, err = c.readMemory()
	warn(err)

	// The timezone does not count, since it is UTC if nothing is known.
	known := d
	known.Timezone = ""
	if known == (Data{}) {
		return collect.Result{Warnings: warnings}, errors.New("no source could be read")
	}
	return collect.Result{Data: d, Warnings: warnings}, nil
}

// readFile returns the content of a file. Its name has no leading slash, as
// required by the fs package, but error messages show the full path.
func (c *Collector) readFile(name string) (string, error) {
	content, err := fs.ReadFile(c.fsys, name)
	if err != nil {
		return "", pathError(name, err)
	}
	return string(content), nil
}

// readValue returns the content of a file that holds a single value.
func (c *Collector) readValue(name string) (string, error) {
	content, err := c.readFile(name)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(content)
	if value == "" {
		return "", pathError(name, errors.New("file is empty"))
	}
	return value, nil
}

// pathError prefixes err with the full path of name, in place of the path
// that the error may already have.
func pathError(name string, err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return fmt.Errorf("/%s: %w", name, err)
}

// readOS reads the os-release file, which is in /usr/lib if the administrator
// did not override it. Lines that cannot be parsed are returned as errors, but
// do not prevent the others from being used.
func (c *Collector) readOS() (_ *OS, invalidLines []error, _ error) {
	name := "etc/os-release"
	content, err := c.readFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		fallback := "usr/lib/os-release"
		if fallbackContent, fallbackErr := c.readFile(fallback); !errors.Is(fallbackErr, fs.ErrNotExist) {
			name, content, err = fallback, fallbackContent, fallbackErr
		}
	}
	if err != nil {
		return nil, nil, err
	}

	values := make(map[string]string)
	number := 0
	for line := range strings.Lines(content) {
		number++
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, quoted, ok := strings.Cut(line, "=")
		value, balanced := unquote(quoted)
		if !ok || !balanced || !isVariableName(key) {
			invalidLines = append(invalidLines, fmt.Errorf("/%s:%d: invalid line %q", name, number, line))
			continue
		}
		values[key] = value
	}

	info := OS{ID: values["ID"], VersionID: values["VERSION_ID"], Name: values["PRETTY_NAME"]}
	if info.Name == "" {
		info.Name = values["NAME"]
	}
	if info.ID == "" && info.Name == "" {
		return nil, invalidLines, pathError(name, errors.New("no ID or name"))
	}
	return &info, invalidLines, nil
}

// isVariableName reports whether s consists of the characters allowed in the
// name of a shell variable.
func isVariableName(s string) bool {
	return s != "" && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") == ""
}

// unquote returns the value of an os-release assignment, which follows the
// quoting rules of the shell. It reports whether the quotes are balanced.
func unquote(s string) (string, bool) {
	if s == "" || (s[0] != '"' && s[0] != '\'') {
		return s, true
	}
	quote := s[0]
	var value strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == quote:
			return value.String(), i == len(s)-1
		case quote == '"' && s[i] == '\\' && i+1 < len(s) && strings.IndexByte("\"$\\`", s[i+1]) >= 0:
			i++
		}
		value.WriteByte(s[i])
	}
	return "", false
}

func (c *Collector) readBootTime() (*time.Time, error) {
	name := "proc/stat"
	content, err := c.readFile(name)
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(content) {
		value, ok := strings.CutPrefix(line, "btime ")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		seconds, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return nil, pathError(name, fmt.Errorf("invalid btime %q", value))
		}
		bootTime := time.Unix(seconds, 0).UTC()
		return &bootTime, nil
	}
	return nil, pathError(name, errors.New("no btime"))
}

// readTimezone returns the name of the time zone, which only the target of the
// /etc/localtime link tells. Without that file, the C library uses UTC.
func (c *Collector) readTimezone() (string, error) {
	name := "etc/localtime"
	info, err := fs.Lstat(c.fsys, name)
	if errors.Is(err, fs.ErrNotExist) {
		return "UTC", nil
	}
	if err != nil {
		return "", pathError(name, err)
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return "", pathError(name, errors.New("not a symbolic link, so the name of the time zone is unknown"))
	}
	target, err := fs.ReadLink(c.fsys, name)
	if err != nil {
		return "", pathError(name, err)
	}
	_, zone, _ := strings.Cut(target, "/zoneinfo/")
	if zone == "" {
		return "", pathError(name, fmt.Errorf("unexpected link target %q", target))
	}
	file := strings.TrimPrefix(target, "/")
	if !path.IsAbs(target) {
		file = path.Join(path.Dir(name), target)
	}
	// The C library falls back to UTC if the target is missing.
	if _, err := fs.Stat(c.fsys, file); errors.Is(err, fs.ErrNotExist) {
		return "", pathError(name, fmt.Errorf("link target %q does not exist", target))
	}
	return zone, nil
}

func (c *Collector) readCPU() (*CPU, error) {
	name := "proc/cpuinfo"
	content, err := c.readFile(name)
	if err != nil {
		return nil, err
	}
	var cpu CPU
	for line := range strings.Lines(content) {
		key, value, _ := strings.Cut(line, ":")
		switch strings.TrimSpace(key) {
		case "processor":
			cpu.Count++
		case "model name":
			cpu.Model = strings.TrimSpace(value)
		}
	}
	if cpu.Count == 0 {
		return nil, pathError(name, errors.New("no processors"))
	}
	return &cpu, nil
}

func (c *Collector) readMemory() (*Memory, error) {
	name := "proc/meminfo"
	content, err := c.readFile(name)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string)
	for line := range strings.Lines(content) {
		key, value, _ := strings.Cut(line, ":")
		values[key] = strings.TrimSpace(value)
	}
	total, err := kilobytes(values, "MemTotal")
	if err != nil {
		return nil, pathError(name, err)
	}
	swap, err := kilobytes(values, "SwapTotal")
	if err != nil {
		return nil, pathError(name, err)
	}
	return &Memory{TotalBytes: total, SwapBytes: swap}, nil
}

// kilobytes returns the value of key in bytes. The kernel writes "kB" for
// units of 1024 bytes.
func kilobytes(values map[string]string, key string) (uint64, error) {
	value, ok := values[key]
	if !ok {
		return 0, fmt.Errorf("no %s", key)
	}
	digits, ok := strings.CutSuffix(value, " kB")
	n, err := strconv.ParseUint(digits, 10, 64)
	if !ok || err != nil {
		return 0, fmt.Errorf("invalid %s %q", key, value)
	}
	return n * 1024, nil
}

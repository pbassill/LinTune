// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Package is one installed package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	// Component is where it came from: main, restricted, universe or
	// multiverse of the Ubuntu archive, third-party for another repository,
	// or local when no configured repository offers it.
	Component string `json:"component,omitempty"`
	// Source is the source package it was built from, and its version,
	// which is what security advisories name.
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// Account is a local account.
type Account struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

// Inventory is what the agent reports about its system. It describes the
// machine and never its users' activity.
type Inventory struct {
	Facts    map[string]any `json:"facts"`
	Packages []Package      `json:"packages"`
}

func readKV(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[k] = strings.Trim(v, `"'`)
	}
	return out
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func utsString(a [65]int8) string {
	var b strings.Builder
	for _, c := range a {
		if c == 0 {
			break
		}
		b.WriteByte(byte(c))
	}
	return b.String()
}

func memTotalKB() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "MemTotal:") {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 {
				n, _ := strconv.ParseInt(fields[1], 10, 64)
				return n
			}
		}
	}
	return 0
}

func cpuModel() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), ":"); ok && strings.TrimSpace(k) == "model name" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func uptimeSeconds() int64 {
	s := readTrim("/proc/uptime")
	if f := strings.Fields(s); len(f) > 0 {
		v, _ := strconv.ParseFloat(f[0], 64)
		return int64(v)
	}
	return 0
}

// secureBoot reads the SecureBoot EFI variable: true, false, or nil when the
// machine did not boot through UEFI.
func secureBoot() any {
	matches, _ := filepath.Glob("/sys/firmware/efi/efivars/SecureBoot-*")
	if len(matches) == 0 {
		return nil
	}
	b, err := os.ReadFile(matches[0])
	if err != nil || len(b) < 5 {
		return nil
	}
	return b[4] == 1
}

// dpkgPackages parses the dpkg status database.
func dpkgPackages(path string) []Package {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Package
	var cur Package
	installed := false
	flush := func() {
		if installed && cur.Name != "" {
			if cur.Source == "" {
				cur.Source = cur.Name
			}
			if cur.SourceVersion == "" {
				cur.SourceVersion = cur.Version
			}
			out = append(out, cur)
		}
		cur, installed = Package{}, false
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "Package: "):
			cur.Name = strings.TrimPrefix(line, "Package: ")
		case strings.HasPrefix(line, "Version: "):
			cur.Version = strings.TrimPrefix(line, "Version: ")
		case strings.HasPrefix(line, "Source: "):
			// "Source: name" or "Source: name (version)" when they differ.
			src := strings.TrimPrefix(line, "Source: ")
			if n, v, ok := strings.Cut(src, " ("); ok {
				cur.Source, cur.SourceVersion = n, strings.TrimSuffix(v, ")")
			} else {
				cur.Source = src
			}
		case strings.HasPrefix(line, "Architecture: "):
			cur.Arch = strings.TrimPrefix(line, "Architecture: ")
		case strings.HasPrefix(line, "Status: "):
			installed = strings.HasSuffix(line, " installed")
		}
	}
	flush()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func localAccounts() []Account { return readAccounts("/etc/passwd") }

// readAccounts parses a passwd file.
func readAccounts(path string) []Account {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Account
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(p[2])
		gid, _ := strconv.Atoi(p[3])
		out = append(out, Account{Name: p[0], UID: uid, GID: gid, Home: p[5], Shell: p[6]})
	}
	return out
}

// listeningPorts reads TCP sockets in the LISTEN state from /proc.
func listeningPorts() []map[string]any {
	var out []map[string]any
	seen := map[string]bool{}
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			addr, portHex, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			port, err := strconv.ParseUint(portHex, 16, 16)
			if err != nil {
				continue
			}
			scope := "local"
			if strings.Trim(addr, "0") == "" {
				scope = "all"
			} else if addr != "0100007F" && addr != "00000000000000000000000001000000" {
				scope = "address"
			}
			key := strconv.FormatUint(port, 10) + scope
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, map[string]any{"port": port, "protocol": "tcp", "scope": scope})
		}
		f.Close()
	}
	return out
}

func interfaces() []map[string]any {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []map[string]any
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		var addrs []string
		if as, err := i.Addrs(); err == nil {
			for _, a := range as {
				addrs = append(addrs, a.String())
			}
		}
		out = append(out, map[string]any{"name": i.Name, "mac": i.HardwareAddr.String(), "addresses": addrs, "up": i.Flags&net.FlagUp != 0})
	}
	return out
}

// blockDevices reports disks and whether volumes are encrypted.
func blockDevices() any {
	out, err := exec.Command("lsblk", "--json", "--bytes", "-o", "NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT").Output()
	if err != nil {
		return nil
	}
	var v any
	if json.Unmarshal(out, &v) != nil {
		return nil
	}
	return v
}

// classify guesses whether the system is a workstation or a server from the
// presence of a desktop. Administrators can override it.
func classify(pkgs []Package) string {
	for _, p := range pkgs {
		if p.Name == "gnome-shell" || strings.HasPrefix(p.Name, "ubuntu-desktop") {
			return "workstation"
		}
	}
	return "server"
}

// CollectInventory gathers facts about this system.
func CollectInventory() Inventory {
	osr := readKV("/etc/os-release")
	var uts syscall.Utsname
	_ = syscall.Uname(&uts)
	hostname, _ := os.Hostname()
	pkgs := dpkgPackages("/var/lib/dpkg/status")
	classifyComponents(pkgs, "/var/lib/apt/lists", aptHelperCat)
	_, rebootRequired := os.Stat("/var/run/reboot-required")
	facts := map[string]any{
		"collected_at":     time.Now().UTC().Format(time.RFC3339),
		"agent_version":    Version,
		"hostname":         hostname,
		"machine_id":       readTrim("/etc/machine-id"),
		"os_id":            osr["ID"],
		"os_name":          osr["NAME"],
		"os_version":       osr["VERSION_ID"],
		"os_pretty":        osr["PRETTY_NAME"],
		"os_codename":      osr["VERSION_CODENAME"],
		"kernel":           utsString(uts.Release),
		"architecture":     runtime.GOARCH,
		"cpu_model":        cpuModel(),
		"cpu_count":        runtime.NumCPU(),
		"memory_kb":        memTotalKB(),
		"uptime_seconds":   uptimeSeconds(),
		"secure_boot":      secureBoot(),
		"reboot_required":  rebootRequired == nil,
		"class":            classify(pkgs),
		"block_devices":    blockDevices(),
		"interfaces":       interfaces(),
		"listening_ports":  listeningPorts(),
		"local_accounts":   localAccounts(),
		"package_count":    len(pkgs),
		"product_serial":   readTrim("/sys/class/dmi/id/product_serial"),
		"product_name":     readTrim("/sys/class/dmi/id/product_name"),
		"vendor":           readTrim("/sys/class/dmi/id/sys_vendor"),
		"services":         services(),
		"apt_sources":      aptSources(),
		"management_tools": managementTools(pkgs),
		"managed_files":    managedFiles("/etc"),
	}
	return Inventory{Facts: facts, Packages: pkgs}
}

// EnrolmentFacts is the small set of facts sent with an enrolment request.
func EnrolmentFacts() map[string]any {
	inv := CollectInventory()
	keep := []string{"hostname", "machine_id", "os_id", "os_name", "os_version", "os_pretty", "kernel", "architecture", "class", "agent_version", "product_serial"}
	out := map[string]any{}
	for _, k := range keep {
		out[k] = inv.Facts[k]
	}
	return out
}

// componentRank orders the Ubuntu archive's components, best first.
var componentRank = map[string]int{"main": 1, "restricted": 2, "universe": 3, "multiverse": 4}

// aptHelperCat reads a package list in whatever compression apt stored it.
func aptHelperCat(path string) ([]byte, error) {
	return exec.Command("/usr/lib/apt/apt-helper", "cat-file", path).Output()
}

// classifyComponents finds, for each installed package, which part of the
// archive it comes from, by reading apt's own lists. The component is in a
// list's file name (host_path_dists_suite_component_binary-arch_Packages).
func classifyComponents(pkgs []Package, listsDir string, cat func(string) ([]byte, error)) {
	files, _ := filepath.Glob(filepath.Join(listsDir, "*_Packages*"))
	ubuntu := map[string]string{}
	other := map[string]bool{}
	for _, f := range files {
		base := filepath.Base(f)
		parts := strings.Split(base, "_")
		bin := -1
		for i, p := range parts {
			if strings.HasPrefix(p, "binary-") {
				bin = i
			}
		}
		if bin < 2 {
			continue
		}
		host := parts[0]
		comp := parts[bin-1]
		archive := (host == "ubuntu.com" || strings.HasSuffix(host, ".ubuntu.com")) && componentRank[comp] > 0
		data, err := cat(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "Package: ") {
				continue
			}
			name := strings.TrimPrefix(line, "Package: ")
			if !archive {
				other[name] = true
				continue
			}
			if old, ok := ubuntu[name]; !ok || componentRank[comp] < componentRank[old] {
				ubuntu[name] = comp
			}
		}
	}
	if len(files) == 0 {
		return
	}
	for i := range pkgs {
		switch c, ok := ubuntu[pkgs[i].Name]; {
		case ok:
			pkgs[i].Component = c
		case other[pkgs[i].Name]:
			pkgs[i].Component = "third-party"
		default:
			pkgs[i].Component = "local"
		}
	}
}

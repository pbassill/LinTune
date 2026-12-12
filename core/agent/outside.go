// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// What the package database does not show: firmware, the services listening
// on the network and the packages they come from, and software installed by
// other means. All of it needs root to see completely, so the applier
// collects it with the other privileged facts and the fetcher forwards it.

// FirmwareDevice is one device fwupd knows, and any update it offers.
type FirmwareDevice struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Vendor      string `json:"vendor,omitempty"`
	Version     string `json:"version,omitempty"`
	Updatable   bool   `json:"updatable"`
	NeedsReboot bool   `json:"needs_reboot,omitempty"`
	Update      string `json:"update,omitempty"` // the newest version on offer
}

// FirmwareFacts is the firmware inventory.
type FirmwareFacts struct {
	Available bool             `json:"available"` // fwupd is installed and answered
	Devices   []FirmwareDevice `json:"devices"`
}

// Listener is a process listening on a TCP port, and the package it is from.
type Listener struct {
	Port    uint64 `json:"port"`
	Scope   string `json:"scope"` // all, address or local
	Process string `json:"process,omitempty"`
	Exe     string `json:"exe,omitempty"`
	Package string `json:"package,omitempty"`
}

// OtherSoftware is software the package database does not record.
type OtherSoftware struct {
	Type    string `json:"type"` // pip, npm, gem, composer, snap, flatpak, container, unknown
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Path    string `json:"path,omitempty"`
}

const maxOtherSoftware = 2000

type fwJSON struct {
	Devices []struct {
		DeviceID string   `json:"DeviceId"`
		Name     string   `json:"Name"`
		Vendor   string   `json:"Vendor"`
		Version  string   `json:"Version"`
		Flags    []string `json:"Flags"`
		Releases []struct {
			Version string `json:"Version"`
		} `json:"Releases"`
	} `json:"Devices"`
}

func parseFirmwareDevices(out string) []FirmwareDevice {
	var j fwJSON
	if json.Unmarshal([]byte(out), &j) != nil {
		return nil
	}
	var devs []FirmwareDevice
	for _, d := range j.Devices {
		if d.DeviceID == "" {
			continue
		}
		fd := FirmwareDevice{ID: d.DeviceID, Name: d.Name, Vendor: d.Vendor, Version: d.Version}
		for _, f := range d.Flags {
			switch f {
			case "updatable", "updatable-hidden":
				fd.Updatable = true
			case "needs-reboot":
				fd.NeedsReboot = true
			}
		}
		if len(d.Releases) > 0 {
			fd.Update = d.Releases[0].Version
		}
		devs = append(devs, fd)
	}
	return devs
}

// firmwareFacts asks fwupd for the devices and the updates on offer, from
// the metadata the last patching run fetched.
func firmwareFacts(run Runner) *FirmwareFacts {
	if _, err := os.Stat("/usr/bin/fwupdmgr"); err != nil {
		return &FirmwareFacts{Devices: []FirmwareDevice{}}
	}
	out, err := run("", "fwupdmgr", "get-devices", "--json")
	if err != nil {
		return &FirmwareFacts{Devices: []FirmwareDevice{}}
	}
	ff := &FirmwareFacts{Available: true, Devices: parseFirmwareDevices(out)}
	if ff.Devices == nil {
		ff.Devices = []FirmwareDevice{}
	}
	// Exit status 2 means no updates; the output is then not JSON.
	if up, err := run("", "fwupdmgr", "get-updates", "--json"); err == nil {
		offers := map[string]string{}
		for _, d := range parseFirmwareDevices(up) {
			offers[d.ID] = d.Update
		}
		for i := range ff.Devices {
			if v := offers[ff.Devices[i].ID]; v != "" && v != ff.Devices[i].Version {
				ff.Devices[i].Update = v
			} else {
				ff.Devices[i].Update = ""
			}
		}
	} else {
		for i := range ff.Devices {
			ff.Devices[i].Update = ""
		}
	}
	return ff
}

// dpkgOwners maps each path the package database records to its package.
func dpkgOwners(root string) map[string]string {
	owners := map[string]string{}
	files, _ := filepath.Glob(filepath.Join(root, "var/lib/dpkg/info/*.list"))
	for _, f := range files {
		pkg := strings.TrimSuffix(filepath.Base(f), ".list")
		pkg, _, _ = strings.Cut(pkg, ":") // name:arch for multi-arch packages
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			owners[sc.Text()] = pkg
		}
		fh.Close()
	}
	return owners
}

// socketInodes reads the inodes of TCP sockets in the listening state. The
// applier runs in a network namespace of its own, so the host's sockets are
// read through process 1, which is in the host's namespace.
func socketInodes(root string) map[string]Listener {
	out := map[string]Listener{}
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(root, "proc/1/net", name))
		if err != nil {
			if f, err = os.Open(filepath.Join(root, "proc/net", name)); err != nil {
				continue
			}
		}
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 || fields[3] != "0A" {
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
			out[fields[9]] = Listener{Port: port, Scope: scope}
		}
		f.Close()
	}
	return out
}

// listeners finds the process behind each listening socket and the package
// its program comes from, so that a vulnerability can be told apart from one
// in software that is merely installed.
func listeners(root string, owners map[string]string) []Listener {
	socks := socketInodes(root)
	found := map[string]bool{}
	var out []Listener
	procs, _ := filepath.Glob(filepath.Join(root, "proc/[0-9]*"))
	for _, pd := range procs {
		fds, err := os.ReadDir(filepath.Join(pd, "fd"))
		if err != nil {
			continue
		}
		var exe, comm string
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(pd, "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			l, ok := socks[inode]
			if !ok || found[inode] {
				continue
			}
			if exe == "" {
				exe, _ = os.Readlink(filepath.Join(pd, "exe"))
				exe = strings.TrimSuffix(exe, " (deleted)")
				b, _ := os.ReadFile(filepath.Join(pd, "comm"))
				comm = strings.TrimSpace(string(b))
			}
			found[inode] = true
			l.Exe, l.Process = exe, comm
			l.Package = owners[exe]
			if l.Package == "" && strings.HasPrefix(exe, "/usr/") {
				// Merged /usr: the database may record /bin or /sbin.
				l.Package = owners[strings.TrimPrefix(exe, "/usr")]
			}
			out = append(out, l)
		}
	}
	// Sockets whose process could not be seen (another namespace).
	for inode, l := range socks {
		if !found[inode] {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Scope < out[j].Scope
	})
	// One entry per port and scope.
	uniq := out[:0]
	for i, l := range out {
		if i > 0 && l.Port == out[i-1].Port && l.Scope == out[i-1].Scope {
			continue
		}
		uniq = append(uniq, l)
	}
	return uniq
}

var (
	metaNameRE    = regexp.MustCompile(`(?m)^Name:\s*(.+?)\s*$`)
	metaVersionRE = regexp.MustCompile(`(?m)^Version:\s*(.+?)\s*$`)
	yamlVersionRE = regexp.MustCompile(`(?m)^version:\s*['"]?([^'"\n]+?)['"]?\s*$`)
)

// otherSoftware lists what was installed by other means than the package
// database: language packages installed system-wide, snaps, Flatpaks,
// container images, and programs placed by hand under /opt and /usr/local.
func otherSoftware(root string, owners map[string]string) []OtherSoftware {
	var out []OtherSoftware
	add := func(o OtherSoftware) {
		if len(out) < maxOtherSoftware {
			out = append(out, o)
		}
	}
	at := func(p string) string { return filepath.Join(root, p) }
	strip := func(p string) string { return "/" + strings.TrimPrefix(strings.TrimPrefix(p, root), "/") }

	// Python: dist-info directories that no package owns.
	for _, pat := range []string{"usr/local/lib/python3*/dist-packages/*.dist-info", "usr/local/lib/python3*/site-packages/*.dist-info",
		"usr/lib/python3/dist-packages/*.dist-info"} {
		dirs, _ := filepath.Glob(at(pat))
		for _, d := range dirs {
			if owners[strip(d)] != "" {
				continue
			}
			b, err := os.ReadFile(filepath.Join(d, "METADATA"))
			if err != nil {
				continue
			}
			n, v := metaNameRE.FindSubmatch(b), metaVersionRE.FindSubmatch(b)
			if n == nil {
				continue
			}
			o := OtherSoftware{Type: "pip", Name: string(n[1]), Path: strip(d)}
			if v != nil {
				o.Version = string(v[1])
			}
			add(o)
		}
	}
	// npm: global modules that no package owns.
	for _, pat := range []string{"usr/local/lib/node_modules/*/package.json", "usr/local/lib/node_modules/@*/*/package.json",
		"usr/lib/node_modules/*/package.json", "usr/lib/node_modules/@*/*/package.json"} {
		files, _ := filepath.Glob(at(pat))
		for _, f := range files {
			if owners[strip(f)] != "" {
				continue
			}
			var pj struct{ Name, Version string }
			if b, err := os.ReadFile(f); err != nil || json.Unmarshal(b, &pj) != nil || pj.Name == "" {
				continue
			}
			add(OtherSoftware{Type: "npm", Name: pj.Name, Version: pj.Version, Path: strip(filepath.Dir(f))})
		}
	}
	// Ruby gems installed with gem, named name-version.gemspec.
	for _, pat := range []string{"var/lib/gems/*/specifications/*.gemspec", "usr/local/lib/ruby/gems/*/specifications/*.gemspec"} {
		files, _ := filepath.Glob(at(pat))
		for _, f := range files {
			if owners[strip(f)] != "" {
				continue
			}
			base := strings.TrimSuffix(filepath.Base(f), ".gemspec")
			i := strings.LastIndex(base, "-")
			if i <= 0 {
				continue
			}
			add(OtherSoftware{Type: "gem", Name: base[:i], Version: base[i+1:], Path: strip(f)})
		}
	}
	// Composer packages installed globally for root.
	for _, f := range []string{"root/.config/composer/vendor/composer/installed.json", "root/.composer/vendor/composer/installed.json"} {
		b, err := os.ReadFile(at(f))
		if err != nil {
			continue
		}
		var inst struct {
			Packages []struct{ Name, Version string } `json:"packages"`
		}
		if json.Unmarshal(b, &inst) != nil {
			var old []struct{ Name, Version string }
			if json.Unmarshal(b, &old) != nil {
				continue
			}
			inst.Packages = old
		}
		for _, p := range inst.Packages {
			add(OtherSoftware{Type: "composer", Name: p.Name, Version: p.Version, Path: "/" + f})
		}
	}
	// Snaps: the version from each current revision's metadata.
	snaps, _ := filepath.Glob(at("snap/*/current"))
	for _, s := range snaps {
		name := filepath.Base(filepath.Dir(s))
		if name == "bin" {
			continue
		}
		o := OtherSoftware{Type: "snap", Name: name, Path: strip(filepath.Dir(s))}
		if b, err := os.ReadFile(filepath.Join(s, "meta/snap.yaml")); err == nil {
			if m := yamlVersionRE.FindSubmatch(b); m != nil {
				o.Version = string(m[1])
			}
		}
		add(o)
	}
	// Flatpaks installed system-wide: the branch is the closest to a version.
	apps, _ := filepath.Glob(at("var/lib/flatpak/app/*/current"))
	for _, a := range apps {
		target, _ := os.Readlink(a) // arch/branch
		add(OtherSoftware{Type: "flatpak", Name: filepath.Base(filepath.Dir(a)), Version: filepath.Base(target), Path: strip(filepath.Dir(a))})
	}
	// Container images held by Docker and by Podman.
	if b, err := os.ReadFile(at("var/lib/docker/image/overlay2/repositories.json")); err == nil {
		var r struct {
			Repositories map[string]map[string]string `json:"Repositories"`
		}
		if json.Unmarshal(b, &r) == nil {
			var names []string
			for _, tags := range r.Repositories {
				for ref, id := range tags {
					if !strings.Contains(ref, "@") {
						names = append(names, ref+" "+id)
					}
				}
			}
			sort.Strings(names)
			for _, n := range names {
				ref, id, _ := strings.Cut(n, " ")
				add(OtherSoftware{Type: "container", Name: ref, Version: id, Path: "docker"})
			}
		}
	}
	if b, err := os.ReadFile(at("var/lib/containers/storage/overlay-images/images.json")); err == nil {
		var imgs []struct {
			ID    string   `json:"id"`
			Names []string `json:"names"`
		}
		if json.Unmarshal(b, &imgs) == nil {
			for _, im := range imgs {
				for _, n := range im.Names {
					add(OtherSoftware{Type: "container", Name: n, Version: "sha256:" + im.ID, Path: "podman"})
				}
			}
		}
	}
	// Programs placed by hand: executables in /usr/local that no package
	// owns, and directories under /opt that no package created.
	for _, dir := range []string{"usr/local/bin", "usr/local/sbin"} {
		entries, _ := os.ReadDir(at(dir))
		for _, e := range entries {
			p := filepath.Join(at(dir), e.Name())
			fi, err := os.Stat(p)
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 || owners[strip(p)] != "" {
				continue
			}
			add(OtherSoftware{Type: "unknown", Name: e.Name(), Path: strip(p)})
		}
	}
	opt, _ := os.ReadDir(at("opt"))
	for _, e := range opt {
		p := filepath.Join(at("opt"), e.Name())
		if !e.IsDir() || owners[strip(p)] != "" {
			continue
		}
		add(OtherSoftware{Type: "unknown", Name: e.Name(), Path: strip(p)})
	}
	if out == nil {
		out = []OtherSoftware{}
	}
	return out
}

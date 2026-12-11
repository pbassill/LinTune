// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Discovery facts: what an existing system already has, so that it can be
// adopted. The fetcher collects what an unprivileged account can read; the
// applier collects what only root can read (privileged.go). Neither collects
// file contents, keystrokes, browsing or location: only configuration.

const (
	maxManagedFiles  = 500
	maxScannedFiles  = 20000
	managedFileLimit = 64 * 1024
)

// services lists systemd services with their enablement and whether each is
// running. It returns nil where systemd is not running.
func services() []map[string]any {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return nil
	}
	running := map[string]bool{}
	if out, err := exec.Command("systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if f := strings.Fields(line); len(f) > 0 {
				running[f[0]] = true
			}
		}
	}
	out, err := exec.Command("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager").Output()
	if err != nil {
		return nil
	}
	var list []map[string]any
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.Contains(f[0], "@.") {
			continue
		}
		list = append(list, map[string]any{"name": f[0], "state": f[1], "running": running[f[0]]})
	}
	return list
}

// aptSources lists the package repositories configured, in both the
// one-line and the deb822 formats.
func aptSources() []map[string]any {
	var list []map[string]any
	files := []string{"/etc/apt/sources.list"}
	for _, pat := range []string{"/etc/apt/sources.list.d/*.list", "/etc/apt/sources.list.d/*.sources"} {
		m, _ := filepath.Glob(pat)
		files = append(files, m...)
	}
	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		if strings.HasSuffix(file, ".sources") {
			for _, stanza := range strings.Split(string(b), "\n\n") {
				kv := map[string]string{}
				for _, line := range strings.Split(stanza, "\n") {
					if k, v, ok := strings.Cut(line, ":"); ok && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, " ") {
						kv[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
					}
				}
				if kv["uris"] == "" || strings.EqualFold(kv["enabled"], "no") || !strings.Contains(kv["types"], "deb") {
					continue
				}
				list = append(list, map[string]any{"file": file, "uri": kv["uris"], "suites": kv["suites"], "components": kv["components"], "signed_by": kv["signed-by"] != ""})
			}
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 3 || f[0] != "deb" {
				continue
			}
			signed := false
			i := 1
			if strings.HasPrefix(f[1], "[") {
				for ; i < len(f); i++ {
					if strings.Contains(f[i], "signed-by=") {
						signed = true
					}
					if strings.HasSuffix(f[i], "]") {
						i++
						break
					}
				}
			}
			if i+1 >= len(f) {
				continue
			}
			list = append(list, map[string]any{"file": file, "uri": f[i], "suites": f[i+1], "components": strings.Join(f[i+2:], " "), "signed_by": signed})
		}
	}
	return list
}

// managementTools reports other configuration management and endpoint tools
// present, by package and by configuration, since LinTune must not fight them.
func managementTools(pkgs []Package) []map[string]string {
	installed := map[string]bool{}
	for _, p := range pkgs {
		installed[p.Name] = true
	}
	checks := []struct{ tool, pkg, path string }{
		{"Ansible", "ansible", "/etc/ansible"},
		{"Ansible", "ansible-core", ""},
		{"Puppet", "puppet-agent", "/etc/puppetlabs"},
		{"Puppet", "puppet", "/etc/puppet"},
		{"Salt", "salt-minion", "/etc/salt/minion"},
		{"Chef", "chef", "/etc/chef/client.rb"},
		{"cloud-init", "cloud-init", ""},
		{"Landscape", "landscape-client", "/etc/landscape/client.conf"},
		{"Microsoft Intune", "intune-portal", ""},
		{"Microsoft Defender for Endpoint", "mdatp", ""},
		{"Wazuh agent", "wazuh-agent", "/var/ossec/etc/ossec.conf"},
		{"osquery", "osquery", ""},
		{"Canonical Livepatch", "", "/var/snap/canonical-livepatch"},
	}
	seen := map[string]bool{}
	var out []map[string]string
	for _, c := range checks {
		evidence := ""
		if c.pkg != "" && installed[c.pkg] {
			evidence = "package " + c.pkg
		} else if c.path != "" {
			if _, err := os.Stat(c.path); err == nil {
				evidence = c.path
			}
		}
		if evidence == "" || seen[c.tool] {
			continue
		}
		seen[c.tool] = true
		entry := map[string]string{"tool": c.tool, "evidence": evidence}
		if c.tool == "cloud-init" {
			if _, err := os.Stat("/etc/cloud/cloud-init.disabled"); err == nil {
				entry["state"] = "disabled"
			}
		}
		out = append(out, entry)
	}
	return out
}

var managedMarkers = []struct {
	tool string
	re   *regexp.Regexp
}{
	{"Ansible", regexp.MustCompile(`(?i)ansible managed`)},
	{"Puppet", regexp.MustCompile(`(?i)(managed|generated) by puppet`)},
	{"Salt", regexp.MustCompile(`(?i)(managed by salt|salt managed|this file is managed by salt)`)},
	{"Chef", regexp.MustCompile(`(?i)(generated|managed) by chef`)},
	{"cloud-init", regexp.MustCompile(`(?i)(generated|written) by cloud-init|generated from information provided by the datasource`)},
	{"Landscape", regexp.MustCompile(`(?i)managed by landscape`)},
	{"LinTune", regexp.MustCompile(`(?i)managed by lintune`)},
}

// managedFiles finds files under /etc that declare themselves managed by a
// tool, from their first two kilobytes. It reads only what is world-readable.
func managedFiles(root string) []map[string]string {
	var out []map[string]string
	scanned := 0
	deadline := time.Now().Add(20 * time.Second)
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if strings.Count(strings.TrimPrefix(path, root), "/") > 6 {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || len(out) >= maxManagedFiles || scanned >= maxScannedFiles || time.Now().After(deadline) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > managedFileLimit || info.Mode().Perm()&0o004 == 0 {
			return nil
		}
		scanned++
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		head := make([]byte, 2048)
		n, _ := f.Read(head)
		f.Close()
		for _, m := range managedMarkers {
			if m.re.Match(head[:n]) {
				out = append(out, map[string]string{"path": path, "tool": m.tool})
				break
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i]["path"] < out[j]["path"] })
	return out
}

// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/pbassill/lintune/core/catalogue"
	"github.com/pbassill/lintune/core/resources"
)

// item is one setting in force, with its catalogue entry.
type item struct {
	def *catalogue.Setting
	val resources.SettingValue
}

func (i item) text() string { return catalogue.Text(i.val.Value) }

func (i item) boolean() bool { return i.text() == "true" }

func (i item) list() []string {
	var l []string
	_ = json.Unmarshal(i.val.Value, &l)
	return l
}

// fileSpec is a file a provider manages. Content nil means LinTune writes
// nothing there: the file is removed, or the block taken out.
type fileSpec struct {
	Path    string
	Content []byte
	Mode    os.FileMode
	// Block: LinTune owns only a delimited block within a file it did not
	// create, because the subsystem has no directory for drop-ins.
	Block bool
	// Distro: a whole file the distribution ships, kept and put back when
	// LinTune no longer manages it.
	Distro bool
}

// provider puts one kind of setting into effect and reads it back.
type provider struct {
	// files renders the files for the settings it enforces.
	files func(e *cfgEngine, enforce []item) []fileSpec
	// validate checks the files once written; an error withdraws them.
	validate func(e *cfgEngine, enforce []item) error
	// activate makes the subsystem take up the change.
	activate func(e *cfgEngine, enforce []item) error
	// live applies what is not a file (a service's state, the time zone).
	live func(e *cfgEngine, it item) (bool, error)
	// current reads the value in force, as text comparable with desired.
	current func(e *cfgEngine, it item) (string, bool)
	// desired is the value as current reports it, where it differs from text.
	desired func(it item) string
	// applicable says whether the subsystem is present at all.
	applicable func(e *cfgEngine, it item) (bool, string)
	// guard: a change could cut the system off, so it is provisional.
	guard bool
}

const lintuneBegin = "# BEGIN LinTune: managed block, changes made here are overwritten"
const lintuneEnd = "# END LinTune"

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func sortItems(l []item) []item {
	sort.Slice(l, func(a, b int) bool { return l[a].def.ID < l[b].def.ID })
	return l
}

// parseKV reads "key = value" or "key value" lines, the last one winning.
func parseKV(data []byte, sep string) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var k, v string
		if sep == "=" {
			var ok bool
			k, v, ok = strings.Cut(line, "=")
			if !ok {
				k, v = line, "" // a bare flag
				out[strings.TrimSpace(k)] = "\x01"
				continue
			}
		} else {
			f := strings.Fields(line)
			k = f[0]
			v = strings.Join(f[1:], " ")
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

// iniValues reads a systemd configuration file and its drop-ins, the last
// value of each Section/Key winning.
func (e *cfgEngine) iniValues(main string) map[string]string {
	out := map[string]string{}
	files := []string{main}
	for _, dir := range []string{"/usr/lib/systemd/" + filepath.Base(main) + ".d", filepath.Dir(main) + "/" + filepath.Base(main) + ".d"} {
		m, _ := filepath.Glob(e.path(dir + "/*.conf"))
		sort.Strings(m)
		files = append(files, m...)
	}
	for i, f := range files {
		if i == 0 {
			f = e.path(f)
		}
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		section := ""
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || line[0] == '#' || line[0] == ';' {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = line[1 : len(line)-1]
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok {
				out[section+"/"+strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return out
}

func iniText(it item) string {
	switch it.def.Type {
	case "bool":
		return yesno(it.boolean())
	case "list":
		return strings.Join(it.list(), " ")
	}
	return it.text()
}

// iniProvider manages a drop-in for a systemd component's configuration.
func iniProvider(main, dropin, unit string, guard bool) provider {
	return provider{
		guard: guard,
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			if len(enforce) == 0 {
				return []fileSpec{{Path: dropin}}
			}
			sections := map[string][]string{}
			var order []string
			for _, it := range sortItems(enforce) {
				sec, key, _ := strings.Cut(it.def.Key, "/")
				if _, ok := sections[sec]; !ok {
					order = append(order, sec)
				}
				sections[sec] = append(sections[sec], key+"="+iniText(it))
			}
			var b strings.Builder
			b.WriteString(managedHeader)
			for _, sec := range order {
				b.WriteString("[" + sec + "]\n" + strings.Join(sections[sec], "\n") + "\n")
			}
			return []fileSpec{{Path: dropin, Content: []byte(b.String()), Mode: 0o644}}
		},
		activate: func(e *cfgEngine, enforce []item) error {
			if e.active(unit) {
				_, err := e.run("systemctl", "restart", unit)
				return err
			}
			return nil
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			v, ok := e.iniValues(main)[it.def.Key]
			return v, ok
		},
		desired: iniText,
	}
}

// providers, by the name the catalogue gives them.
var providers = map[string]provider{
	"sysctl": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			path := "/etc/sysctl.d/zz-lintune.conf" // read last, so that it is not overridden
			if len(enforce) == 0 {
				return []fileSpec{{Path: path}}
			}
			var b strings.Builder
			b.WriteString(managedHeader)
			for _, it := range sortItems(enforce) {
				for _, k := range it.def.Keys {
					fmt.Fprintf(&b, "%s = %s\n", k, sysctlText(it))
				}
			}
			return []fileSpec{{Path: path, Content: []byte(b.String()), Mode: 0o644}}
		},
		validate: func(e *cfgEngine, enforce []item) error {
			if !e.live() {
				return nil
			}
			for _, it := range enforce {
				for _, k := range it.def.Keys {
					if _, err := e.hostRun("sysctl", "-n", k); err != nil {
						return fmt.Errorf("%s is not supported by this kernel", k)
					}
				}
			}
			return nil
		},
		activate: func(e *cfgEngine, enforce []item) error {
			if len(enforce) == 0 {
				return nil // values return to the defaults at the next start
			}
			_, err := e.hostRun("sysctl", "-p", "/etc/sysctl.d/zz-lintune.conf")
			return err
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			vals := e.sysctlValues(it.def.Keys)
			seen := ""
			for _, k := range it.def.Keys {
				v, ok := vals[k]
				if !ok {
					return "", false
				}
				if seen != "" && v != seen {
					return "mixed (" + strings.Join(sortedValues(vals), ", ") + ")", true
				}
				seen = v
			}
			return seen, seen != ""
		},
		desired: sysctlText,
	},
	"modprobe": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			path := "/etc/modprobe.d/lintune.conf"
			var b strings.Builder
			b.WriteString(managedHeader)
			n := 0
			for _, it := range sortItems(enforce) {
				if it.boolean() {
					fmt.Fprintf(&b, "install %s /bin/false\nblacklist %s\n", it.def.Key, it.def.Key)
					n++
				}
			}
			if n == 0 {
				return []fileSpec{{Path: path}}
			}
			return []fileSpec{{Path: path, Content: []byte(b.String()), Mode: 0o644}}
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			files, _ := filepath.Glob(e.path("/etc/modprobe.d/*.conf"))
			for _, f := range files {
				data, _ := os.ReadFile(f)
				for _, line := range strings.Split(string(data), "\n") {
					fl := strings.Fields(line)
					if len(fl) >= 3 && fl[0] == "install" && modName(fl[1]) == modName(it.def.Key) && (fl[2] == "/bin/false" || fl[2] == "/bin/true") {
						return "true", true
					}
				}
			}
			return "false", true
		},
	},
	"sshd": {
		guard: true,
		applicable: func(e *cfgEngine, it item) (bool, string) {
			if _, err := os.Stat(e.path("/etc/ssh/sshd_config")); err != nil {
				return false, "no SSH server is installed"
			}
			return true, ""
		},
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			// After LinTune's SSH policy (10-lintune.conf), so that the policy
			// always wins, and before files the distribution adds, so that a
			// setting is not overridden: sshd takes the first value it reads.
			path := "/etc/ssh/sshd_config.d/20-lintune-settings.conf"
			if len(enforce) == 0 {
				return []fileSpec{{Path: path}}
			}
			var b strings.Builder
			b.WriteString(managedHeader)
			for _, it := range sortItems(enforce) {
				fmt.Fprintf(&b, "%s %s\n", it.def.Key, sshText(it))
			}
			return []fileSpec{{Path: path, Content: []byte(b.String()), Mode: 0o644}}
		},
		validate: func(e *cfgEngine, enforce []item) error {
			if !e.live() {
				return nil
			}
			_ = os.MkdirAll("/run/sshd", 0o755)
			_, err := e.run("sshd", "-t")
			return err
		},
		activate: func(e *cfgEngine, enforce []item) error {
			if e.systemd() {
				_, err := e.run("systemctl", "try-reload-or-restart", "ssh.service")
				return err
			}
			return nil
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			v, ok := e.sshdEffective()[strings.ToLower(it.def.Key)]
			return v, ok
		},
		desired: func(it item) string { return strings.ToLower(sshText(it)) },
	},
	"journald": iniProvider("/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/60-lintune.conf", "systemd-journald.service", false),
	"resolved": iniProvider("/etc/systemd/resolved.conf", "/etc/systemd/resolved.conf.d/60-lintune.conf", "systemd-resolved.service", true),
	"ntp": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			chrony, timesyncd := "/etc/chrony/sources.d/lintune.sources", "/etc/systemd/timesyncd.conf.d/60-lintune.conf"
			if len(enforce) == 0 {
				return []fileSpec{{Path: chrony}, {Path: timesyncd}}
			}
			servers := enforce[0].list()
			if e.has("/usr/sbin/chronyd") {
				var b strings.Builder
				b.WriteString(managedHeader)
				for _, s := range servers {
					b.WriteString("server " + s + " iburst\n")
				}
				return []fileSpec{{Path: chrony, Content: []byte(b.String()), Mode: 0o644}, {Path: timesyncd}}
			}
			return []fileSpec{{Path: timesyncd, Content: []byte(managedHeader + "[Time]\nNTP=" + strings.Join(servers, " ") + "\n"), Mode: 0o644}, {Path: chrony}}
		},
		activate: func(e *cfgEngine, enforce []item) error {
			if e.has("/usr/sbin/chronyd") {
				if e.live() {
					_, err := e.run("chronyc", "reload", "sources")
					return err
				}
				return nil
			}
			if e.active("systemd-timesyncd.service") {
				_, err := e.run("systemctl", "restart", "systemd-timesyncd.service")
				return err
			}
			return nil
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			if e.has("/usr/sbin/chronyd") {
				data, err := os.ReadFile(e.path("/etc/chrony/sources.d/lintune.sources"))
				if err != nil {
					return "", false
				}
				var s []string
				for _, l := range strings.Split(string(data), "\n") {
					if f := strings.Fields(l); len(f) >= 2 && f[0] == "server" {
						s = append(s, f[1])
					}
				}
				return strings.Join(s, " "), true
			}
			v, ok := e.iniValues("/etc/systemd/timesyncd.conf")["Time/NTP"]
			return v, ok
		},
		desired: func(it item) string { return strings.Join(it.list(), " ") },
	},
	"timezone": {
		live: func(e *cfgEngine, it item) (bool, error) {
			if cur, _ := tzCurrent(e, it); cur == it.text() {
				return false, nil
			}
			if _, err := os.Stat(e.path("/usr/share/zoneinfo/" + it.text())); err != nil || strings.Contains(it.text(), "..") {
				return false, fmt.Errorf("%s is not a time zone this system knows", it.text())
			}
			if e.live() {
				_, err := e.run("timedatectl", "set-timezone", it.text())
				return err == nil, err
			}
			_ = os.Remove(e.path("/etc/localtime"))
			return true, os.Symlink("/usr/share/zoneinfo/"+it.text(), e.path("/etc/localtime"))
		},
		current: tzCurrent,
	},
	"logindefs": blockProvider("/etc/login.defs", " "),
	"pwquality": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			path := "/etc/security/pwquality.conf.d/60-lintune.conf"
			if len(enforce) == 0 {
				return []fileSpec{{Path: path}}
			}
			return []fileSpec{{Path: path, Content: []byte(managedHeader + kvLines(enforce, "pwquality")), Mode: 0o644}}
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			vals := map[string]string{}
			files := []string{e.path("/etc/security/pwquality.conf")}
			m, _ := filepath.Glob(e.path("/etc/security/pwquality.conf.d/*.conf"))
			sort.Strings(m)
			for _, f := range append(files, m...) {
				data, _ := os.ReadFile(f)
				for k, v := range parseKV(data, "=") {
					vals[k] = v
				}
			}
			return flagText(it, vals)
		},
		desired: func(it item) string { return it.text() },
	},
	"faillock": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			var keys []item
			enabled := false
			for _, it := range enforce {
				if it.def.Key == "enabled" {
					enabled = it.boolean()
				} else {
					keys = append(keys, it)
				}
			}
			out := []fileSpec{{Path: "/etc/security/faillock.conf", Block: true}}
			if len(keys) > 0 {
				out[0].Content = []byte(kvLines(keys, "faillock"))
			}
			if enabled {
				out = append(out, fileSpec{Path: "/usr/share/pam-configs/lintune-faillock", Content: []byte(pamFaillock), Mode: 0o644},
					fileSpec{Path: "/usr/share/pam-configs/lintune-faillock-notify", Content: []byte(pamFaillockNotify), Mode: 0o644})
			}
			return out
		},
		activate: func(e *cfgEngine, enforce []item) error {
			enabled := false
			for _, it := range enforce {
				if it.def.Key == "enabled" && it.boolean() {
					enabled = true
				}
			}
			if !e.live() && !e.testRun {
				return nil
			}
			if enabled {
				if _, err := e.run("pam-auth-update", "--package", "--enable", "lintune-faillock", "lintune-faillock-notify"); err != nil {
					return err
				}
				data, _ := os.ReadFile(e.path("/etc/pam.d/common-auth"))
				if !strings.Contains(string(data), "pam_faillock.so preauth") || !strings.Contains(string(data), "pam_faillock.so authfail") {
					_, _ = e.run("pam-auth-update", "--package", "--remove", "lintune-faillock", "lintune-faillock-notify")
					return errors.New("pam-auth-update did not place pam_faillock in common-auth; it was withdrawn")
				}
				return nil
			}
			if data, _ := os.ReadFile(e.path("/etc/pam.d/common-auth")); strings.Contains(string(data), "pam_faillock.so") {
				_, err := e.run("pam-auth-update", "--package", "--remove", "lintune-faillock", "lintune-faillock-notify")
				return err
			}
			return nil
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			if it.def.Key == "enabled" {
				data, err := os.ReadFile(e.path("/etc/pam.d/common-auth"))
				if err != nil {
					return "", false
				}
				return fmt.Sprint(strings.Contains(string(data), "pam_faillock.so")), true
			}
			data, _ := os.ReadFile(e.path("/etc/security/faillock.conf"))
			return flagText(it, parseKV(data, "="))
		},
		desired: func(it item) string { return it.text() },
	},
	"sudoers": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			path := "/etc/sudoers.d/zz-lintune-defaults"
			if len(enforce) == 0 {
				return []fileSpec{{Path: path}}
			}
			var b strings.Builder
			b.WriteString(managedHeader)
			for _, it := range sortItems(enforce) {
				b.WriteString(sudoLine(it) + "\n")
			}
			return []fileSpec{{Path: path, Content: []byte(b.String()), Mode: 0o440}}
		},
		validate: func(e *cfgEngine, enforce []item) error {
			if !e.live() && !e.testRun {
				return nil
			}
			_, err := e.run("visudo", "-c", "-f", e.path("/etc/sudoers.d/zz-lintune-defaults"))
			if err != nil && len(enforce) == 0 {
				return nil
			}
			return err
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			files := []string{e.path("/etc/sudoers")}
			m, _ := filepath.Glob(e.path("/etc/sudoers.d/*"))
			sort.Strings(m)
			cur, found := "", false
			for _, f := range append(files, m...) {
				data, _ := os.ReadFile(f)
				for _, line := range strings.Split(string(data), "\n") {
					line = strings.TrimSpace(line)
					if !strings.HasPrefix(line, "Defaults") || strings.HasPrefix(line, "Defaults:") || strings.HasPrefix(line, "Defaults>") || strings.HasPrefix(line, "Defaults@") {
						continue
					}
					for _, opt := range strings.Split(strings.TrimSpace(strings.TrimPrefix(line, "Defaults")), ",") {
						opt = strings.TrimSpace(opt)
						k, v, hasV := strings.Cut(opt, "=")
						switch {
						case k == it.def.Key && hasV:
							cur, found = strings.Trim(v, `"`), true
						case k == it.def.Key:
							cur, found = "true", true
						case k == "!"+it.def.Key:
							cur, found = map[bool]string{true: "false", false: "none"}[it.def.Type == "bool"], true
						}
					}
				}
			}
			return cur, found
		},
		desired: func(it item) string { return it.text() },
	},
	"apt": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			path := "/etc/apt/apt.conf.d/61lintune-updates" // 60lintune is the bootstrap's, which trusts the LinTune repository
			if len(enforce) == 0 {
				return []fileSpec{{Path: path}}
			}
			c := managedHeader + "// Updates come through LinTune's daily patching, from the snapshot it names.\nAPT::Periodic::Unattended-Upgrade \"0\";\n"
			if enforce[0].text() == "unattended" {
				c = managedHeader + "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
			}
			return []fileSpec{{Path: path, Content: []byte(c), Mode: 0o644}}
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			if !e.live() {
				return "", false
			}
			out, err := e.run("apt-config", "dump", "APT::Periodic::Unattended-Upgrade")
			if err != nil {
				return "", false
			}
			if strings.Contains(out, `"1"`) {
				return "unattended", true
			}
			return "lintune", true
		},
	},
	"firewall": {
		guard: true,
		applicable: func(e *cfgEngine, it item) (bool, string) {
			if !e.has("/usr/sbin/nft") && !e.testRun {
				return false, "nftables is not installed"
			}
			return true, ""
		},
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			path := "/etc/lintune/firewall.nft"
			byKey := map[string]item{}
			for _, it := range enforce {
				byKey[it.def.Key] = it
			}
			if en, ok := byKey["enabled"]; !ok || !en.boolean() {
				return []fileSpec{{Path: path}}
			}
			return []fileSpec{{Path: path, Content: []byte(nftRules(byKey)), Mode: 0o600}}
		},
		validate: func(e *cfgEngine, enforce []item) error {
			if !e.has("/etc/lintune/firewall.nft") || (!e.live() && !e.testRun) {
				return nil
			}
			_, err := e.hostRun("nft", "-c", "-f", "/etc/lintune/firewall.nft")
			return err
		},
		activate: func(e *cfgEngine, enforce []item) error {
			if !e.live() && !e.testRun {
				return nil
			}
			if e.has("/etc/lintune/firewall.nft") {
				if _, err := e.hostRun("nft", "-f", "/etc/lintune/firewall.nft"); err != nil {
					return err
				}
				if e.systemd() {
					_, _ = e.run("systemctl", "enable", "lintune-firewall.service")
				}
				return nil
			}
			if e.systemd() {
				_, _ = e.run("systemctl", "disable", "lintune-firewall.service")
			}
			if _, err := e.hostRun("nft", "list", "table", "inet", "lintune"); err == nil {
				_, err = e.hostRun("nft", "delete", "table", "inet", "lintune")
				return err
			}
			return nil
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			if !e.live() && !e.testRun {
				return "", false
			}
			out, err := e.hostRun("nft", "list", "chain", "inet", "lintune", "input")
			switch it.def.Key {
			case "enabled":
				return fmt.Sprint(err == nil), true
			case "inbound":
				if err != nil {
					return "accept", true
				}
				if strings.Contains(out, "policy drop") {
					return "drop", true
				}
				return "accept", true
			}
			// Rules and logging: the file loaded is LinTune's own, checked by
			// its content; see the file comparison.
			return "", false
		},
	},
	"audit": {
		applicable: func(e *cfgEngine, it item) (bool, string) {
			if !e.has("/usr/sbin/auditctl") && !e.has("/sbin/auditctl") {
				return false, "auditd is not installed: assign it as a required application"
			}
			return true, ""
		},
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			rules, final := "/etc/audit/rules.d/60-lintune.rules", "/etc/audit/rules.d/99-lintune-finalize.rules"
			var sets []string
			immutable := false
			for _, it := range enforce {
				if it.def.Key == "rulesets" {
					sets = it.list()
				} else if it.def.Key == "immutable" {
					immutable = it.boolean()
				}
			}
			out := []fileSpec{{Path: rules}, {Path: final}}
			if len(sets) > 0 {
				out[0].Content = []byte(auditRules(sets))
				out[0].Mode = 0o640
			}
			if immutable {
				out[1].Content = []byte(managedHeader + "-e 2\n")
				out[1].Mode = 0o640
			}
			return out
		},
		activate: func(e *cfgEngine, enforce []item) error {
			if !e.live() {
				return nil
			}
			_, err := e.run("augenrules", "--load")
			return err
		},
	},
	"coredump": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			limits, cd := "/etc/security/limits.d/60-lintune.conf", "/etc/systemd/coredump.conf.d/60-lintune.conf"
			if len(enforce) == 0 || enforce[0].boolean() {
				return []fileSpec{{Path: limits}, {Path: cd}}
			}
			return []fileSpec{{Path: limits, Content: []byte(managedHeader + "* hard core 0\n"), Mode: 0o644},
				{Path: cd, Content: []byte(managedHeader + "[Coredump]\nStorage=none\nProcessSizeMax=0\n"), Mode: 0o644}}
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			data, _ := os.ReadFile(e.path("/etc/security/limits.d/60-lintune.conf"))
			if strings.Contains(string(data), "hard core 0") && e.iniValues("/etc/systemd/coredump.conf")["Coredump/Storage"] == "none" {
				return "false", true
			}
			return "true", true
		},
	},
	"fstab": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			spec := fileSpec{Path: "/etc/fstab", Block: true}
			if len(enforce) > 0 && enforce[0].boolean() {
				spec.Content = []byte("tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0\n")
			}
			return []fileSpec{spec}
		},
		validate: func(e *cfgEngine, enforce []item) error {
			if !e.live() {
				return nil
			}
			_, err := e.run("findmnt", "--verify", "--tab-file", "/etc/fstab")
			return err
		},
		activate: func(e *cfgEngine, enforce []item) error {
			if !e.live() || len(enforce) == 0 || !enforce[0].boolean() {
				return nil
			}
			_, err := e.hostRun("mount", "-o", "remount,nodev,nosuid,noexec", "/dev/shm")
			return err
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			if !e.live() {
				return "", false
			}
			out, err := e.hostRun("findmnt", "-no", "OPTIONS", "/dev/shm")
			if err != nil {
				return "", false
			}
			o := "," + strings.TrimSpace(out) + ","
			return fmt.Sprint(strings.Contains(o, ",nodev,") && strings.Contains(o, ",nosuid,") && strings.Contains(o, ",noexec,")), true
		},
	},
	"tmpmount": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			unit, drop := "/etc/systemd/system/tmp.mount", "/etc/systemd/system/tmp.mount.d/60-lintune.conf"
			if len(enforce) == 0 || !enforce[0].boolean() {
				return []fileSpec{{Path: drop}}
			}
			specs := []fileSpec{{Path: drop, Content: []byte(managedHeader + "[Mount]\nOptions=mode=1777,strictatime,nosuid,nodev,noexec,size=50%\n"), Mode: 0o644}}
			if !e.has(unit) && !e.has("/usr/lib/systemd/system/tmp.mount") {
				if data, err := os.ReadFile(e.path("/usr/share/systemd/tmp.mount")); err == nil {
					specs = append(specs, fileSpec{Path: unit, Content: data, Mode: 0o644})
				}
			}
			return specs
		},
		activate: func(e *cfgEngine, enforce []item) error {
			if !e.systemd() {
				return nil
			}
			_, _ = e.run("systemctl", "daemon-reload")
			if len(enforce) > 0 && enforce[0].boolean() {
				_, err := e.run("systemctl", "enable", "tmp.mount")
				return err
			}
			return nil
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			if !e.systemd() {
				return "", false
			}
			out, _ := e.run("findmnt", "-no", "FSTYPE,OPTIONS", "/tmp")
			return fmt.Sprint(strings.HasPrefix(out, "tmpfs") && strings.Contains(out, "noexec")), true
		},
	},
	"service": {
		live: func(e *cfgEngine, it item) (bool, error) {
			if !e.systemd() {
				return false, nil
			}
			changed := false
			want := it.text()
			for _, u := range it.def.Units {
				st := e.unitState(u)
				if st == "" || st == want {
					continue
				}
				var err error
				switch want {
				case "masked":
					_, err = e.run("systemctl", "mask", "--now", u)
				case "disabled":
					if st == "masked" {
						_, err = e.run("systemctl", "unmask", u)
					}
					if err == nil {
						_, err = e.run("systemctl", "disable", "--now", u)
					}
				case "enabled":
					if st == "masked" {
						_, err = e.run("systemctl", "unmask", u)
					}
					if err == nil {
						_, err = e.run("systemctl", "enable", "--now", u)
					}
				}
				if err != nil {
					return changed, err
				}
				changed = true
			}
			return changed, nil
		},
		applicable: func(e *cfgEngine, it item) (bool, string) {
			if !e.systemd() {
				return false, "systemd is not running"
			}
			for _, u := range it.def.Units {
				if e.unitState(u) != "" {
					return true, ""
				}
			}
			return false, "not installed"
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			worst := ""
			for _, u := range it.def.Units {
				st := e.unitState(u)
				if st == "" {
					continue
				}
				// The least strict state of any of its units is the service's.
				if worst == "" || it.def.Stricter(jsonString(st), jsonString(worst)) > 0 {
					worst = st
				}
			}
			return worst, worst != ""
		},
	},
	"banner": {
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			set := map[string][]byte{}
			for _, it := range enforce {
				set[it.def.Key] = []byte(it.text())
			}
			var out []fileSpec
			for _, s := range catalogue.All() {
				if s.Provider == "banner" {
					// Not managed: the distribution's own text is put back.
					out = append(out, fileSpec{Path: s.Key, Content: set[s.Key], Mode: 0o644, Distro: true})
				}
			}
			return out
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			data, err := os.ReadFile(e.path(it.def.Key))
			return string(data), err == nil
		},
	},
	"dconf": {
		applicable: func(e *cfgEngine, it item) (bool, string) {
			if !e.has("/usr/bin/dconf") {
				return false, "no desktop (dconf is not installed)"
			}
			return true, ""
		},
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			db, locks, profile := "/etc/dconf/db/local.d/60-lintune", "/etc/dconf/db/local.d/locks/60-lintune", "/etc/dconf/profile/user"
			if len(enforce) == 0 || !e.has("/usr/bin/dconf") {
				return []fileSpec{{Path: db}, {Path: locks}}
			}
			sections := map[string][]string{}
			var order, lockKeys []string
			for _, it := range sortItems(enforce) {
				for _, k := range it.def.Keys {
					sec, key := filepath.Dir(k), filepath.Base(k)
					if _, ok := sections[sec]; !ok {
						order = append(order, sec)
					}
					sections[sec] = append(sections[sec], key+"="+dconfText(it))
					lockKeys = append(lockKeys, "/"+k)
				}
			}
			var b strings.Builder
			b.WriteString(managedHeader)
			for _, sec := range order {
				b.WriteString("[" + sec + "]\n" + strings.Join(sections[sec], "\n") + "\n")
			}
			specs := []fileSpec{{Path: db, Content: []byte(b.String()), Mode: 0o644},
				{Path: locks, Content: []byte(managedHeader + strings.Join(lockKeys, "\n") + "\n"), Mode: 0o644}}
			// The system database is read only if the profile names it.
			if data, err := os.ReadFile(e.path(profile)); err != nil || !strings.Contains(string(data), "system-db:local") {
				specs = append(specs, fileSpec{Path: profile, Content: []byte("user-db:user\nsystem-db:local\n"), Mode: 0o644, Distro: true})
			}
			return specs
		},
		activate: func(e *cfgEngine, enforce []item) error {
			if !e.live() || !e.has("/usr/bin/dconf") {
				return nil
			}
			_, err := e.run("dconf", "update")
			return err
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			data, err := os.ReadFile(e.path("/etc/dconf/db/local.d/60-lintune"))
			if err != nil {
				return "", false
			}
			want := dconfText(it)
			key := filepath.Base(it.def.Keys[0])
			for _, l := range strings.Split(string(data), "\n") {
				if k, v, ok := strings.Cut(l, "="); ok && k == key {
					if v == want {
						return it.text(), true
					}
					return v, true
				}
			}
			return "", false
		},
		desired: func(it item) string { return it.text() },
	},
	"check": {
		current: func(e *cfgEngine, it item) (string, bool) {
			switch it.def.Key {
			case "apparmor":
				data, err := os.ReadFile(e.path("/sys/module/apparmor/parameters/enabled"))
				if err != nil {
					return "false", true
				}
				return fmt.Sprint(strings.TrimSpace(string(data)) == "Y"), true
			case "secure_boot":
				m, _ := filepath.Glob(e.path("/sys/firmware/efi/efivars/SecureBoot-*"))
				if len(m) == 0 {
					return "false", true // not started through UEFI, or no Secure Boot variable
				}
				data, err := os.ReadFile(m[0])
				if err != nil || len(data) == 0 {
					return "", false
				}
				return fmt.Sprint(data[len(data)-1] == 1), true
			}
			return "", false
		},
	},
}

func tzCurrent(e *cfgEngine, it item) (string, bool) {
	l, err := os.Readlink(e.path("/etc/localtime"))
	if err != nil {
		return "", false
	}
	_, z, ok := strings.Cut(l, "zoneinfo/")
	return z, ok
}

func jsonString(s string) json.RawMessage { b, _ := json.Marshal(s); return b }

func sortedValues(m map[string]string) []string {
	var out []string
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

func modName(s string) string { return strings.ReplaceAll(s, "-", "_") }

func sysctlText(it item) string {
	if it.def.Type == "bool" {
		if it.boolean() {
			return "1"
		}
		return "0"
	}
	return it.text()
}

func sshText(it item) string {
	switch it.def.Type {
	case "bool":
		return yesno(it.boolean())
	case "enum":
		if m, ok := it.def.Map[it.text()]; ok {
			return m
		}
	}
	return it.text()
}

func dconfText(it item) string {
	switch it.def.Type {
	case "bool":
		b := it.boolean()
		if it.def.Invert {
			b = !b
		}
		return fmt.Sprint(b)
	case "int":
		if it.def.DconfType != "" {
			return it.def.DconfType + " " + it.text()
		}
	case "string", "enum":
		return "'" + strings.ReplaceAll(it.text(), "'", "") + "'"
	}
	return it.text()
}

// flags are written as a bare word when on, and left out when off.
var flags = map[string]map[string]bool{
	"pwquality": {"enforce_for_root": true},
	"faillock":  {"even_deny_root": true, "audit": true, "silent": true},
}

func kvLines(l []item, prov string) string {
	var b strings.Builder
	for _, it := range sortItems(l) {
		switch {
		case flags[prov][it.def.Key]:
			if it.boolean() {
				b.WriteString(it.def.Key + "\n")
			}
		case it.def.Type == "bool":
			fmt.Fprintf(&b, "%s = %d\n", it.def.Key, map[bool]int{true: 1, false: 0}[it.boolean()])
		default:
			fmt.Fprintf(&b, "%s = %s\n", it.def.Key, it.text())
		}
	}
	return b.String()
}

func flagText(it item, vals map[string]string) (string, bool) {
	v, ok := vals[it.def.Key]
	if it.def.Type == "bool" {
		if flags[it.def.Provider][it.def.Key] {
			return fmt.Sprint(ok && v == "\x01"), true
		}
		if !ok {
			return "", false
		}
		return fmt.Sprint(v == "1"), true
	}
	return v, ok
}

func sudoLine(it item) string {
	switch {
	case it.def.Type == "bool" && it.boolean():
		return "Defaults " + it.def.Key
	case it.def.Type == "bool":
		return "Defaults !" + it.def.Key
	case it.text() == "none":
		return "Defaults !" + it.def.Key
	case it.def.Type == "int":
		return "Defaults " + it.def.Key + "=" + it.text()
	}
	return "Defaults " + it.def.Key + "=\"" + it.text() + "\""
}

// blockProvider manages a block of "KEY value" lines at the end of a file
// with no drop-in directory, where a later definition overrides an earlier.
func blockProvider(path, sep string) provider {
	return provider{
		files: func(e *cfgEngine, enforce []item) []fileSpec {
			spec := fileSpec{Path: path, Block: true}
			if len(enforce) > 0 {
				var b strings.Builder
				for _, it := range sortItems(enforce) {
					b.WriteString(it.def.Key + sep + it.text() + "\n")
				}
				spec.Content = []byte(b.String())
			}
			return []fileSpec{spec}
		},
		current: func(e *cfgEngine, it item) (string, bool) {
			data, err := os.ReadFile(e.path(path))
			if err != nil {
				return "", false
			}
			v, ok := parseKV(data, " ")[it.def.Key]
			return v, ok
		},
	}
}

const pamFaillock = `Name: LinTune: lock an account after repeated failed sign-ins
Default: no
Priority: 0
Auth-Type: Primary
Auth:
	[default=die] pam_faillock.so authfail
	sufficient pam_faillock.so authsucc
Account-Type: Primary
Account:
	required pam_faillock.so
`

const pamFaillockNotify = `Name: LinTune: refuse a locked account before asking for its password
Default: no
Priority: 1024
Auth-Type: Primary
Auth:
	requisite pam_faillock.so preauth
`

// nftRules renders LinTune's firewall table. The file replaces the table in
// one transaction, so that a rule set is never half loaded.
func nftRules(byKey map[string]item) string {
	policy := "drop"
	if it, ok := byKey["inbound"]; ok {
		policy = it.text()
	}
	var rules []catalogue.Rule
	if it, ok := byKey["rules"]; ok {
		_ = json.Unmarshal(it.val.Value, &rules)
	}
	var b strings.Builder
	b.WriteString(managedHeader)
	b.WriteString("# Loaded at start by lintune-firewall.service. Every rule that opens a port carries its reason.\n")
	b.WriteString("table inet lintune\ndelete table inet lintune\ntable inet lintune {\n\tchain input {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook input priority filter; policy %s;\n", policy)
	b.WriteString("\t\tct state established,related accept\n\t\tct state invalid drop\n\t\tiifname \"lo\" accept\n")
	b.WriteString("\t\tip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } limit rate 20/second accept\n")
	b.WriteString("\t\tip6 nexthdr ipv6-icmp accept\n")
	b.WriteString("\t\tudp sport 67 udp dport 68 accept comment \"DHCP replies\"\n\t\tudp sport 547 udp dport 546 accept comment \"DHCPv6 replies\"\n")
	for _, r := range rules {
		port := fmt.Sprint(r.Port)
		if r.To != 0 {
			port = fmt.Sprintf("%d-%d", r.Port, r.To)
		}
		src := ""
		if r.From != "" {
			fam := "ip"
			if strings.Contains(r.From, ":") {
				fam = "ip6"
			}
			src = fam + " saddr " + r.From + " "
		}
		fmt.Fprintf(&b, "\t\t%s%s dport %s accept comment \"%s\"\n", src, r.Proto, port, r.Reason)
	}
	if it, ok := byKey["log"]; ok && it.boolean() {
		b.WriteString("\t\tlimit rate 10/minute log prefix \"lintune refused: \"\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// auditRules renders LinTune's library of audit rules.
func auditRules(sets []string) string {
	arches := []string{"b64"}
	if runtime.GOARCH == "amd64" {
		arches = append(arches, "b32")
	}
	sys := func(calls, extra, key string) string {
		var out string
		for _, a := range arches {
			out += fmt.Sprintf("-a always,exit -F arch=%s -S %s%s -k %s\n", a, calls, extra, key)
		}
		return out
	}
	user := " -F auid>=1000 -F auid!=unset"
	lib := map[string]string{
		"time-change": sys("adjtimex,settimeofday,clock_settime", "", "time-change") + "-w /etc/localtime -p wa -k time-change\n",
		"identity":    "-w /etc/group -p wa -k identity\n-w /etc/passwd -p wa -k identity\n-w /etc/gshadow -p wa -k identity\n-w /etc/shadow -p wa -k identity\n-w /etc/security/opasswd -p wa -k identity\n",
		"network": sys("sethostname,setdomainname", "", "system-locale") + "-w /etc/issue -p wa -k system-locale\n-w /etc/issue.net -p wa -k system-locale\n" +
			"-w /etc/hosts -p wa -k system-locale\n-w /etc/hostname -p wa -k system-locale\n-w /etc/netplan/ -p wa -k system-locale\n",
		"mac-policy":  "-w /etc/apparmor/ -p wa -k MAC-policy\n-w /etc/apparmor.d/ -p wa -k MAC-policy\n",
		"logins":      "-w /var/log/lastlog -p wa -k logins\n-w /var/run/faillock -p wa -k logins\n",
		"session":     "-w /var/run/utmp -p wa -k session\n-w /var/log/wtmp -p wa -k session\n-w /var/log/btmp -p wa -k session\n",
		"permissions": sys("chmod,fchmod,fchmodat", user, "perm_mod") + sys("chown,fchown,lchown,fchownat", user, "perm_mod") + sys("setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr", user, "perm_mod"),
		"access":      sys("creat,open,openat,truncate,ftruncate", " -F exit=-EACCES"+user, "access") + sys("creat,open,openat,truncate,ftruncate", " -F exit=-EPERM"+user, "access"),
		"mounts":      sys("mount", user, "mounts"),
		"deletion":    sys("rename,unlink,unlinkat,renameat", user, "delete"),
		"sudoers":     "-w /etc/sudoers -p wa -k scope\n-w /etc/sudoers.d -p wa -k scope\n",
		"sudo-log":    "-w /var/log/sudo.log -p wa -k sudo_log_file\n",
		"modules":     sys("init_module,finit_module,delete_module", "", "kernel_modules") + "-w /usr/bin/kmod -p x -k kernel_modules\n",
	}
	sorted := append([]string(nil), sets...)
	sort.Strings(sorted)
	var b strings.Builder
	b.WriteString(managedHeader)
	for _, s := range sorted {
		b.WriteString("## " + s + "\n" + lib[s])
	}
	return b.String()
}

// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The desktop session's settings: GNOME's settings through the dconf system
// databases, the default applications, the applications that start at login,
// and the system's language and keyboard.

const (
	dconfLocal      = "/etc/dconf/db/local.d/60-lintune"
	dconfLocalLocks = "/etc/dconf/db/local.d/locks/60-lintune"
	dconfGDM        = "/etc/dconf/db/gdm.d/60-lintune"
	dconfGDMLocks   = "/etc/dconf/db/gdm.d/locks/60-lintune"
	dconfProfile    = "/etc/dconf/profile/user"
	lockPrefsID     = "desktop.lock_preferences"
	prefsLocked     = "# The desktop preferences are locked.\n"
	mimeappsList    = "/etc/xdg/mimeapps.list"
	autostartDir    = "/etc/xdg/autostart"
	localeFile      = "/etc/default/locale"
	cupsBrowsedConf = "/etc/cups/cups-browsed.conf"
	nextcloudID     = "com.nextcloud.desktopclient.nextcloud.desktop"
	nextcloudServer = "desktop.nextcloud_server"
	keyboardFile    = "/etc/default/keyboard"
)

func init() {
	providers["dconf"] = dconfProvider
	providers["mimeapps"] = mimeappsProvider
	providers["autostart"] = autostartProvider
	providers["locale"] = localeProvider
	providers["cupsbrowsed"] = cupsBrowsedProvider
}

// dconfKey splits a catalogue key into its database and its path: keys for
// the login screen are written "gdm:" and the path.
func dconfKey(k string) (db, path string) {
	if p, ok := strings.CutPrefix(k, "gdm:"); ok {
		return "gdm", p
	}
	return "local", k
}

// gvString is a string in GVariant's text form.
func gvString(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// dconfText is a setting's value in GVariant's text form.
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
		v := it.text()
		if it.def.DconfType == "uri" {
			v = "file://" + v
		}
		return gvString(v)
	case "list":
		l := it.list()
		if it.def.DconfType == "xkb" {
			if len(l) == 0 {
				return "@a(ss) []"
			}
			parts := make([]string, len(l))
			for i, x := range l {
				parts[i] = "('xkb', " + gvString(x) + ")"
			}
			return "[" + strings.Join(parts, ", ") + "]"
		}
		if len(l) == 0 {
			return "@as []"
		}
		parts := make([]string, len(l))
		for i, x := range l {
			parts[i] = gvString(x)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return it.text()
}

// dconfValue reads one key from a keyfile of LinTune's.
func dconfValue(data []byte, path string) (string, bool) {
	sec, key := filepath.Dir(path), filepath.Base(path)
	cur := ""
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			cur = l[1 : len(l)-1]
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok && cur == sec && k == key {
			return v, true
		}
	}
	return "", false
}

var dconfProvider = provider{
	applicable: func(e *cfgEngine, it item) (bool, string) {
		if !e.has("/usr/bin/dconf") {
			return false, "no desktop (dconf is not installed)"
		}
		for _, k := range it.def.Keys {
			if db, _ := dconfKey(k); db == "gdm" && !e.has("/etc/dconf/profile/gdm") {
				return false, "no login screen (GDM is not installed)"
			}
		}
		return true, ""
	},
	files: func(e *cfgEngine, enforce []item) []fileSpec {
		none := []fileSpec{{Path: dconfLocal}, {Path: dconfLocalLocks}, {Path: dconfGDM}, {Path: dconfGDMLocks}}
		if len(enforce) == 0 || !e.has("/usr/bin/dconf") {
			return none
		}
		lock := false
		for _, it := range enforce {
			if it.def.ID == lockPrefsID {
				lock = it.boolean()
			}
		}
		type db struct {
			sections map[string][]string
			order    []string
			locks    []string
		}
		dbs := map[string]*db{"local": {sections: map[string][]string{}}, "gdm": {sections: map[string][]string{}}}
		for _, it := range sortItems(enforce) {
			for _, k := range it.def.Keys {
				name, path := dconfKey(k)
				d := dbs[name]
				sec, key := filepath.Dir(path), filepath.Base(path)
				if _, ok := d.sections[sec]; !ok {
					d.order = append(d.order, sec)
				}
				d.sections[sec] = append(d.sections[sec], key+"="+dconfText(it))
				// Security settings are always locked; preferences only when
				// the policy says so.
				if !it.def.Preference || lock {
					d.locks = append(d.locks, "/"+path)
				}
			}
		}
		render := func(d *db, file, lockFile, marker string) []fileSpec {
			if len(d.order) == 0 {
				return []fileSpec{{Path: file}, {Path: lockFile}}
			}
			var b strings.Builder
			b.WriteString(managedHeader)
			for _, sec := range d.order {
				b.WriteString("[" + sec + "]\n" + strings.Join(d.sections[sec], "\n") + "\n")
			}
			out := []fileSpec{{Path: file, Content: []byte(b.String()), Mode: 0o644}}
			if len(d.locks) == 0 && marker == "" {
				return append(out, fileSpec{Path: lockFile})
			}
			return append(out, fileSpec{Path: lockFile, Content: []byte(managedHeader + marker + strings.Join(d.locks, "\n") + "\n"), Mode: 0o644})
		}
		marker := ""
		if lock {
			marker = prefsLocked
		}
		specs := render(dbs["local"], dconfLocal, dconfLocalLocks, marker)
		specs = append(specs, render(dbs["gdm"], dconfGDM, dconfGDMLocks, "")...)
		// The system database is read only if the profile names it. The
		// login screen's profile is GDM's own, which names its database.
		if data, err := os.ReadFile(e.path(dconfProfile)); err != nil || !strings.Contains(string(data), "system-db:local") {
			specs = append(specs, fileSpec{Path: dconfProfile, Content: []byte("user-db:user\nsystem-db:local\n"), Mode: 0o644, Distro: true})
		}
		return specs
	},
	activate: func(e *cfgEngine, enforce []item) error {
		if !e.live() || !e.has("/usr/bin/dconf") {
			return nil
		}
		if _, err := e.run("dconf", "update"); err != nil {
			return err
		}
		// dconf writes the compiled databases under the applier's umask;
		// everyone's session must be able to read them.
		for _, db := range []string{"/etc/dconf/db/local", "/etc/dconf/db/gdm"} {
			if fi, err := os.Stat(e.path(db)); err == nil && fi.Mode().IsRegular() {
				_ = os.Chmod(e.path(db), 0o644)
			}
		}
		return nil
	},
	current: func(e *cfgEngine, it item) (string, bool) {
		if it.def.ID == lockPrefsID {
			if _, err := os.Stat(e.path(dconfLocal)); err != nil {
				return "", false
			}
			locks, _ := os.ReadFile(e.path(dconfLocalLocks))
			return fmt.Sprint(bytes.Contains(locks, []byte(prefsLocked))), true
		}
		name, path := dconfKey(it.def.Keys[0])
		file := dconfLocal
		if name == "gdm" {
			file = dconfGDM
		}
		data, err := os.ReadFile(e.path(file))
		if err != nil {
			return "", false
		}
		v, ok := dconfValue(data, path)
		if !ok {
			return "", false
		}
		if v == dconfText(it) {
			return it.text(), true
		}
		return v, true
	},
	desired: func(it item) string { return it.text() },
}

// listText is a list setting as text, in a stable order, so that the value
// LinTune wants and the value in force can be compared.
func listText(l []string) string {
	s := append([]string(nil), l...)
	sort.Strings(s)
	return strings.Join(s, "\n")
}

// The default applications, which GIO reads from /etc/xdg ahead of the
// distribution's own list. They are where a desktop starts: a person may
// choose otherwise for themselves.
var mimeappsProvider = provider{
	files: func(e *cfgEngine, enforce []item) []fileSpec {
		for _, it := range enforce {
			var b strings.Builder
			b.WriteString(managedHeader + "[Default Applications]\n")
			for _, x := range it.list() {
				b.WriteString(x + ";\n")
			}
			return []fileSpec{{Path: mimeappsList, Content: []byte(b.String()), Mode: 0o644, Distro: true}}
		}
		return []fileSpec{{Path: mimeappsList, Distro: true}}
	},
	current: func(e *cfgEngine, it item) (string, bool) {
		data, err := os.ReadFile(e.path(mimeappsList))
		if err != nil {
			return "", false
		}
		var got []string
		in := false
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			switch {
			case strings.HasPrefix(l, "["):
				in = l == "[Default Applications]"
			case in && strings.Contains(l, "="):
				k, v, _ := strings.Cut(l, "=")
				// The first application listed for a type is its default.
				first, _, _ := strings.Cut(v, ";")
				got = append(got, k+"="+first)
			}
		}
		return listText(got), true
	},
	desired: func(it item) string { return listText(it.list()) },
}

// desktopSources are where installed applications' desktop files are.
var desktopSources = []string{"/usr/share/applications", "/usr/local/share/applications", "/var/lib/snapd/desktop/applications"}

// desktopEntry reads the Name and Exec of an installed application, from a
// desktop file root owns. It reports false when the application is not
// installed.
func desktopEntry(e *cfgEngine, id string) (name, exec string, ok bool) {
	for _, dir := range desktopSources {
		p := e.path(dir + "/" + id)
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || (e.live() && !ownedByRoot(fi)) {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		in := false
		for _, l := range strings.Split(string(data), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "[") {
				in = l == "[Desktop Entry]"
				continue
			}
			if !in {
				continue
			}
			if v, ok := strings.CutPrefix(l, "Name="); ok && name == "" {
				name = v
			}
			if v, ok := strings.CutPrefix(l, "Exec="); ok && exec == "" {
				exec = v
			}
		}
		if exec == "" {
			continue
		}
		// Field codes stand for files or addresses opened with the
		// application; at login there are none.
		var keep []string
		for _, f := range strings.Fields(exec) {
			if len(f) == 2 && f[0] == '%' {
				continue
			}
			keep = append(keep, f)
		}
		if name == "" {
			name = strings.TrimSuffix(id, ".desktop")
		}
		return name, strings.Join(keep, " "), true
	}
	return "", "", false
}

func autostartPath(id string) string { return autostartDir + "/lintune-" + id }

// Applications that start when anyone logs in, from the desktop files of
// applications installed. One not yet installed is added once it is.
var autostartProvider = provider{
	files: func(e *cfgEngine, enforce []item) []fileSpec {
		want := map[string][]byte{}
		ids := map[string]bool{}
		server := ""
		for _, it := range enforce {
			if it.def.ID == nextcloudServer {
				// The sync client starts at login, told where the
				// organisation's Nextcloud is.
				server = it.text()
				ids[nextcloudID] = true
				continue
			}
			for _, id := range it.list() {
				ids[id] = true
			}
		}
		for id := range ids {
			name, exec, ok := desktopEntry(e, id)
			if !ok {
				continue
			}
			if id == nextcloudID && server != "" {
				exec += " --overrideserverurl " + server
			}
			clean := strings.NewReplacer("\n", " ", "\r", " ")
			want[autostartPath(id)] = []byte(managedHeader + "[Desktop Entry]\nType=Application\nName=" + clean.Replace(name) + "\nExec=" + clean.Replace(exec) +
				"\nX-GNOME-Autostart-enabled=true\n")
		}
		var specs []fileSpec
		old, _ := filepath.Glob(e.path(autostartDir + "/lintune-*.desktop"))
		for _, p := range old {
			rel := autostartDir + "/" + filepath.Base(p)
			if _, ok := want[rel]; !ok {
				specs = append(specs, fileSpec{Path: rel})
			}
		}
		paths := make([]string, 0, len(want))
		for p := range want {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			specs = append(specs, fileSpec{Path: p, Content: want[p], Mode: 0o644})
		}
		return specs
	},
	current: func(e *cfgEngine, it item) (string, bool) {
		if it.def.ID == nextcloudServer {
			_, _, installed := desktopEntry(e, nextcloudID)
			data, err := os.ReadFile(e.path(autostartPath(nextcloudID)))
			if !installed || (err == nil && strings.Contains(string(data), " --overrideserverurl "+it.text()+"\n")) {
				return it.text(), true
			}
			return "", err == nil
		}
		var got []string
		for _, id := range it.list() {
			_, _, installed := desktopEntry(e, id)
			if _, err := os.Stat(e.path(autostartPath(id))); err == nil || !installed {
				got = append(got, id)
			}
		}
		return listText(got), true
	},
	desired: func(it item) string {
		if it.def.ID == nextcloudServer {
			return it.text()
		}
		return listText(it.list())
	},
}

// shellValues reads a file of NAME=value lines, such as /etc/default/locale.
func shellValues(data []byte) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			out[k] = strings.Trim(v, `"'`)
		}
	}
	return out
}

// The system's language and keyboard: the files localed and the console
// read, the distribution's own put back when LinTune no longer sets them.
var localeProvider = provider{
	files: func(e *cfgEngine, enforce []item) []fileSpec {
		specs := []fileSpec{{Path: localeFile, Distro: true}, {Path: keyboardFile, Distro: true}}
		for _, it := range enforce {
			switch it.def.ID {
			case "language.locale":
				specs[0].Content = []byte(managedHeader + "LANG=" + it.text() + "\n")
				specs[0].Mode = 0o644
			case "language.keyboard":
				// The rest of the keyboard's settings are kept as the
				// distribution had them; a variant belongs to the old layout.
				base, err := os.ReadFile(e.original(keyboardFile))
				if err != nil {
					base, _ = os.ReadFile(e.path(keyboardFile))
				}
				var lines []string
				seen := false
				for _, l := range strings.Split(strings.TrimRight(string(base), "\n"), "\n") {
					switch {
					case l == strings.TrimRight(managedHeader, "\n"):
						continue
					case strings.HasPrefix(l, "XKBLAYOUT="):
						l, seen = `XKBLAYOUT="`+it.text()+`"`, true
					case strings.HasPrefix(l, "XKBVARIANT="):
						l = `XKBVARIANT=""`
					case l == "" && len(lines) == 0:
						continue
					}
					lines = append(lines, l)
				}
				if !seen {
					lines = append(lines, `XKBMODEL="pc105"`, `XKBLAYOUT="`+it.text()+`"`, `XKBVARIANT=""`, `XKBOPTIONS=""`)
				}
				specs[1].Content = []byte(managedHeader + strings.Join(lines, "\n") + "\n")
				specs[1].Mode = 0o644
			}
		}
		return specs
	},
	activate: func(e *cfgEngine, enforce []item) error {
		if !e.live() {
			return nil
		}
		for _, it := range enforce {
			if it.def.ID != "language.locale" {
				continue
			}
			// The locale must be installed: a system without it would fall
			// back to C for everyone.
			out, _ := e.run("locale", "-a")
			want := strings.ToLower(strings.ReplaceAll(it.text(), "UTF-8", "utf8"))
			found := false
			for _, l := range strings.Fields(strings.ToLower(out)) {
				found = found || l == want
			}
			if !found {
				return fmt.Errorf("the locale %s is not installed on this system: deploy its language pack first", it.text())
			}
		}
		return nil
	},
	current: func(e *cfgEngine, it item) (string, bool) {
		switch it.def.ID {
		case "language.locale":
			data, err := os.ReadFile(e.path(localeFile))
			if err != nil {
				return "", false
			}
			return shellValues(data)["LANG"], true
		case "language.keyboard":
			data, err := os.ReadFile(e.path(keyboardFile))
			if err != nil {
				return "", false
			}
			return shellValues(data)["XKBLAYOUT"], true
		}
		return "", false
	},
}

// Printers found on the network: cups-browsed makes no queues for them while
// this is off, and the distribution's configuration is put back when it is
// no longer set.
var cupsBrowsedProvider = provider{
	files: func(e *cfgEngine, enforce []item) []fileSpec {
		spec := fileSpec{Path: cupsBrowsedConf, Distro: true}
		for _, it := range enforce {
			if !it.boolean() {
				spec.Content = []byte(managedHeader + "# Printers found on the network are not added; LinTune's print queues are.\n" +
					"BrowseRemoteProtocols none\nCreateIPPPrinterQueues No\n")
				spec.Mode = 0o644
			}
		}
		return []fileSpec{spec}
	},
	activate: func(e *cfgEngine, enforce []item) error {
		// Only a running cups-browsed needs telling; one that is not
		// running reads the file when it starts.
		if e.live() && e.active("cups-browsed.service") {
			_, err := e.run("systemctl", "restart", "cups-browsed.service")
			return err
		}
		return nil
	},
	current: func(e *cfgEngine, it item) (string, bool) {
		data, err := os.ReadFile(e.path(cupsBrowsedConf))
		if err != nil {
			return "true", true // nothing installed stops it, and nothing would add them
		}
		off := false
		for _, l := range strings.Split(string(data), "\n") {
			f := strings.Fields(l)
			if len(f) == 2 && strings.EqualFold(f[0], "CreateIPPPrinterQueues") && strings.EqualFold(f[1], "No") {
				off = true
			}
		}
		return fmt.Sprint(!off), true
	},
}

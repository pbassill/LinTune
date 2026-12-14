// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/catalogue"
	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// Operating system settings. Each setting the manifest carries is put into
// effect by its provider, which writes a drop-in file with a LinTune name in
// the directory the subsystem reads, or a delimited block where there is no
// such directory, and leaves the distribution's own files as shipped. Every
// change is checked with the subsystem's own validator where it has one, and
// reversed if the check or the activation fails. A change to the firewall,
// the SSH server or name resolution is provisional until the system has
// checked in with the server again; if it cannot, the change is reversed.
// Settings in audit mode are read and reported, never changed. The files
// LinTune writes are checked every thirty seconds, and everything else every
// fifteen minutes, so that a change made by hand is noticed, reported and,
// in enforce mode, put right.

const (
	quickInterval = 30 * time.Second
	fullInterval  = 15 * time.Minute
	guardDefault  = 10 * time.Minute
	maxEvents     = 100
)

// SettingState is the state of one setting, as reported to the server.
type SettingState struct {
	ID      string `json:"id"`
	Mode    string `json:"mode"`
	Profile string `json:"profile"`
	Desired string `json:"desired"`
	Current string `json:"current,omitempty"`
	// State: compliant, changed, different (audit), failed, not_applicable,
	// provisional, reverted, pending_restart, unknown.
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// ConfigEvent is something the server should hear about: a change made by
// hand, a correction, a provisional change confirmed or reversed.
type ConfigEvent struct {
	Seq      int64     `json:"seq"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"` // drift, corrected, reverted, confirmed, failed
	Settings []string  `json:"settings"`
	Detail   string    `json:"detail,omitempty"`
}

// SettingsReport is what the fetcher sends to /agent/v1/settings.
type SettingsReport struct {
	Generation  uint64         `json:"generation"`
	EvaluatedAt time.Time      `json:"evaluated_at"`
	Settings    []SettingState `json:"settings"`
	Events      []ConfigEvent  `json:"events"`
}

type backup struct {
	Path    string      `json:"path"`
	Existed bool        `json:"existed"`
	Content []byte      `json:"content,omitempty"`
	Mode    os.FileMode `json:"mode,omitempty"`
}

type provisional struct {
	Provider string    `json:"provider"`
	Settings []string  `json:"settings"`
	At       time.Time `json:"at"`
	Deadline time.Time `json:"deadline"`
	Backups  []backup  `json:"backups"`
	// Previous is what to put back into effect on reversal.
	Previous map[string]resources.SettingValue `json:"previous"`
}

type settingsState struct {
	Generation  uint64                            `json:"generation"`
	Settings    map[string]resources.SettingValue `json:"settings"`
	Files       map[string]string                 `json:"files"` // path: sha256 of what LinTune wrote
	Provisional []provisional                     `json:"provisional,omitempty"`
	Events      []ConfigEvent                     `json:"events"`
	Seq         int64                             `json:"seq"`
	States      map[string]SettingState           `json:"states"`
	QuickAt     time.Time                         `json:"quick_at"`
	FullAt      time.Time                         `json:"full_at"`
}

// cfgEngine carries what the providers need.
type cfgEngine struct {
	root    string
	runner  Runner
	release string
	// testRun runs the providers' commands through the runner even under a
	// test root, where they are normally skipped.
	testRun bool
	sshdT   map[string]string
	sysctl  map[string]string
	units   map[string]string
	origDir string
	id      *identity
}

func (e *cfgEngine) path(p string) string {
	if e.root == "" {
		return p
	}
	return filepath.Join(e.root, p)
}

func (e *cfgEngine) live() bool { return e.root == "" }

func (e *cfgEngine) has(p string) bool { _, err := os.Stat(e.path(p)); return err == nil }

func (e *cfgEngine) systemd() bool {
	if e.testRun {
		return true
	}
	return e.live() && e.has("/run/systemd/system")
}

func (e *cfgEngine) run(name string, args ...string) (string, error) {
	return e.runner("", name, args...)
}

// hostRun runs a command in the host's network namespace. The applier has a
// namespace of its own, so the firewall and the network's kernel parameters
// are set through a transient unit, which systemd starts outside it.
func (e *cfgEngine) hostRun(name string, args ...string) (string, error) {
	if e.live() && e.has("/run/systemd/system") && !e.testRun {
		return e.run("systemd-run", append([]string{"--wait", "--pipe", "--quiet", "--collect", "--service-type=exec",
			"-p", "ProtectHome=yes", "-p", "PrivateTmp=yes", "--", name}, args...)...)
	}
	return e.run(name, args...)
}

func (e *cfgEngine) active(unit string) bool {
	if !e.systemd() {
		return false
	}
	_, err := e.run("systemctl", "is-active", "--quiet", unit)
	return err == nil
}

// unitState is enabled, disabled, masked, static, or "" when not installed.
func (e *cfgEngine) unitState(u string) string {
	if e.units == nil {
		e.units = map[string]string{}
	}
	if st, ok := e.units[u]; ok {
		return st
	}
	out, _ := e.run("systemctl", "is-enabled", u)
	st := strings.TrimSpace(out)
	switch {
	case strings.HasPrefix(st, "masked"):
		st = "masked"
	case st == "enabled" || st == "enabled-runtime" || st == "alias":
		st = "enabled"
	case st == "disabled" || st == "static" || st == "indirect" || st == "generated":
		st = "disabled"
	default:
		st = "" // not found
	}
	e.units[u] = st
	return st
}

func (e *cfgEngine) sysctlValues(keys []string) map[string]string {
	if e.sysctl == nil {
		e.sysctl = map[string]string{}
	}
	var missing []string
	for _, k := range keys {
		if _, ok := e.sysctl[k]; !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 && (e.live() || e.testRun) {
		out, _ := e.hostRun("sysctl", append([]string{"-e"}, missing...)...)
		for _, line := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(line, " = "); ok {
				e.sysctl[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	out := map[string]string{}
	for _, k := range keys {
		if v, ok := e.sysctl[k]; ok {
			out[k] = v
		}
	}
	return out
}

// sshdEffective is the SSH server's configuration as it would run.
func (e *cfgEngine) sshdEffective() map[string]string {
	if e.sshdT != nil {
		return e.sshdT
	}
	e.sshdT = map[string]string{}
	if !e.live() && !e.testRun {
		return e.sshdT
	}
	_ = os.MkdirAll(e.path("/run/sshd"), 0o755)
	out, err := e.run("sshd", "-T")
	if err != nil {
		return e.sshdT
	}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			e.sshdT[k] = strings.ToLower(v)
		}
	}
	return e.sshdT
}

func releaseOf(root string) string {
	data, err := os.ReadFile(filepath.Join(root, "/etc/os-release"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "VERSION_ID="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// readBackup records a file as it stands, to put it back.
func (e *cfgEngine) readBackup(p string) backup {
	full := e.path(p)
	b := backup{Path: p}
	if fi, err := os.Stat(full); err == nil {
		b.Existed = true
		b.Mode = fi.Mode().Perm()
		b.Content, _ = os.ReadFile(full)
	}
	return b
}

func (e *cfgEngine) restore(b backup) error {
	full := e.path(b.Path)
	if !b.Existed {
		if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	tmp := full + ".lintune-restore"
	if err := os.WriteFile(tmp, b.Content, b.Mode); err != nil {
		return err
	}
	_ = os.Chmod(tmp, b.Mode)
	return os.Rename(tmp, full)
}

// render works out what a file should contain: whole files as given, a
// block within an existing file, and a distribution file put back when
// LinTune no longer manages it.
func (e *cfgEngine) render(spec fileSpec) (content []byte, keep bool, err error) {
	full := e.path(spec.Path)
	cur, curErr := os.ReadFile(full)
	switch {
	case spec.Block:
		if curErr != nil && spec.Content == nil {
			return nil, false, nil
		}
		base := stripBlock(cur)
		if spec.Content == nil {
			return base, true, nil
		}
		if len(base) > 0 && !bytes.HasSuffix(base, []byte("\n")) {
			base = append(base, '\n')
		}
		out := append(append([]byte(nil), base...), []byte(lintuneBegin+"\n")...)
		out = append(out, spec.Content...)
		return append(out, []byte(lintuneEnd+"\n")...), true, nil
	case spec.Content == nil && spec.Distro:
		if _, err := os.Stat(e.original(spec.Path) + ".absent"); err == nil {
			// There was no such file before LinTune wrote one.
			if curErr != nil || (spec.Track && e.tracked(spec.Path) != digest(cur)) || (!spec.Track && !bytes.HasPrefix(cur, []byte(managedHeader))) {
				_ = os.Remove(e.original(spec.Path) + ".absent")
			}
			return nil, false, nil
		}
		if orig, err := os.ReadFile(e.original(spec.Path)); err == nil {
			if spec.Track {
				if e.tracked(spec.Path) != digest(cur) {
					return cur, curErr == nil, nil // changed by someone else since: left as it is
				}
				e.untrack(spec.Path)
			}
			return orig, true, nil
		}
		if spec.Track {
			return nil, false, nil // removed if it is still as LinTune wrote it
		}
		return cur, curErr == nil, nil
	case spec.Content == nil:
		return nil, false, nil
	}
	return spec.Content, true, nil
}

func stripBlock(data []byte) []byte {
	var out []string
	in := false
	for _, line := range strings.SplitAfter(string(data), "\n") {
		t := strings.TrimRight(line, "\n")
		switch {
		case t == lintuneBegin:
			in = true
		case t == lintuneEnd && in:
			in = false
		case !in:
			out = append(out, line)
		}
	}
	return []byte(strings.Join(out, ""))
}

func (e *cfgEngine) original(p string) string {
	return filepath.Join(e.origDir, strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", "_"))
}

// write puts one file in place. It returns whether it changed and the
// backup of what was there.
func (e *cfgEngine) write(spec fileSpec) (bool, backup, error) {
	b := e.readBackup(spec.Path)
	want, keep, err := e.render(spec)
	if err != nil {
		return false, b, err
	}
	full := e.path(spec.Path)
	if !keep {
		// Only a file LinTune wrote is ever removed: one that another tool
		// put at the same path is left alone.
		ours := bytes.HasPrefix(b.Content, []byte(managedHeader))
		if spec.Track {
			ours = e.tracked(spec.Path) == digest(b.Content)
			if !b.Existed || !ours {
				e.untrack(spec.Path)
			}
		}
		if !b.Existed || !ours {
			return false, b, nil
		}
		if spec.Track {
			e.untrack(spec.Path)
		}
		_ = os.Remove(e.original(spec.Path) + ".absent")
		return true, b, os.Remove(full)
	}
	if b.Existed && bytes.Equal(b.Content, want) {
		if spec.Track && spec.Content != nil && e.tracked(spec.Path) == "" {
			e.track(spec.Path, want)
		}
		return false, b, nil
	}
	// A distribution's own file is kept, the first time LinTune takes it
	// over, so that it can be put back.
	if spec.Distro && spec.Content != nil && b.Existed {
		mine := strings.HasPrefix(string(b.Content), managedHeader) || (spec.Track && e.tracked(spec.Path) == digest(b.Content))
		_, absent := os.Stat(e.original(spec.Path) + ".absent")
		if _, err := os.Stat(e.original(spec.Path)); os.IsNotExist(err) && !mine && absent != nil {
			_ = os.MkdirAll(e.origDir, 0o700)
			_ = os.WriteFile(e.original(spec.Path), b.Content, 0o600)
		}
	}
	if spec.Distro && spec.Content != nil && !b.Existed {
		// Nothing to put back but the file's absence.
		if _, err := os.Stat(e.original(spec.Path)); os.IsNotExist(err) {
			_ = os.MkdirAll(e.origDir, 0o700)
			_ = os.WriteFile(e.original(spec.Path)+".absent", nil, 0o600)
		}
	}
	mode := spec.Mode
	if mode == 0 {
		mode = b.Mode
		if mode == 0 {
			mode = 0o644
		}
	}
	if err := mkdirReadable(filepath.Dir(full)); err != nil {
		return false, b, err
	}
	tmp := full + ".lintune-new"
	if err := os.WriteFile(tmp, want, mode); err != nil {
		return false, b, err
	}
	_ = os.Chmod(tmp, mode)
	if err := os.Rename(tmp, full); err != nil {
		return false, b, err
	}
	if spec.Track && spec.Content != nil {
		e.track(spec.Path, want)
	}
	return true, b, nil
}

// mkdirReadable makes the folders a file needs, readable by everyone as
// configuration folders are: the applier's umask would otherwise leave them
// closed to the people whose applications read them.
func mkdirReadable(dir string) error {
	var made []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil || d == filepath.Dir(d) {
			break
		}
		made = append(made, d)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, d := range made {
		if err := os.Chmod(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// tracked is the digest of what LinTune last wrote to a file it tracks.
func (e *cfgEngine) tracked(p string) string {
	data, _ := os.ReadFile(trackFile(e.origDir, p))
	return strings.TrimSpace(string(data))
}

func (e *cfgEngine) track(p string, content []byte) {
	_ = os.MkdirAll(e.origDir, 0o700)
	_ = os.WriteFile(trackFile(e.origDir, p), []byte(digest(content)+"\n"), 0o600)
}

func (e *cfgEngine) untrack(p string) { _ = os.Remove(trackFile(e.origDir, p)) }

func trackFile(dir, p string) string {
	return filepath.Join(dir, strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", "_")+".lintune-written")
}

// typedOwner says whether typed settings manage a file at present, so that
// application configuration leaves it to them.
func typedOwner(applierDir, p string) bool {
	_, err := os.Stat(trackFile(filepath.Join(applierDir, "originals"), p))
	return err == nil
}

// group is the settings one provider handles.
type group struct {
	name    string
	p       provider
	enforce []item
	audit   []item
	all     []item
}

func (e *cfgEngine) groups(settings map[string]resources.SettingValue) ([]*group, []SettingState) {
	by := map[string]*group{}
	var na []SettingState
	ids := make([]string, 0, len(settings))
	for id := range settings {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		v := settings[id]
		def, ok := catalogue.Lookup(id)
		if !ok {
			continue
		}
		it := item{def: def, val: v}
		if e.release != "" && !def.AppliesTo(e.release) {
			na = append(na, SettingState{ID: id, Mode: v.Mode, Profile: v.Profile, Desired: it.text(), State: "not_applicable", Detail: "not defined for Ubuntu " + e.release})
			continue
		}
		p := providers[def.Provider]
		if p.applicable != nil {
			if ok, why := p.applicable(e, it); !ok {
				na = append(na, SettingState{ID: id, Mode: v.Mode, Profile: v.Profile, Desired: it.text(), State: "not_applicable", Detail: why})
				continue
			}
		}
		g := by[def.Provider]
		if g == nil {
			g = &group{name: def.Provider, p: p}
			by[def.Provider] = g
		}
		g.all = append(g.all, it)
		if v.Mode == "enforce" {
			g.enforce = append(g.enforce, it)
		} else {
			g.audit = append(g.audit, it)
		}
	}
	// Every provider runs, even with nothing in force, so that settings
	// withdrawn from the manifest are taken out of the files.
	names := make([]string, 0, len(providers))
	for n := range providers {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []*group
	for _, n := range names {
		if g, ok := by[n]; ok {
			out = append(out, g)
		} else {
			out = append(out, &group{name: n, p: providers[n]})
		}
	}
	return out, na
}

// stateOf compares one setting with the system.
func (e *cfgEngine) stateOf(g *group, it item, written map[string]bool) SettingState {
	st := SettingState{ID: it.def.ID, Mode: it.val.Mode, Profile: it.val.Profile, Desired: it.text()}
	want := it.text()
	if g.p.desired != nil {
		want = g.p.desired(it)
	}
	if g.p.current != nil {
		if cur, ok := g.p.current(e, it); ok {
			st.Current = cur
			if strings.EqualFold(strings.TrimSpace(cur), strings.TrimSpace(want)) {
				st.State = "compliant"
			} else {
				st.State = "different"
			}
		}
	}
	if st.State == "" {
		// Nothing to read back: a setting LinTune enforces is in effect when
		// its files are as LinTune wrote them.
		if it.val.Mode == "enforce" && written[g.name] {
			st.State = "compliant"
		} else {
			st.State = "unknown"
			st.Detail = "cannot be read without applying it"
		}
	}
	if it.def.ID == "filesystems.tmp" && it.val.Mode == "enforce" && st.State == "different" {
		st.State, st.Detail = "pending_restart", "takes effect at the next start"
	}
	if it.def.Provider == "modprobe" && it.boolean() && st.State == "compliant" && e.moduleLoaded(it.def.Key) {
		st.Detail = "still loaded until the next start"
	}
	if it.def.Provider == "pwquality" && st.State == "compliant" {
		if data, err := os.ReadFile(e.path("/etc/pam.d/common-password")); err == nil && !strings.Contains(string(data), "pam_pwquality") {
			st.State, st.Detail = "different", "pam_pwquality is not in use: install libpam-pwquality for these rules to apply"
		}
	}
	return st
}

func (e *cfgEngine) moduleLoaded(m string) bool {
	data, err := os.ReadFile(e.path("/proc/modules"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == modName(m) {
			return true
		}
	}
	return false
}

// applyGroup writes a provider's files and activates them, reversing it all
// if the validator or the activation refuses.
func (e *cfgEngine) applyGroup(g *group) (changed bool, backups []backup, err error) {
	if g.p.files != nil {
		for _, spec := range g.p.files(e, g.enforce) {
			c, b, werr := e.write(spec)
			backups = append(backups, b)
			if werr != nil {
				err = werr
				break
			}
			changed = changed || c
		}
		if err == nil && changed && g.p.validate != nil {
			err = g.p.validate(e, g.enforce)
		}
		if err == nil && changed && g.p.activate != nil {
			err = g.p.activate(e, g.enforce)
		}
		if err != nil {
			for i := len(backups) - 1; i >= 0; i-- {
				_ = e.restore(backups[i])
			}
			if changed && g.p.activate != nil {
				_ = g.p.activate(e, nil) // best effort: the previous files are back in place
			}
			return false, nil, err
		}
	}
	if g.p.live != nil {
		for _, it := range g.enforce {
			c, lerr := g.p.live(e, it)
			if lerr != nil {
				return changed, backups, lerr
			}
			changed = changed || c
		}
	}
	return changed, backups, nil
}

// settingsTick is the applier's work on settings: a manifest newly applied
// (fresh, with its resources), the regular checks for drift, and the
// provisional changes waiting for a check-in.
func (a *Applier) settingsTick(gen uint64, list []protocol.Resource, fresh bool) []ResourceResult {
	var st settingsState
	_ = readJSON(a.p.SettingsState(), &st)
	if st.States == nil {
		st.States = map[string]SettingState{}
	}
	if st.Files == nil {
		st.Files = map[string]string{}
	}
	now := a.now()
	e := a.engine()

	settled, reverted := a.settleProvisional(&st, e)

	var settings map[string]resources.SettingValue
	if fresh {
		settings = map[string]resources.SettingValue{}
		for _, r := range list {
			if r.Kind != resources.KindOSSettings {
				continue
			}
			if v, err := resources.Validate(r.Kind, r.ID, r.Spec); err == nil {
				settings = v.(resources.OSSettings).Settings
			}
		}
	} else {
		settings = st.Settings
		quick, full := now.Sub(st.QuickAt) >= quickInterval, now.Sub(st.FullAt) >= fullInterval
		if len(settings) == 0 && len(st.Files) == 0 && !settled {
			return nil // nothing managed: nothing to check
		}
		if settings == nil || reverted || (!quick && !full) {
			if settled {
				a.saveSettings(&st) // a provisional change confirmed or reversed
			}
			return nil
		}
		if !full && len(a.driftedFiles(&st, e)) == 0 {
			st.QuickAt = now
			a.saveSettings(&st)
			return nil
		}
	}
	drifted := []string{}
	if !fresh {
		drifted = a.driftedFiles(&st, e)
	}

	groups, na := e.groups(settings)
	states := map[string]SettingState{}
	for _, s := range na {
		states[s.ID] = s
	}
	files := map[string]string{}
	waiting := map[string]bool{}
	for _, pv := range st.Provisional {
		waiting[pv.Provider] = true
	}
	counts := map[string]int{}
	for _, g := range groups {
		before := map[string]SettingState{}
		liveDrift := false
		for _, it := range g.all {
			before[it.def.ID] = e.stateOf(g, it, nil)
			if it.val.Mode == "enforce" && before[it.def.ID].State == "different" {
				liveDrift = true
			}
		}
		changed, corrected := false, false
		var err error
		var backups []backup
		if !waiting[g.name] {
			changed, backups, err = e.applyGroup(g)
			if err == nil && !changed && liveDrift && g.p.activate != nil {
				// The files were intact but the values in effect had been
				// changed by hand: activating the files again puts them right.
				if err = g.p.activate(e, g.enforce); err == nil {
					corrected = true
				}
			}
		}
		if g.p.files != nil {
			for _, spec := range g.p.files(e, g.enforce) {
				if spec.Content == nil && !spec.Block {
					continue
				}
				if data, rerr := os.ReadFile(e.path(spec.Path)); rerr == nil {
					files[spec.Path] = digest(data)
				}
			}
		}
		e.sshdT, e.sysctl, e.units = nil, nil, nil // read afresh after a change
		written := map[string]bool{g.name: err == nil}
		var enforced []string
		for _, it := range g.all {
			s := e.stateOf(g, it, written)
			switch {
			case err != nil && it.val.Mode == "enforce":
				s.State, s.Detail = "failed", "reversed: "+firstLine(err.Error())
			case it.val.Mode == "enforce" && before[it.def.ID].State != "compliant" && s.State == "compliant" && (changed || corrected):
				s.State = "changed"
			}
			if changed && g.p.guard && it.val.Mode == "enforce" && (s.State == "changed" || s.State == "compliant") {
				s.State, s.Detail = "provisional", "kept once the system checks in with the server"
			}
			if waiting[g.name] {
				if prev, ok := st.States[it.def.ID]; ok && prev.State == "provisional" {
					s = prev
				}
			}
			if it.val.Mode == "enforce" {
				enforced = append(enforced, it.def.ID)
			}
			states[it.def.ID] = s
			counts[s.State]++
		}
		switch {
		case err != nil:
			a.event(&st, "failed", enforced, err.Error())
		case changed && g.p.guard:
			ids := []string{}
			for _, it := range g.all {
				ids = append(ids, it.def.ID)
			}
			st.Provisional = append(st.Provisional, provisional{Provider: g.name, Settings: ids, At: now, Deadline: now.Add(a.guardTime()),
				Backups: backups, Previous: st.Settings})
		}
		if !fresh && (changed || corrected) && len(enforced) > 0 {
			a.event(&st, "corrected", enforced, "the system had been changed by hand; LinTune put it right")
		}
	}
	if len(drifted) > 0 {
		a.event(&st, "drift", driftedSettings(drifted, groups, e), "changed by hand: "+strings.Join(drifted, ", "))
	}
	if !fresh {
		// A setting in audit mode that was as expected and no longer is.
		var auditDrift []string
		for id, s := range states {
			if prev, ok := st.States[id]; ok && prev.State == "compliant" && s.State == "different" && s.Mode == "audit" {
				auditDrift = append(auditDrift, id)
			}
		}
		if len(auditDrift) > 0 {
			sort.Strings(auditDrift)
			a.event(&st, "drift", auditDrift, "no longer as the profile in audit mode expects; nothing was changed")
		}
	}
	st.Settings, st.Files, st.States = settings, files, states
	st.QuickAt, st.FullAt = now, now
	if fresh {
		st.Generation = gen
	}
	a.saveSettings(&st)
	if !fresh || len(settings) == 0 {
		return nil
	}
	detail := fmt.Sprintf("%d settings", len(settings))
	var parts []string
	for _, k := range []string{"compliant", "changed", "provisional", "different", "failed", "not_applicable", "pending_restart", "unknown"} {
		if counts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], strings.ReplaceAll(k, "_", " ")))
		}
	}
	detail += ": " + strings.Join(parts, ", ")
	outcome := "unchanged"
	if counts["changed"]+counts["provisional"] > 0 {
		outcome = "changed"
	}
	if counts["failed"] > 0 {
		outcome = "failed"
	}
	return []ResourceResult{{Kind: resources.KindOSSettings, ID: "settings", Outcome: outcome, Detail: detail}}
}

// settleProvisional confirms the provisional changes the system has checked
// in after, and reverses those whose time is up. It reports whether it did
// either, and whether it reversed anything.
func (a *Applier) settleProvisional(st *settingsState, e *cfgEngine) (settled, reverted bool) {
	if len(st.Provisional) == 0 {
		return false, false
	}
	checkin, now := a.lastCheckin(), a.now()
	var keep []provisional
	for _, pv := range st.Provisional {
		switch {
		case checkin.After(pv.At):
			settled = true
			a.event(st, "confirmed", pv.Settings, "the system checked in with the server after the change, which is now permanent")
			for _, id := range pv.Settings {
				if s, ok := st.States[id]; ok && s.State == "provisional" {
					s.State, s.Detail = "compliant", ""
					st.States[id] = s
				}
			}
		case now.After(pv.Deadline):
			for i := len(pv.Backups) - 1; i >= 0; i-- {
				_ = e.restore(pv.Backups[i])
			}
			if p := providers[pv.Provider]; p.activate != nil {
				groups, _ := e.groups(pv.Previous)
				for _, g := range groups {
					if g.name == pv.Provider {
						_ = p.activate(e, g.enforce)
					}
				}
			}
			a.event(st, "reverted", pv.Settings, fmt.Sprintf("the system could not check in with the server within %s of the change, so it was reversed", a.guardTime()))
			for _, id := range pv.Settings {
				s := st.States[id]
				s.State, s.Detail = "reverted", "reversed: the system could not check in after the change"
				st.States[id] = s
			}
			// The files as they were are now the ones expected, so that the
			// reversal itself is not taken for drift.
			for _, b := range pv.Backups {
				if b.Existed {
					st.Files[b.Path] = digest(b.Content)
				} else {
					delete(st.Files, b.Path)
				}
			}
			st.Settings = pv.Previous
			if st.Settings == nil {
				st.Settings = map[string]resources.SettingValue{}
			}
			settled, reverted = true, true
		default:
			keep = append(keep, pv)
		}
	}
	st.Provisional = keep
	return settled, reverted
}

// driftedFiles lists the files LinTune wrote that are no longer as written.
func (a *Applier) driftedFiles(st *settingsState, e *cfgEngine) []string {
	var out []string
	for path, sum := range st.Files {
		data, err := os.ReadFile(e.path(path))
		if err != nil || digest(data) != sum {
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out
}

func changedFiles(backups []backup, e *cfgEngine) bool {
	for _, b := range backups {
		data, err := os.ReadFile(e.path(b.Path))
		if (err == nil) != b.Existed || !bytes.Equal(data, b.Content) {
			return true
		}
	}
	return false
}

func driftedSettings(paths []string, groups []*group, e *cfgEngine) []string {
	set := map[string]bool{}
	for _, g := range groups {
		if g.p.files == nil {
			continue
		}
		for _, spec := range g.p.files(e, g.enforce) {
			for _, p := range paths {
				if p == spec.Path {
					for _, it := range g.all {
						set[it.def.ID] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (a *Applier) engine() *cfgEngine {
	return &cfgEngine{root: a.p.Root, runner: a.runner, release: releaseOf(a.p.Root), testRun: a.settingsTestRun,
		origDir: filepath.Join(a.p.ApplierDir(), "originals"), id: &identity{root: a.p.Root, runner: a.runner, now: a.now}}
}

func (a *Applier) guardTime() time.Duration {
	if s, err := strconv.Atoi(os.Getenv("LINTUNE_GUARD_SECONDS")); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	return guardDefault
}

func (a *Applier) event(st *settingsState, kind string, settings []string, detail string) {
	st.Seq++
	if settings == nil {
		settings = []string{}
	}
	st.Events = append(st.Events, ConfigEvent{Seq: st.Seq, At: a.now(), Kind: kind, Settings: settings, Detail: firstLine(detail)})
	if len(st.Events) > maxEvents {
		st.Events = st.Events[len(st.Events)-maxEvents:]
	}
	log.Printf("settings: %s: %s %s", kind, strings.Join(settings, ", "), detail)
}

// saveSettings keeps the state for the applier, and publishes the report.
func (a *Applier) saveSettings(st *settingsState) {
	if err := writeJSONAtomic(a.p.SettingsState(), st, 0o600); err != nil {
		log.Printf("settings: %v", err)
	}
	rep := SettingsReport{Generation: st.Generation, EvaluatedAt: a.now(), Settings: []SettingState{}, Events: st.Events}
	ids := make([]string, 0, len(st.States))
	for id := range st.States {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rep.Settings = append(rep.Settings, st.States[id])
	}
	if rep.Events == nil {
		rep.Events = []ConfigEvent{}
	}
	_ = a.writeShared(a.p.SettingsReport(), rep)
}

// settingsSnapshot is for tests and "lintune status".
func settingsSnapshot(p Paths) (SettingsReport, error) {
	var r SettingsReport
	data, err := os.ReadFile(p.SettingsReport())
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(data, &r)
}

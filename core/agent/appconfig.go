// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/appcfg"
	"github.com/pbassill/lintune/core/catalogue"
	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// Application configuration. Each app_config resource names an application
// definition from the catalogue built into the agent, and the items to put
// into effect: keys set in a file, whole files, and files rendered from
// templates. The definition alone says which files may be written, how the
// change is checked and how the application takes it up; nothing in the
// manifest can name a path or a command.
//
// The agent configures an application only once it is installed, after the
// software resources have been applied. It writes every file the change
// touches, runs the definition's check, and reloads or restarts the units
// whose files changed, once. If the check or the reload fails, every file
// is put back as it was and the units are told again. Keys LinTune sets are
// recorded with the value they had, which is put back when the profile no
// longer sets them; whole files LinTune wrote are removed. The files are
// checked every minute, so that a change made by hand is reported and, in
// enforce mode, put right.

const appInterval = time.Minute

// AppItemState is the state of one item, as reported to the server.
type AppItemState struct {
	Target  string   `json:"target"`
	Item    string   `json:"item"`
	Kind    string   `json:"kind"`
	Mode    string   `json:"mode"`
	Profile string   `json:"profile"`
	Files   []string `json:"files,omitempty"`
	// State: compliant, changed, different, failed, not_applicable,
	// not_installed.
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// AppState is the state of one application.
type AppState struct {
	ID        string         `json:"id"`
	Installed bool           `json:"installed"`
	State     string         `json:"state"`
	Detail    string         `json:"detail,omitempty"`
	Items     []AppItemState `json:"items"`
}

// AppConfigReport is what the fetcher sends to /agent/v1/app-config. It
// carries the public half of the key the system's secrets are sealed to.
type AppConfigReport struct {
	Generation  uint64        `json:"generation"`
	EvaluatedAt time.Time     `json:"evaluated_at"`
	SecretsKey  string        `json:"secrets_key"`
	Apps        []AppState    `json:"apps"`
	Events      []ConfigEvent `json:"events"`
}

type keyOrigin struct {
	Target  string          `json:"target"`
	Path    string          `json:"path"`
	Key     []string        `json:"key"`
	Existed bool            `json:"existed"`
	Value   json.RawMessage `json:"value,omitempty"` // absent: cannot be put back
}

type appManaged struct {
	Files map[string]string    `json:"files"` // whole files: path, sha256 of what LinTune wrote
	Keys  map[string]keyOrigin `json:"keys"`
}

type appConfigState struct {
	Generation uint64                         `json:"generation"`
	Apps       map[string]resources.AppConfig `json:"apps"`
	Managed    map[string]*appManaged         `json:"managed"`
	States     map[string]AppState            `json:"states"`
	Events     []ConfigEvent                  `json:"events"`
	Seq        int64                          `json:"seq"`
	CheckedAt  time.Time                      `json:"checked_at"`
}

type appEnv struct {
	root    string
	run     Runner
	testRun bool
	dpkg    map[string]bool
	// applierDir is where the settings engine records the files typed
	// settings manage, which application configuration leaves to them.
	applierDir string
}

func (e *appEnv) path(p string) string {
	if e.root == "" {
		return p
	}
	return filepath.Join(e.root, p)
}

// commands reports whether the definitions' commands are run: always on a
// live system, and in tests when asked.
func (e *appEnv) commands() bool { return e.root == "" || e.testRun }

func (e *appEnv) systemd() bool {
	if e.testRun {
		return true
	}
	_, err := os.Stat("/run/systemd/system")
	return e.root == "" && err == nil
}

func (e *appEnv) installed(p catalogue.Presence) bool {
	if e.dpkg == nil {
		e.dpkg = map[string]bool{}
		data, _ := os.ReadFile(e.path("/var/lib/dpkg/status"))
		for _, para := range strings.Split(string(data), "\n\n") {
			var name string
			ok := false
			for _, l := range strings.Split(para, "\n") {
				if v, found := strings.CutPrefix(l, "Package: "); found {
					name = strings.TrimSpace(v)
				}
				if v, found := strings.CutPrefix(l, "Status: "); found {
					f := strings.Fields(v)
					ok = len(f) == 3 && f[2] == "installed"
				}
			}
			if name != "" && ok {
				e.dpkg[name] = true
			}
		}
	}
	for _, n := range p.Packages {
		if e.dpkg[n] {
			return true
		}
	}
	for _, n := range p.Snaps {
		if _, err := os.Stat(e.path("/snap/" + n + "/current")); err == nil {
			return true
		}
	}
	for _, n := range p.Paths {
		if _, err := os.Stat(e.path(n)); err == nil {
			return true
		}
	}
	return false
}

// expand lists the paths on the system a pattern stands for.
func (e *appEnv) expand(pattern string, dirs bool) []string {
	if !strings.Contains(pattern, "*") {
		if dirs {
			if fi, err := os.Stat(e.path(pattern)); err != nil || !fi.IsDir() {
				return nil
			}
		}
		return []string{pattern}
	}
	matches, _ := filepath.Glob(e.path(pattern))
	var out []string
	for _, m := range matches {
		fi, err := os.Lstat(m)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() != dirs {
			continue
		}
		rel := m
		if e.root != "" {
			rel = "/" + strings.TrimPrefix(strings.TrimPrefix(m, e.root), "/")
		}
		out = append(out, rel)
	}
	sort.Strings(out)
	return out
}

func (e *appEnv) idOf(file, name string) (int, bool) {
	data, err := os.ReadFile(e.path(file))
	if err != nil {
		return 0, false
	}
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 3 && f[0] == name {
			n, err := strconv.Atoi(f[2])
			return n, err == nil
		}
	}
	return 0, false
}

// ------------------------------------------------------------ the key

// secretsKey returns the system's key for secrets, making it the first time.
func (a *Applier) secretsKey() (priv, pub *[32]byte, err error) {
	path := filepath.Join(a.p.ApplierDir(), "secrets.key")
	priv = new([32]byte)
	if data, err := os.ReadFile(path); err == nil {
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(k) != 32 {
			return nil, nil, errors.New("the secrets key is damaged")
		}
		copy(priv[:], k)
	} else {
		if _, err := rand.Read(priv[:]); err != nil {
			return nil, nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, nil, err
		}
		if err := writeFileAtomic(path, []byte(base64.StdEncoding.EncodeToString(priv[:])+"\n"), 0o600); err != nil {
			return nil, nil, err
		}
	}
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	pub = new([32]byte)
	copy(pub[:], p)
	return priv, pub, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".lintune-new"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// openSecrets opens the secrets sealed to this system.
func (a *Applier) openSecrets(c resources.AppConfig) (map[string]string, error) {
	out := map[string]string{}
	if len(c.Secrets) == 0 {
		return out, nil
	}
	priv, pub, err := a.secretsKey()
	if err != nil {
		return nil, err
	}
	if c.SecretsKey != base64.StdEncoding.EncodeToString(pub[:]) {
		return nil, errors.New("the secrets were sealed to another key than this system's; they will be sealed again once the server has its key")
	}
	for n, s := range c.Secrets {
		sealed, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("secret %s cannot be read", n)
		}
		plain, ok := box.OpenAnonymous(nil, sealed, pub, priv)
		if !ok {
			return nil, fmt.Errorf("secret %s was not sealed to this system", n)
		}
		out[n] = string(plain)
	}
	return out, nil
}

// --------------------------------------------------------------- the work

type fileWork struct {
	path    string
	target  *catalogue.Target
	cur     []byte
	existed bool
	want    []byte
	whole   bool
	remove  bool
	failed  error
}

type itemWork struct {
	it      resources.AppItem
	target  *catalogue.Target
	files   []string
	before  map[string]bool // file: compliant before any change
	detail  string
	failed  error
	na      bool
	desired map[string]string // file: canonical value or digest wanted
	value   json.RawMessage   // a key's value, rendered
}

func keyID(path string, key []string) string {
	b, _ := json.Marshal(key)
	return path + "\x00" + string(b)
}

func editorFor(t *catalogue.Target) (appcfg.Editor, error) {
	sep, com := "", ""
	if t.INI != nil {
		sep, com = t.INI.Separator, t.INI.Comment
	}
	return appcfg.EditorFor(t.Format, sep, com)
}

// render works out what an item wants in one file, given the context.
func renderItem(it resources.AppItem, t *catalogue.Target, ctx appcfg.Context) (whole []byte, value json.RawMessage, err error) {
	switch it.Kind {
	case "file":
		return []byte(it.Content), nil, nil
	case "template":
		tpl, err := appcfg.Parse(it.Content)
		if err != nil {
			return nil, nil, err
		}
		out, err := tpl.Render(ctx)
		if err != nil {
			return nil, nil, err
		}
		if t.Syntax == "json" {
			if err := appcfg.ValidJSON([]byte(out)); err != nil {
				return nil, nil, fmt.Errorf("the template does not render JSON: %v", err)
			}
		}
		return []byte(out), nil, nil
	}
	if it.Remove {
		return nil, nil, nil
	}
	v, err := appcfg.RenderValue(it.Value, ctx)
	return nil, v, err
}

// reconcile puts one application's configuration into effect, or takes it
// out when want is false.
func (a *Applier) reconcileApp(e *appEnv, id string, c resources.AppConfig, want bool, m *appManaged, fresh bool, st *appConfigState) AppState {
	def, ok := catalogue.LookupApp(id)
	if !ok {
		return AppState{ID: id, State: "failed", Detail: "this agent does not know the application", Items: []AppItemState{}}
	}
	if !e.installed(def.Presence) {
		as := AppState{ID: id, State: "not_installed", Detail: "not installed on this system", Items: []AppItemState{}}
		for _, it := range c.Items {
			as.Items = append(as.Items, AppItemState{Target: it.Target, Item: it.ItemLabel(), Kind: it.Kind, Mode: it.Mode, Profile: it.Profile,
				State: "not_installed", Detail: "configured once " + def.Title + " is installed"})
		}
		return as
	}
	if !want {
		c = resources.AppConfig{}
	}
	ctx := appcfg.Context{Vars: c.Vars, Facts: c.Facts, Secrets: map[string]string{}}
	secretErr := error(nil)
	if s, err := a.openSecrets(c); err != nil {
		secretErr = err
	} else {
		ctx.Secrets = s
	}

	files := map[string]*fileWork{}
	fileOf := func(p string, t *catalogue.Target) *fileWork {
		if f, ok := files[p]; ok {
			return f
		}
		f := &fileWork{path: p, target: t}
		if data, err := os.ReadFile(e.path(p)); err == nil {
			f.cur, f.existed = data, true
		}
		f.want = f.cur
		files[p] = f
		return f
	}
	var items []*itemWork
	wantedWhole := map[string]bool{}
	wantedKeys := map[string]bool{}
	for _, it := range c.Items {
		t, _ := def.Target(it.Target)
		w := &itemWork{it: it, target: t, before: map[string]bool{}, desired: map[string]string{}}
		items = append(items, w)
		var paths []string
		switch {
		case t.Dir != "":
			for _, d := range e.expand(t.Dir, true) {
				paths = append(paths, d+"/"+it.Name)
			}
		default:
			// A single file is created if it is missing; a pattern means
			// only the files there are.
			paths = e.expand(t.Path, false)
		}
		if len(paths) == 0 {
			w.na, w.detail = true, "there is no "+t.Location()+" on this system"
			continue
		}
		// A file the typed browser or mail settings manage on this system is
		// theirs: two writers would undo each other's work at every check.
		for _, p := range paths {
			if e.applierDir != "" && typedOwner(e.applierDir, p) {
				w.failed = fmt.Errorf("%s is managed by this system's typed settings (Web browsers or Mail client); set the policy there, or withdraw those settings", p)
			}
		}
		refs, _ := it.Refs()
		for _, r := range refs {
			if r.NS == appcfg.NSSecret && secretErr != nil {
				w.failed = secretErr
			}
		}
		whole, value, err := renderItem(it, t, ctx)
		if w.failed == nil && err != nil {
			w.failed = err
		}
		w.value = value
		for _, p := range paths {
			w.files = append(w.files, p)
			f := fileOf(p, t)
			if it.Kind == "set" {
				wantedKeys[keyID(p, it.Key)] = it.Mode == "enforce" && w.failed == nil
				ed, err := editorFor(t)
				if err != nil {
					w.failed = err
					continue
				}
				cur, found, gerr := ed.Get(f.cur, it.Key)
				if gerr != nil {
					w.failed = fmt.Errorf("%s: %v", p, gerr)
					continue
				}
				if w.failed != nil {
					continue
				}
				if it.Remove {
					w.before[p], w.desired[p] = !found, ""
				} else {
					canon, _ := appcfg.Canon(t.Format, value)
					w.before[p], w.desired[p] = found && cur == canon, canon
				}
			} else {
				wantedWhole[p] = it.Mode == "enforce" || m.Files[p] != ""
				if w.failed != nil {
					continue
				}
				w.before[p] = f.existed && bytes.Equal(f.cur, whole) && e.ownedAsTarget(p, t)
				w.desired[p] = digest(whole)
				if it.Mode == "enforce" {
					f.whole, f.want = true, whole
				}
			}
		}
	}
	// Keys: first those withdrawn, put back as they were; then those set.
	keyIDs := make([]string, 0, len(m.Keys))
	for k := range m.Keys {
		keyIDs = append(keyIDs, k)
	}
	sort.Strings(keyIDs)
	for _, k := range keyIDs {
		o := m.Keys[k]
		if wantedKeys[k] {
			continue
		}
		t, ok := def.Target(o.Target)
		if !ok {
			delete(m.Keys, k)
			continue
		}
		f := fileOf(o.Path, t)
		ed, err := editorFor(t)
		if err != nil || !f.existed {
			delete(m.Keys, k)
			continue
		}
		var v json.RawMessage
		if o.Existed {
			if o.Value == nil {
				continue // left as LinTune last set it: the original could not be read
			}
			v = o.Value
		}
		if out, err := ed.Set(f.want, o.Key, v); err == nil {
			f.want = out
		} else {
			f.failed = err
		}
	}
	for _, w := range items {
		if w.it.Kind != "set" || w.it.Mode != "enforce" || w.failed != nil || w.na {
			continue
		}
		ed, _ := editorFor(w.target)
		for _, p := range w.files {
			f := files[p]
			k := keyID(p, w.it.Key)
			if _, ok := m.Keys[k]; !ok {
				// The value the key had before LinTune set it.
				o := keyOrigin{Target: w.target.ID, Path: p, Key: w.it.Key}
				if cur, found, err := ed.Get(f.cur, w.it.Key); err == nil && found {
					o.Existed = true
					if !strings.HasPrefix(cur, "\x00") {
						if w.target.Format == "ini" || w.target.Format == "xml" {
							o.Value, _ = json.Marshal(cur)
						} else {
							o.Value = json.RawMessage(cur)
						}
					}
				}
				m.Keys[k] = o
			}
			// Written as given, in the order given; compared canonically.
			out, err := ed.Set(f.want, w.it.Key, w.value)
			if err != nil {
				w.failed = fmt.Errorf("%s: %v", p, err)
				continue
			}
			f.want = out
		}
	}
	// Whole files LinTune wrote that are no longer wanted are removed.
	for p := range m.Files {
		if !wantedWhole[p] {
			f := fileOf(p, nil)
			f.remove = true
		}
	}

	// Write, check, reload; or put everything back.
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var backups []backup
	changed := map[string]bool{}
	var werr error
	for _, p := range paths {
		f := files[p]
		if f.failed != nil {
			continue
		}
		switch {
		case f.remove:
			if f.existed {
				backups = append(backups, e.backup(p))
				if err := os.Remove(e.path(p)); err != nil && !os.IsNotExist(err) {
					werr = err
				}
				changed[p] = true
			}
		case !bytes.Equal(f.want, f.cur) || (f.whole && !e.ownedAsTarget(p, f.target)):
			if !f.existed && !f.whole && len(bytes.TrimSpace(f.want)) == 0 {
				continue
			}
			backups = append(backups, e.backup(p))
			if err := e.writeFile(p, f); err != nil {
				werr = fmt.Errorf("%s: %v", p, err)
			}
			changed[p] = true
		}
		if werr != nil {
			break
		}
	}
	var notes []string
	if werr == nil && len(changed) > 0 && len(def.Check) > 0 && e.commands() {
		if out, err := e.run("", def.Check[0], def.Check[1:]...); err != nil {
			werr = fmt.Errorf("%s refused the change: %s", filepath.Base(def.Check[0]), oneLine(out, err))
		}
	}
	var units []string
	action := map[string]string{}
	if werr == nil && len(changed) > 0 {
		for p := range changed {
			t := files[p].target
			if t == nil {
				t = targetFor(def, p, e)
			}
			if t == nil {
				continue
			}
			for _, u := range t.Units {
				if action[u] != "restart" {
					action[u] = t.Action
				}
			}
		}
		for u := range action {
			units = append(units, u)
		}
		sort.Strings(units)
		for _, u := range units {
			done, err := e.tell(u, action[u])
			if err != nil {
				werr = err
				break
			}
			if !done {
				notes = append(notes, "takes effect when "+strings.TrimSuffix(u, ".service")+" next starts")
			}
		}
	}
	if werr != nil && len(backups) > 0 {
		for i := len(backups) - 1; i >= 0; i-- {
			_ = e.restore(backups[i])
		}
		for _, u := range units {
			_, _ = e.tell(u, action[u]) // the old files are back: best effort
		}
		changed = map[string]bool{}
	}
	if werr == nil {
		for p, f := range files {
			if f.whole && !f.remove {
				if data, err := os.ReadFile(e.path(p)); err == nil {
					m.Files[p] = digest(data)
				}
			}
			if f.remove {
				delete(m.Files, p)
			}
		}
		for k := range m.Keys {
			if !wantedKeys[k] {
				delete(m.Keys, k)
			}
		}
	}
	if def.TakesEffect != "" && len(changed) > 0 {
		notes = append(notes, "takes effect "+def.TakesEffect)
	}

	// Each item's state, read back from the files.
	as := AppState{ID: id, Installed: true, Items: []AppItemState{}}
	counts := map[string]int{}
	for _, w := range items {
		s := AppItemState{Target: w.it.Target, Item: w.it.ItemLabel(), Kind: w.it.Kind, Mode: w.it.Mode, Profile: w.it.Profile, Files: w.files}
		switch {
		case w.na:
			s.State, s.Detail = "not_applicable", w.detail
		case w.failed != nil:
			s.State, s.Detail = "failed", firstLine(w.failed.Error())
		case werr != nil && w.it.Mode == "enforce":
			s.State, s.Detail = "failed", "put back: "+firstLine(werr.Error())
		default:
			s.State = "compliant"
			for _, p := range w.files {
				now := e.itemNow(w, p)
				switch {
				case !now && w.it.Mode == "audit":
					s.State = "different"
				case !now:
					s.State, s.Detail = "failed", p+" is not as the profile sets it"
				case w.it.Mode == "enforce" && !w.before[p] && s.State == "compliant":
					s.State = "changed"
				}
			}
		}
		if s.Files == nil {
			s.Files = []string{}
		}
		counts[s.State]++
		as.Items = append(as.Items, s)
	}
	switch {
	case counts["failed"] > 0:
		as.State = "failed"
	case counts["changed"] > 0:
		as.State = "changed"
	case counts["different"] > 0:
		as.State = "different"
	default:
		as.State = "compliant"
	}
	var parts []string
	for _, k := range []string{"compliant", "changed", "different", "failed", "not_applicable"} {
		if counts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], strings.ReplaceAll(k, "_", " ")))
		}
	}
	as.Detail = strings.Join(parts, ", ")
	if len(notes) > 0 {
		as.Detail += "; " + strings.Join(uniq(notes), "; ")
	}
	if werr != nil {
		as.Detail = firstLine(werr.Error())
	}

	// Events: a failure, a change made by hand put right, an audited item
	// that no longer matches.
	labels := func(state string) []string {
		var out []string
		for _, s := range as.Items {
			if s.State == state {
				out = append(out, id+": "+s.Item)
			}
		}
		return out
	}
	prev := st.States[id]
	if f := labels("failed"); len(f) > 0 && (fresh || prev.State != "failed") {
		a.appEvent(st, "failed", f, as.Detail)
	}
	if c := labels("changed"); len(c) > 0 && !fresh {
		a.appEvent(st, "corrected", c, "changed by hand; LinTune put it right")
	}
	if !fresh {
		was := map[string]string{}
		for _, s := range prev.Items {
			was[s.Target+"\x00"+s.Item] = s.State
		}
		var drift []string
		for _, s := range as.Items {
			if s.State == "different" && was[s.Target+"\x00"+s.Item] == "compliant" {
				drift = append(drift, id+": "+s.Item)
			}
		}
		if len(drift) > 0 {
			a.appEvent(st, "drift", drift, "no longer as the profile in audit mode expects; nothing was changed")
		}
	}
	return as
}

// oneLine puts a command's complaint on one line, as a check's message is
// often spread over two, and keeps it short.
func oneLine(out string, err error) string {
	msg := strings.Join(strings.Fields(out), " ")
	if msg == "" {
		msg = err.Error()
	}
	if len(msg) > 400 {
		msg = msg[:400] + "…"
	}
	return msg
}

// targetFor finds the target a file LinTune wrote belongs to.
func targetFor(def *catalogue.App, p string, e *appEnv) *catalogue.Target {
	for _, t := range def.Targets {
		if t.Dir != "" {
			if ok, _ := filepath.Match(t.Dir, filepath.Dir(p)); ok && t.NameAllowed(filepath.Base(p)) {
				return t
			}
		} else if ok, _ := filepath.Match(t.Path, p); ok {
			return t
		}
	}
	return nil
}

// itemNow reports whether a file holds what an item wants.
func (e *appEnv) itemNow(w *itemWork, p string) bool {
	data, err := os.ReadFile(e.path(p))
	if w.it.Kind != "set" {
		return err == nil && digest(data) == w.desired[p] && e.ownedAsTarget(p, w.target)
	}
	ed, eerr := editorFor(w.target)
	if eerr != nil {
		return false
	}
	cur, found, gerr := ed.Get(data, w.it.Key)
	if gerr != nil {
		return false
	}
	if w.it.Remove {
		return !found
	}
	return found && cur == w.desired[p]
}

// ownedAsTarget reports whether a whole file has the target's mode.
func (e *appEnv) ownedAsTarget(p string, t *catalogue.Target) bool {
	if t == nil {
		return true
	}
	fi, err := os.Stat(e.path(p))
	return err == nil && uint32(fi.Mode().Perm()) == t.FileMode()
}

func (e *appEnv) backup(p string) backup {
	b := backup{Path: p}
	if fi, err := os.Stat(e.path(p)); err == nil {
		b.Existed, b.Mode = true, fi.Mode().Perm()
		b.Content, _ = os.ReadFile(e.path(p))
	}
	return b
}

func (e *appEnv) restore(b backup) error {
	return (&cfgEngine{root: e.root}).restore(b)
}

// writeFile writes a file. A whole file, or a file LinTune creates, gets the
// target's mode, owner and group; a file whose keys are set keeps its own.
func (e *appEnv) writeFile(p string, f *fileWork) error {
	full := e.path(p)
	mode := os.FileMode(f.target.FileMode())
	uid, gid := -1, -1
	if f.existed && !f.whole {
		if fi, err := os.Stat(full); err == nil {
			mode = fi.Mode().Perm()
		}
	} else {
		if n, ok := e.idOf("/etc/passwd", f.target.Owner); ok {
			uid = n
		} else {
			uid = 0
		}
		if n, ok := e.idOf("/etc/group", f.target.Group); ok {
			gid = n
		} else {
			// The group is missing: readable by root alone, never by more.
			gid, mode = 0, mode&0o700
		}
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	tmp := full + ".lintune-new"
	if err := os.WriteFile(tmp, f.want, 0o600); err != nil {
		return err
	}
	if uid >= 0 && os.Geteuid() == 0 {
		if err := os.Chown(tmp, uid, gid); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, full)
}

// tell reloads or restarts the active units matching a name. It reports
// whether any unit was running to be told.
func (e *appEnv) tell(unit, action string) (bool, error) {
	if !e.systemd() {
		return false, nil
	}
	var units []string
	if strings.Contains(unit, "*") {
		out, _ := e.run("", "systemctl", "list-units", "--type=service", "--state=active", "--plain", "--no-legend", "--no-pager", unit)
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(l); len(f) > 0 && strings.HasSuffix(f[0], ".service") {
				units = append(units, f[0])
			}
		}
	} else if _, err := e.run("", "systemctl", "is-active", "--quiet", unit); err == nil {
		units = []string{unit}
	}
	for _, u := range units {
		if out, err := e.run("", "systemctl", action, u); err != nil {
			return true, fmt.Errorf("%s of %s failed: %s", action, u, firstLine(strings.TrimSpace(out+" "+err.Error())))
		}
	}
	return len(units) > 0, nil
}

func (a *Applier) appEvent(st *appConfigState, kind string, items []string, detail string) {
	st.Seq++
	st.Events = append(st.Events, ConfigEvent{Seq: st.Seq, At: a.now(), Kind: kind, Settings: items, Detail: firstLine(detail)})
	if len(st.Events) > maxEvents {
		st.Events = st.Events[len(st.Events)-maxEvents:]
	}
	log.Printf("app config: %s: %s %s", kind, strings.Join(items, ", "), detail)
}

// appConfigTick is the applier's work on application configuration: a
// manifest newly applied (fresh), and the check every minute.
func (a *Applier) appConfigTick(gen uint64, list []protocol.Resource, fresh bool) []ResourceResult {
	var st appConfigState
	_ = readJSON(a.p.AppConfigState(), &st)
	if st.Managed == nil {
		st.Managed = map[string]*appManaged{}
	}
	if st.States == nil {
		st.States = map[string]AppState{}
	}
	desired := st.Apps
	if fresh {
		desired = map[string]resources.AppConfig{}
		for _, r := range list {
			if r.Kind != resources.KindAppConfig {
				continue
			}
			if v, err := resources.Validate(r.Kind, r.ID, r.Spec); err == nil {
				desired[r.ID] = v.(resources.AppConfig)
			}
		}
	} else if len(desired) == 0 && len(st.Managed) == 0 {
		return nil
	} else if a.now().Sub(st.CheckedAt) < appInterval {
		return nil
	}
	e := &appEnv{root: a.p.Root, run: a.runner, testRun: a.settingsTestRun, applierDir: a.p.ApplierDir()}
	ids := map[string]bool{}
	for id := range desired {
		ids[id] = true
	}
	for id := range st.Managed {
		ids[id] = true
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)
	var out []ResourceResult
	states := map[string]AppState{}
	for _, id := range sorted {
		c, want := desired[id]
		m := st.Managed[id]
		if m == nil {
			m = &appManaged{Files: map[string]string{}, Keys: map[string]keyOrigin{}}
			st.Managed[id] = m
		}
		as := a.reconcileApp(e, id, c, want, m, fresh, &st)
		if len(m.Files) == 0 && len(m.Keys) == 0 && !want {
			delete(st.Managed, id)
		}
		if !want {
			continue
		}
		states[id] = as
		if fresh {
			outcome := "unchanged"
			switch as.State {
			case "changed":
				outcome = "changed"
			case "failed":
				outcome = "failed"
			}
			out = append(out, ResourceResult{Kind: resources.KindAppConfig, ID: id, Outcome: outcome, Detail: as.Detail})
		}
	}
	st.Apps, st.States, st.CheckedAt = desired, states, a.now()
	if fresh {
		st.Generation = gen
	}
	if err := writeJSONAtomic(a.p.AppConfigState(), st, 0o600); err != nil {
		log.Printf("app config: %v", err)
	}
	rep := AppConfigReport{Generation: st.Generation, EvaluatedAt: a.now(), Apps: []AppState{}, Events: st.Events}
	if _, pub, err := a.secretsKey(); err == nil {
		rep.SecretsKey = base64.StdEncoding.EncodeToString(pub[:])
	}
	for _, id := range sorted {
		if s, ok := states[id]; ok {
			rep.Apps = append(rep.Apps, s)
		}
	}
	if rep.Events == nil {
		rep.Events = []ConfigEvent{}
	}
	_ = a.writeShared(a.p.AppConfigReport(), rep)
	return out
}

// appConfigSnapshot is for the fetcher and "lintune status".
func appConfigSnapshot(p Paths) (AppConfigReport, error) {
	var r AppConfigReport
	err := readJSON(p.AppConfigReport(), &r)
	return r, err
}

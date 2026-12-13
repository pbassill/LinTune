// SPDX-License-Identifier: Apache-2.0

package catalogue

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Application definitions. A definition says how LinTune finds an
// application on a system, which files a configuration profile may manage
// and in what form, how a change is checked, and how the application takes
// it up. Definitions are part of LinTune's code: a profile names a
// definition and its targets, never a path or a command of its own.

//go:embed applications.json
var rawApps []byte

// Presence says how to tell that an application is installed: any one of
// the packages, snaps or paths is enough.
type Presence struct {
	Packages []string `json:"packages,omitempty"`
	Snaps    []string `json:"snaps,omitempty"`
	Paths    []string `json:"paths,omitempty"`
}

// INIStyle is how keys are written in an INI file.
type INIStyle struct {
	Separator string `json:"separator"`
	Comment   string `json:"comment"`
}

// Target is a file, or a directory of files, that a profile may manage.
type Target struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Path is a single file; Dir a directory whose files are named by
	// Names. Either may have one wildcard segment, such as a PHP version,
	// and then means every match present.
	Path  string `json:"path,omitempty"`
	Dir   string `json:"dir,omitempty"`
	Names string `json:"names,omitempty"`
	// Format, for a Path, allows keys to be set in it, leaving the rest of
	// the file as it is: ini, json, yaml, toml or xml.
	Format string    `json:"format,omitempty"`
	INI    *INIStyle `json:"ini,omitempty"`
	// Whole allows a Path to be written as a whole file. A Dir's files are
	// always whole.
	Whole bool `json:"whole,omitempty"`
	// Syntax, for whole files, is a syntax every file must have: json.
	Syntax string `json:"syntax,omitempty"`
	// Mode, Owner and Group are for files LinTune creates. A file that
	// exists keeps its own when keys are set in it.
	Mode  string `json:"mode,omitempty"`
	Owner string `json:"owner,omitempty"`
	Group string `json:"group,omitempty"`
	// Secrets allows secrets to be written here.
	Secrets bool `json:"secrets,omitempty"`
	// Units are told to take up a change, by Action: reload or restart.
	Units  []string `json:"units,omitempty"`
	Action string   `json:"action,omitempty"`
	Hint   string   `json:"hint,omitempty"`

	names *regexp.Regexp
	mode  uint32
}

// App is one application definition.
type App struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Presence    Presence  `json:"presence"`
	Check       []string  `json:"check,omitempty"`
	Targets     []*Target `json:"targets"`
	TakesEffect string    `json:"takes_effect,omitempty"`
}

var (
	appsByID   map[string]*App
	appsList   []*App
	appIDRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	unitRE     = regexp.MustCompile(`^[a-zA-Z0-9@_.*-]{1,80}\.service$`)
	userRE     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	absPathRE  = regexp.MustCompile(`^(/[A-Za-z0-9._@+-]+)+$|^(/[A-Za-z0-9._@+*-]+)+$`)
	checkArgRE = regexp.MustCompile(`^[A-Za-z0-9/._=:+@-]{1,200}$`)
)

func init() {
	var doc struct {
		Version      int    `json:"version"`
		Note         string `json:"note"`
		Applications []*App `json:"applications"`
	}
	d := json.NewDecoder(bytes.NewReader(rawApps))
	d.DisallowUnknownFields()
	if err := d.Decode(&doc); err != nil {
		panic("application definitions: " + err.Error())
	}
	appsByID = map[string]*App{}
	for _, a := range doc.Applications {
		if err := a.check(); err != nil {
			panic(fmt.Sprintf("application definition %s: %v", a.ID, err))
		}
		if appsByID[a.ID] != nil {
			panic("application definition defined twice: " + a.ID)
		}
		appsByID[a.ID] = a
		appsList = append(appsList, a)
	}
}

// globSegment reports whether p has at most one wildcard, as a whole
// segment or within one, and no other glob syntax.
func globOK(p string) bool {
	if strings.ContainsAny(p, "?[]\\") || strings.Count(p, "*") > 1 {
		return false
	}
	return path.Clean(p) == p && !strings.Contains(p, "..")
}

func (a *App) check() error {
	if !appIDRE.MatchString(a.ID) || a.Title == "" || a.Description == "" {
		return fmt.Errorf("id, title and description are required")
	}
	if len(a.Presence.Packages)+len(a.Presence.Snaps)+len(a.Presence.Paths) == 0 {
		return fmt.Errorf("no way to tell whether it is installed")
	}
	for _, p := range a.Presence.Paths {
		if !strings.HasPrefix(p, "/") || !globOK(p) || strings.Contains(p, "*") {
			return fmt.Errorf("presence path %q", p)
		}
	}
	if len(a.Check) > 0 {
		if !strings.HasPrefix(a.Check[0], "/") {
			return fmt.Errorf("the check command must be an absolute path")
		}
		for _, x := range a.Check {
			if !checkArgRE.MatchString(x) {
				return fmt.Errorf("check argument %q", x)
			}
		}
	}
	if len(a.Targets) == 0 {
		return fmt.Errorf("no targets")
	}
	seen := map[string]bool{}
	for _, t := range a.Targets {
		if !appIDRE.MatchString(t.ID) || seen[t.ID] || t.Title == "" {
			return fmt.Errorf("target %q: id and title", t.ID)
		}
		seen[t.ID] = true
		if (t.Path == "") == (t.Dir == "") {
			return fmt.Errorf("target %s: exactly one of path and dir", t.ID)
		}
		p := t.Path + t.Dir
		if !absPathRE.MatchString(p) || !globOK(p) {
			return fmt.Errorf("target %s: path %q", t.ID, p)
		}
		if t.Dir != "" {
			if t.Names == "" || !strings.HasPrefix(t.Names, "^") || !strings.HasSuffix(t.Names, "$") || t.Format != "" || t.Whole {
				return fmt.Errorf("target %s: a directory needs an anchored pattern for names, and holds whole files only", t.ID)
			}
			re, err := regexp.Compile(t.Names)
			if err != nil {
				return fmt.Errorf("target %s: %v", t.ID, err)
			}
			if re.MatchString(".") || re.MatchString("..") || re.MatchString("a/b") {
				return fmt.Errorf("target %s: names may not be . or .. or hold a slash", t.ID)
			}
			t.names = re
		} else {
			if t.Names != "" {
				return fmt.Errorf("target %s: names are for directories", t.ID)
			}
			if t.Format == "" && !t.Whole {
				return fmt.Errorf("target %s: a file needs a format, or whole files allowed", t.ID)
			}
		}
		switch t.Format {
		case "", "json", "yaml", "toml", "xml":
			if t.INI != nil {
				return fmt.Errorf("target %s: INI style for a file not in INI", t.ID)
			}
		case "ini":
			if t.INI == nil || (t.INI.Separator != "=" && t.INI.Separator != " = ") || (t.INI.Comment != ";" && t.INI.Comment != "#") {
				return fmt.Errorf("target %s: INI style", t.ID)
			}
		default:
			return fmt.Errorf("target %s: unknown format %q", t.ID, t.Format)
		}
		if t.Syntax != "" && t.Syntax != "json" {
			return fmt.Errorf("target %s: unknown syntax", t.ID)
		}
		if t.Mode == "" {
			t.Mode = "0644"
		}
		m, err := strconv.ParseUint(t.Mode, 8, 32)
		if err != nil || m&^0o777 != 0 || m&0o133 != 0 {
			// Never executable, nor writable by anyone but the owner.
			return fmt.Errorf("target %s: mode %q", t.ID, t.Mode)
		}
		t.mode = uint32(m)
		if t.Secrets && m&0o007 != 0 {
			return fmt.Errorf("target %s: a file that may hold secrets cannot be readable by everyone", t.ID)
		}
		if t.Owner == "" {
			t.Owner = "root"
		}
		if t.Group == "" {
			t.Group = "root"
		}
		if !userRE.MatchString(t.Owner) || !userRE.MatchString(t.Group) {
			return fmt.Errorf("target %s: owner or group", t.ID)
		}
		for _, u := range t.Units {
			if !unitRE.MatchString(u) {
				return fmt.Errorf("target %s: unit %q", t.ID, u)
			}
		}
		switch {
		case len(t.Units) == 0 && t.Action == "":
		case len(t.Units) > 0 && (t.Action == "reload" || t.Action == "restart"):
		default:
			return fmt.Errorf("target %s: units need an action of reload or restart", t.ID)
		}
	}
	return nil
}

// RawApps is the definitions file, for the server.
func RawApps() []byte { return rawApps }

// LookupApp returns a definition.
func LookupApp(id string) (*App, bool) { a, ok := appsByID[id]; return a, ok }

// Apps returns every definition, in the file's order.
func Apps() []*App { return appsList }

// Target returns one of the definition's targets.
func (a *App) Target(id string) (*Target, bool) {
	for _, t := range a.Targets {
		if t.ID == id {
			return t, true
		}
	}
	return nil, false
}

// NameAllowed reports whether a file may be given this name in a directory.
func (t *Target) NameAllowed(name string) bool { return t.names != nil && t.names.MatchString(name) }

// FileMode is the mode of files LinTune creates.
func (t *Target) FileMode() uint32 { return t.mode }

// Structured reports whether keys may be set in the target.
func (t *Target) Structured() bool { return t.Format != "" }

// WholeFiles reports whether whole files may be written to the target.
func (t *Target) WholeFiles() bool { return t.Dir != "" || t.Whole }

// Location is the target's path or directory.
func (t *Target) Location() string { return t.Path + t.Dir }

// UnitNames lists the units of every target, sorted, for the console.
func (a *App) UnitNames() []string {
	set := map[string]bool{}
	for _, t := range a.Targets {
		for _, u := range t.Units {
			set[u] = true
		}
	}
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

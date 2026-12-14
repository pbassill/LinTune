// SPDX-License-Identifier: Apache-2.0

// Package catalogue holds the settings catalogue: every operating system
// setting LinTune can manage, described as data. The console builds its
// forms from it, and the signing service and the agent check every value in
// a manifest against it, so that a value outside a setting's type and range
// is refused before anything acts on it.
package catalogue

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed settings.json
var raw []byte

// Setting is one entry of the catalogue.
type Setting struct {
	ID          string            `json:"id"`
	Domain      string            `json:"domain"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Type        string            `json:"type"` // bool, int, enum, string, list, rules, text
	Provider    string            `json:"provider"`
	Releases    []string          `json:"releases"`
	Key         string            `json:"key,omitempty"`
	Keys        []string          `json:"keys,omitempty"`
	Units       []string          `json:"units,omitempty"`
	Values      []string          `json:"values,omitempty"`
	Map         map[string]string `json:"map,omitempty"`
	Min         *int64            `json:"min,omitempty"`
	Max         *int64            `json:"max,omitempty"`
	Pattern     string            `json:"pattern,omitempty"`
	MaxItems    int               `json:"max_items,omitempty"`
	MaxLength   int               `json:"max_length,omitempty"`
	// Stricter says which way is the stricter: "true", "false", "higher",
	// "lower", "none", or a list of values from strictest to least strict.
	Direction    json.RawMessage `json:"stricter"`
	Default      json.RawMessage `json:"default"`
	Connectivity bool            `json:"connectivity,omitempty"`
	CheckOnly    bool            `json:"check_only,omitempty"`
	Function     string          `json:"function,omitempty"`
	DconfType    string          `json:"dconf_type,omitempty"`
	Invert       bool            `json:"invert,omitempty"`
	// Preference: a desktop setting people may change for themselves unless
	// desktop.lock_preferences is on.
	Preference bool `json:"preference,omitempty"`
	// Since is the first agent version that knows the setting; the server
	// leaves it out of the manifests of older agents.
	Since string `json:"since,omitempty"`

	re *regexp.Regexp
}

// Rule is one inbound firewall rule.
type Rule struct {
	Proto  string `json:"proto"` // tcp or udp
	From   string `json:"from,omitempty"`
	Port   int    `json:"port"`
	To     int    `json:"to,omitempty"` // the end of a range
	Reason string `json:"reason"`
}

var (
	byID     map[string]*Setting
	ordered  []*Setting
	reasonRE = regexp.MustCompile(`^[^\x00-\x1f"\\]{3,120}$`)
)

func init() {
	var doc struct {
		Version  int        `json:"version"`
		Note     string     `json:"note"`
		Settings []*Setting `json:"settings"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&doc); err != nil {
		panic("catalogue: " + err.Error())
	}
	byID = map[string]*Setting{}
	for _, s := range doc.Settings {
		if s.Pattern != "" {
			s.re = regexp.MustCompile(s.Pattern)
		}
		if _, dup := byID[s.ID]; dup {
			panic("catalogue: duplicate " + s.ID)
		}
		if err := s.Check(s.Default); err != nil {
			panic("catalogue: default of " + s.ID + ": " + err.Error())
		}
		byID[s.ID] = s
		ordered = append(ordered, s)
	}
}

// Raw is the catalogue as published to the console.
func Raw() []byte { return raw }

// Lookup returns a setting by identifier.
func Lookup(id string) (*Setting, bool) {
	s, ok := byID[id]
	return s, ok
}

// All returns every setting, in catalogue order.
func All() []*Setting { return ordered }

// AppliesTo reports whether the setting is defined for a release.
func (s *Setting) AppliesTo(release string) bool {
	for _, r := range s.Releases {
		if r == release {
			return true
		}
	}
	return false
}

func strict(v json.RawMessage, out any) error {
	d := json.NewDecoder(bytes.NewReader(v))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

// Check checks a value against the setting's type and range.
func (s *Setting) Check(v json.RawMessage) error {
	switch s.Type {
	case "bool":
		var b bool
		return strict(v, &b)
	case "int":
		var n int64
		if err := strict(v, &n); err != nil {
			return errors.New("not a whole number")
		}
		if (s.Min != nil && n < *s.Min) || (s.Max != nil && n > *s.Max) {
			return fmt.Errorf("%d is outside %d to %d", n, deref(s.Min), deref(s.Max))
		}
		return nil
	case "enum":
		var e string
		if err := strict(v, &e); err != nil {
			return errors.New("not a string")
		}
		for _, x := range s.Values {
			if x == e {
				return nil
			}
		}
		return fmt.Errorf("%q is not one of %s", e, strings.Join(s.Values, ", "))
	case "string", "text":
		var t string
		if err := strict(v, &t); err != nil {
			return errors.New("not a string")
		}
		if s.MaxLength > 0 && len(t) > s.MaxLength {
			return fmt.Errorf("longer than %d characters", s.MaxLength)
		}
		if s.Type == "string" && (len(t) > 255 || strings.ContainsAny(t, "\n\r")) {
			return errors.New("not a single short line")
		}
		if s.re != nil && !s.re.MatchString(t) {
			return errors.New("not in the form required")
		}
		return nil
	case "list":
		var l []string
		if err := strict(v, &l); err != nil {
			return errors.New("not a list of strings")
		}
		if s.MaxItems > 0 && len(l) > s.MaxItems {
			return fmt.Errorf("more than %d items", s.MaxItems)
		}
		seen := map[string]bool{}
		for _, x := range l {
			if seen[x] {
				return fmt.Errorf("%q is listed twice", x)
			}
			seen[x] = true
			if len(s.Values) > 0 {
				ok := false
				for _, y := range s.Values {
					ok = ok || x == y
				}
				if !ok {
					return fmt.Errorf("%q is not one of %s", x, strings.Join(s.Values, ", "))
				}
			} else if s.re != nil && !s.re.MatchString(x) {
				return fmt.Errorf("%q is not in the form required", x)
			}
		}
		return nil
	case "rules":
		var rules []Rule
		if err := strict(v, &rules); err != nil {
			return errors.New("not a list of rules")
		}
		if s.MaxItems > 0 && len(rules) > s.MaxItems {
			return fmt.Errorf("more than %d rules", s.MaxItems)
		}
		for i, r := range rules {
			if err := r.Check(); err != nil {
				return fmt.Errorf("rule %d: %w", i+1, err)
			}
		}
		return nil
	}
	return fmt.Errorf("unknown type %s", s.Type)
}

// Check checks one firewall rule.
func (r Rule) Check() error {
	if r.Proto != "tcp" && r.Proto != "udp" {
		return errors.New("the protocol must be tcp or udp")
	}
	if r.Port < 1 || r.Port > 65535 || (r.To != 0 && (r.To <= r.Port || r.To > 65535)) {
		return errors.New("not a port or range of ports")
	}
	if r.From != "" {
		if _, err := netip.ParsePrefix(r.From); err != nil {
			if _, err := netip.ParseAddr(r.From); err != nil {
				return errors.New("the source is not an address or network")
			}
		}
	}
	if !reasonRE.MatchString(r.Reason) {
		return errors.New("every rule needs a reason of 3 to 120 characters")
	}
	return nil
}

func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// Text is a value as the providers write it: a bool as true or false, a
// number in decimal, a string as it is.
func Text(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	return strings.TrimSpace(string(v))
}

// Stricter compares two values of a setting: negative when a is stricter
// than b, positive when b is, and zero when they are equal or the setting
// has no stricter direction.
func (s *Setting) Stricter(a, b json.RawMessage) int {
	var dir string
	var order []string
	if json.Unmarshal(s.Direction, &dir) != nil {
		_ = json.Unmarshal(s.Direction, &order)
	}
	ta, tb := Text(a), Text(b)
	switch {
	case dir == "true" || dir == "false":
		if ta == tb {
			return 0
		}
		if ta == dir {
			return -1
		}
		return 1
	case dir == "higher" || dir == "lower":
		na, _ := strconv.ParseInt(ta, 10, 64)
		nb, _ := strconv.ParseInt(tb, 10, 64)
		if dir == "lower" {
			na, nb = nb, na
		}
		switch {
		case na > nb:
			return -1
		case na < nb:
			return 1
		}
		return 0
	case len(order) > 0:
		return index(order, ta) - index(order, tb)
	}
	return 0
}

func index(order []string, v string) int {
	for i, x := range order {
		if x == v {
			return i
		}
	}
	return len(order)
}

// Domains lists the domains in catalogue order.
func Domains() []string {
	seen := map[string]int{}
	var out []string
	for i, s := range ordered {
		if _, ok := seen[s.Domain]; !ok {
			seen[s.Domain] = i
			out = append(out, s.Domain)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return seen[out[i]] < seen[out[j]] })
	return out
}

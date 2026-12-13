// SPDX-License-Identifier: Apache-2.0

package catalogue

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The standard configurations are data the server reads; these tests hold
// them to the catalogue, so that a standard can never carry a value the
// signing service or the agent would refuse.

type stdVariable struct {
	Min     *int64   `json:"min,omitempty"`
	Max     *int64   `json:"max,omitempty"`
	Allowed []string `json:"allowed,omitempty"`
}

type stdSetting struct {
	ID       string          `json:"id"`
	Value    json.RawMessage `json:"value"`
	Control  string          `json:"control"`
	Ref      string          `json:"ref"`
	Variants []string        `json:"variants,omitempty"`
	Variable *stdVariable    `json:"variable,omitempty"`
	Affects  string          `json:"affects,omitempty"`
}

type stdManual struct {
	Control  string   `json:"control"`
	Title    string   `json:"title"`
	How      string   `json:"how"`
	Variants []string `json:"variants,omitempty"`
}

type stdVersion struct {
	Version  string `json:"version"`
	Released string `json:"released"`
	Follows  string `json:"follows"`
	Includes *struct {
		Standard string `json:"standard"`
		Version  string `json:"version"`
	} `json:"includes,omitempty"`
	Controls []struct {
		ID    string `json:"id"`
		Title string `json:"title"`
	} `json:"controls"`
	Settings []stdSetting `json:"settings"`
	Manual   []stdManual  `json:"manual"`
}

type standard struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Order       int          `json:"order"`
	Description string       `json:"description"`
	Notice      string       `json:"notice,omitempty"`
	Versions    []stdVersion `json:"versions"`
}

func loadStandards(t *testing.T) []standard {
	t.Helper()
	b, err := os.ReadFile("standards.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version   int        `json:"version"`
		Note      string     `json:"note"`
		Standards []standard `json:"standards"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("standards.json: %v", err)
	}
	return doc.Standards
}

var variants = map[string]bool{"workstation": true, "server": true}

func variantsOf(v []string) []string {
	if len(v) == 0 {
		return []string{"workstation", "server"}
	}
	return v
}

func TestStandardsAreBuiltFromTheCatalogue(t *testing.T) {
	stds := loadStandards(t)
	if len(stds) != 3 {
		t.Fatalf("want three standard configurations, have %d", len(stds))
	}
	byID := map[string]standard{}
	for _, s := range stds {
		byID[s.ID] = s
	}
	for _, std := range stds {
		if std.Name == "" || std.Description == "" || len(std.Versions) == 0 {
			t.Errorf("%s: incomplete", std.ID)
		}
		for _, v := range std.Versions {
			where := std.ID + " " + v.Version
			if v.Follows == "" || v.Released == "" {
				t.Errorf("%s: says neither what it follows nor when it was released", where)
			}
			controls := map[string]bool{}
			for _, c := range v.Controls {
				controls[c.ID] = true
			}
			seen := map[string]bool{}
			for _, s := range v.Settings {
				def, ok := Lookup(s.ID)
				if !ok {
					t.Errorf("%s: %s is not in the catalogue", where, s.ID)
					continue
				}
				if err := def.Check(s.Value); err != nil {
					t.Errorf("%s: %s: %v", where, s.ID, err)
				}
				if !controls[s.Control] {
					t.Errorf("%s: %s names an unknown control %q", where, s.ID, s.Control)
				}
				if len(strings.TrimSpace(s.Ref)) < 10 {
					t.Errorf("%s: %s says too little about the requirement it serves", where, s.ID)
				}
				for _, vr := range variantsOf(s.Variants) {
					if !variants[vr] {
						t.Errorf("%s: %s: unknown variant %q", where, s.ID, vr)
					}
					if seen[s.ID+"/"+vr] {
						t.Errorf("%s: %s appears twice for %s", where, s.ID, vr)
					}
					seen[s.ID+"/"+vr] = true
				}
				if s.Variable != nil {
					checkVariable(t, where, def, s)
				}
			}
			for _, m := range v.Manual {
				if !controls[m.Control] || m.Title == "" || m.How == "" {
					t.Errorf("%s: a requirement assessed by hand is incomplete: %q", where, m.Title)
				}
			}
			if v.Includes != nil {
				inc, ok := byID[v.Includes.Standard]
				if !ok {
					t.Fatalf("%s: includes an unknown standard", where)
				}
				found := false
				for _, iv := range inc.Versions {
					if iv.Version != v.Includes.Version {
						continue
					}
					found = true
					// What a level adds may make a setting stricter, never laxer.
					base := map[string]json.RawMessage{}
					for _, s := range iv.Settings {
						for _, vr := range variantsOf(s.Variants) {
							base[s.ID+"/"+vr] = s.Value
						}
					}
					for _, s := range v.Settings {
						def, _ := Lookup(s.ID)
						for _, vr := range variantsOf(s.Variants) {
							if b, ok := base[s.ID+"/"+vr]; ok && def.Stricter(s.Value, b) > 0 {
								t.Errorf("%s: %s (%s) is laxer than the level it contains", where, s.ID, vr)
							}
						}
					}
				}
				if !found {
					t.Errorf("%s: includes a version that does not exist", where)
				}
			}
		}
	}
}

func checkVariable(t *testing.T, where string, def *Setting, s stdSetting) {
	t.Helper()
	v := s.Variable
	if v.Min != nil || v.Max != nil {
		if def.Type != "int" || v.Min == nil || v.Max == nil || *v.Min > *v.Max {
			t.Errorf("%s: %s: a range needs a whole-number setting and both ends", where, s.ID)
			return
		}
		if (def.Min != nil && *v.Min < *def.Min) || (def.Max != nil && *v.Max > *def.Max) {
			t.Errorf("%s: %s: the range goes beyond the catalogue's", where, s.ID)
		}
		var n int64
		if json.Unmarshal(s.Value, &n) != nil || n < *v.Min || n > *v.Max {
			t.Errorf("%s: %s: the standard's own value is outside its range", where, s.ID)
		}
	}
	for _, a := range v.Allowed {
		if err := def.Check(json.RawMessage(`"` + a + `"`)); err != nil {
			t.Errorf("%s: %s: allowed value %q: %v", where, s.ID, a, err)
		}
	}
}

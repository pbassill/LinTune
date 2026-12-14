// SPDX-License-Identifier: Apache-2.0

package catalogue

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"testing"
)

// The roles are read by the server alone, so they are not built into the
// agent or the signing service; this test holds them to the same rules the
// console applies, and to the settings and standards they name.

type roleItem struct {
	Need      string `json:"need"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Package   string `json:"package"`
	Source    string `json:"source"`
	Publisher string `json:"publisher"`
	Note      string `json:"note"`
}

type roleRepo struct {
	ID, Name, Title, Publisher, URI, Suites, Components string
	KeyURL                                              string `json:"key_url"`
	Instructions                                        string
}

type role struct {
	ID          string   `json:"id"`
	Order       int      `json:"order"`
	Name        string   `json:"name"`
	Class       string   `json:"class"`
	Group       string   `json:"group"`
	Login       []string `json:"login"`
	Extends     string   `json:"extends"`
	Description string   `json:"description"`
	Standards   []string `json:"standards"`
	Profile     *struct {
		Name        string                     `json:"name"`
		Description string                     `json:"description"`
		Settings    map[string]json.RawMessage `json:"settings"`
	} `json:"profile"`
	Items []roleItem `json:"items"`
}

func TestRoles(t *testing.T) {
	data, err := os.ReadFile("roles.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Note         string     `json:"note"`
		Repositories []roleRepo `json:"repositories"`
		Roles        []role     `json:"roles"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&doc); err != nil {
		t.Fatalf("roles.json: %v", err)
	}
	stdData, _ := os.ReadFile("standards.json")
	var std struct {
		Standards []struct {
			ID string `json:"id"`
		} `json:"standards"`
	}
	if err := json.Unmarshal(stdData, &std); err != nil {
		t.Fatal(err)
	}
	standards := map[string]bool{}
	for _, s := range std.Standards {
		standards[s.ID] = true
	}
	repos := map[string]bool{}
	https := regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9._~%/:-]*$`)
	for _, r := range doc.Repositories {
		if repos[r.ID] || !regexp.MustCompile(`^[a-z][a-z0-9-]{0,40}$`).MatchString(r.Name) || !https.MatchString(r.URI) || !https.MatchString(r.KeyURL) || r.Suites == "" {
			t.Errorf("repository %+v", r)
		}
		repos[r.ID] = true
	}
	debName := regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,99}$`)
	snapName := regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	group := regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	sources := map[string]bool{"main": true, "universe": true, "restricted": true, "snap": true, "toolkit": true, "publisher": true, "web": true, "planned": true}
	ids := map[string]bool{}
	for _, r := range doc.Roles {
		if ids[r.ID] || r.Name == "" || len(r.Name) > 100 || len(r.Description) > 500 || r.Group == "" || len(r.Group) > 120 || (r.Class != "workstation" && r.Class != "server") {
			t.Errorf("role %s: identity", r.ID)
		}
		ids[r.ID] = true
		for _, g := range r.Login {
			if !group.MatchString(g) {
				t.Errorf("role %s: login group %q", r.ID, g)
			}
		}
		for _, s := range r.Standards {
			if !standards[s] {
				t.Errorf("role %s: no standard %q", r.ID, s)
			}
		}
		if r.Profile != nil {
			if r.Profile.Name == "" || len(r.Profile.Name) > 100 {
				t.Errorf("role %s: profile name", r.ID)
			}
			for id, v := range r.Profile.Settings {
				s, ok := Lookup(id)
				if !ok {
					t.Errorf("role %s: no setting %s", r.ID, id)
					continue
				}
				if err := s.Check(v); err != nil {
					t.Errorf("role %s: %s: %v", r.ID, id, err)
				}
			}
		}
		for _, it := range r.Items {
			src, repo, _ := cutRepo(it.Source)
			if it.Need == "" || it.Name == "" || len(it.Name) > 100 || len(it.Note) > 500 {
				t.Errorf("role %s: item %+v", r.ID, it)
			}
			switch {
			case src == "repository":
				if !repos[repo] || it.Kind != "deb" || !debName.MatchString(it.Package) {
					t.Errorf("role %s: %s from repository %q", r.ID, it.Name, repo)
				}
			case !sources[src]:
				t.Errorf("role %s: %s has source %q", r.ID, it.Name, it.Source)
			case src == "snap":
				if it.Kind != "snap" || !snapName.MatchString(it.Package) {
					t.Errorf("role %s: snap %+v", r.ID, it)
				}
			case src == "main" || src == "universe" || src == "restricted":
				if it.Kind != "deb" || !debName.MatchString(it.Package) {
					t.Errorf("role %s: package %+v", r.ID, it)
				}
			default:
				// Listed, not deployed: there is nothing to install, so the
				// note must say where it comes from.
				if it.Kind != "" || it.Package != "" || it.Note == "" {
					t.Errorf("role %s: %s is listed only, and says why", r.ID, it.Name)
				}
			}
		}
	}
	for _, r := range doc.Roles {
		if r.Extends != "" && (!ids[r.Extends] || r.Extends == r.ID) {
			t.Errorf("role %s extends %q", r.ID, r.Extends)
		}
	}
}

func cutRepo(s string) (string, string, bool) {
	if len(s) > 11 && s[:11] == "repository:" {
		return "repository", s[11:], true
	}
	return s, "", false
}

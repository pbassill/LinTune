// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/pbassill/lintune/core/appcfg"
	"github.com/pbassill/lintune/core/catalogue"
)

// KindAppConfig carries the configuration of one application, from the
// profiles assigned to the system. Its ID names the application definition,
// which alone says which files may be written and which commands check and
// reload the application.
const KindAppConfig = "app_config"

func init() { Order[KindAppConfig] = 14 }

// Limits on an application's configuration.
const (
	MaxAppItems   = 200
	MaxAppContent = 256 * 1024
	MaxAppVars    = 300
	MaxAppSecrets = 100
)

// AppItem is one managed item: a key set in a file (set), a whole file as
// given (file), or a whole file rendered from a template (template).
type AppItem struct {
	Target string `json:"target"`
	Kind   string `json:"kind"`
	// Name is a file's name, in a target that is a directory.
	Name string `json:"name,omitempty"`
	// Key and Value, for set. Remove makes sure the key is absent.
	Key     []string        `json:"key,omitempty"`
	Value   json.RawMessage `json:"value,omitempty"`
	Remove  bool            `json:"remove,omitempty"`
	Content string          `json:"content,omitempty"`
	Mode    string          `json:"mode"` // enforce or audit
	Profile string          `json:"profile"`
}

// AppConfig is the configuration of one application on one system.
type AppConfig struct {
	Items []AppItem `json:"items"`
	// Vars are the variables the items use, resolved for this system.
	Vars map[string]json.RawMessage `json:"vars,omitempty"`
	// Facts are the system's facts, as the server knows them.
	Facts map[string]string `json:"facts,omitempty"`
	// Secrets are sealed to the system's own key, SecretsKey, so that a
	// secret is of no use read from another system's manifest.
	Secrets    map[string]string `json:"secrets,omitempty"`
	SecretsKey string            `json:"secrets_key,omitempty"`
}

var b64RE = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

// ItemLabel names an item for reports: its file, or its key.
func (it AppItem) ItemLabel() string {
	if it.Kind == "set" {
		return strings.Join(it.Key, " / ")
	}
	if it.Name != "" {
		return it.Name
	}
	return "(the whole file)"
}

// Refs lists what an item's templates refer to.
func (it AppItem) Refs() ([]appcfg.Ref, error) {
	switch it.Kind {
	case "template":
		t, err := appcfg.Parse(it.Content)
		if err != nil {
			return nil, err
		}
		return t.Refs(), nil
	case "set":
		if it.Remove {
			return nil, nil
		}
		return appcfg.ValueRefs(it.Value)
	}
	return nil, nil
}

func validateAppConfig(id string, spec []byte) (any, error) {
	var c AppConfig
	if err := decode(spec, &c); err != nil {
		return nil, err
	}
	app, ok := catalogue.LookupApp(id)
	if !ok {
		return nil, fmt.Errorf("app config: %q is not an application LinTune defines", id)
	}
	if len(c.Items) == 0 || len(c.Items) > MaxAppItems {
		return nil, fmt.Errorf("app config: 1 to %d items", MaxAppItems)
	}
	seen := map[string]string{}
	for i, it := range c.Items {
		where := fmt.Sprintf("app config: item %d", i+1)
		t, ok := app.Target(it.Target)
		if !ok {
			return nil, fmt.Errorf("%s: %s has no target %q", where, id, it.Target)
		}
		if it.Mode != "enforce" && it.Mode != "audit" {
			return nil, fmt.Errorf("%s: mode is enforce or audit", where)
		}
		if !profileNameRE.MatchString(it.Profile) {
			return nil, fmt.Errorf("%s: invalid profile name", where)
		}
		var key, form string
		switch it.Kind {
		case "set":
			if !t.Structured() {
				return nil, fmt.Errorf("%s: keys cannot be set in %s", where, t.ID)
			}
			if it.Name != "" || it.Content != "" {
				return nil, fmt.Errorf("%s: a key has no name or content", where)
			}
			if err := appcfg.CheckPath(t.Format, it.Key); err != nil {
				return nil, fmt.Errorf("%s: %v", where, err)
			}
			if it.Remove != (len(it.Value) == 0) {
				return nil, fmt.Errorf("%s: a key has a value, or is removed", where)
			}
			if !it.Remove {
				if err := appcfg.CheckValue(t.Format, it.Value); err != nil {
					return nil, fmt.Errorf("%s: %v", where, err)
				}
			}
			kb, _ := json.Marshal(it.Key)
			key, form = it.Target+"\x00"+string(kb), "keys"
		case "file", "template":
			if !t.WholeFiles() {
				return nil, fmt.Errorf("%s: %s takes keys, not whole files", where, t.ID)
			}
			if len(it.Key) > 0 || len(it.Value) > 0 || it.Remove {
				return nil, fmt.Errorf("%s: a file has no key or value", where)
			}
			if t.Dir != "" && !t.NameAllowed(it.Name) {
				return nil, fmt.Errorf("%s: %q is not a name allowed in %s (%s)", where, it.Name, t.Dir, t.Names)
			}
			if t.Dir == "" && it.Name != "" {
				return nil, fmt.Errorf("%s: %s is a single file and takes no name", where, t.ID)
			}
			if len(it.Content) > MaxAppContent || strings.ContainsRune(it.Content, 0) || strings.ToValidUTF8(it.Content, "�") != it.Content {
				return nil, fmt.Errorf("%s: content is text of at most 256 KiB", where)
			}
			if it.Kind == "file" && t.Syntax == "json" {
				if err := appcfg.ValidJSON([]byte(it.Content)); err != nil {
					return nil, fmt.Errorf("%s: %v", where, err)
				}
			}
			key, form = it.Target+"\x00"+it.Name, "whole"
		default:
			return nil, fmt.Errorf("%s: kind is set, file or template", where)
		}
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("%s: the same file or key is managed twice", where)
		}
		seen[key] = form
		refs, err := it.Refs()
		if err != nil {
			return nil, fmt.Errorf("%s: %v", where, err)
		}
		for _, r := range refs {
			if r.NS == appcfg.NSSecret {
				if !t.Secrets {
					return nil, fmt.Errorf("%s: %s may not hold secrets", where, t.ID)
				}
			}
		}
	}
	// A single file is managed either whole or by its keys, not both.
	forms := map[string]map[string]bool{}
	for k, form := range seen {
		target := strings.SplitN(k, "\x00", 2)[0]
		if forms[target] == nil {
			forms[target] = map[string]bool{}
		}
		forms[target][form] = true
		if len(forms[target]) > 1 {
			return nil, fmt.Errorf("app config: %s is managed both whole and by its keys", target)
		}
	}
	if len(c.Vars) > MaxAppVars {
		return nil, errors.New("app config: too many variables")
	}
	for n, v := range c.Vars {
		if !appcfg.ValidName(n) {
			return nil, fmt.Errorf("app config: variable name %q", n)
		}
		if err := appcfg.CheckVariable(v); err != nil {
			return nil, fmt.Errorf("app config: variable %s: %v", n, err)
		}
	}
	for n, v := range c.Facts {
		if _, ok := appcfg.Facts[n]; !ok || len(v) > 255 || strings.ContainsAny(v, "\x00\r\n") {
			return nil, fmt.Errorf("app config: fact %q", n)
		}
	}
	if len(c.Secrets) > MaxAppSecrets {
		return nil, errors.New("app config: too many secrets")
	}
	for n, s := range c.Secrets {
		if !appcfg.ValidName(n) || len(s) > 12000 || !b64RE.MatchString(s) {
			return nil, fmt.Errorf("app config: secret %q", n)
		}
	}
	if len(c.Secrets) > 0 || c.SecretsKey != "" {
		if k, err := base64.StdEncoding.DecodeString(c.SecretsKey); err != nil || len(k) != 32 {
			return nil, errors.New("app config: secrets need the 32-byte key of the system they are sealed to")
		}
	}
	return c, nil
}

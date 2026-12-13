// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/pbassill/lintune/core/catalogue"
)

// KindOSSettings carries the operating system settings in force on a system,
// from the profiles assigned to it, each checked against the catalogue.
const KindOSSettings = "os_settings"

func init() { Order[KindOSSettings] = 12 }

// SettingValue is one setting's value, whether the agent enforces it or only
// reports on it, and the profile it comes from.
type SettingValue struct {
	Value   json.RawMessage `json:"value"`
	Mode    string          `json:"mode"` // enforce or audit
	Profile string          `json:"profile"`
}

// OSSettings is the set of settings in force.
type OSSettings struct {
	Settings map[string]SettingValue `json:"settings"`
}

var profileNameRE = regexp.MustCompile(`^[^\x00-\x1f]{1,80}$`)

func validateOSSettings(id string, spec []byte) (any, error) {
	var o OSSettings
	if err := decode(spec, &o); err != nil {
		return nil, err
	}
	if id != "settings" {
		return nil, errors.New("os settings: id must be settings")
	}
	if len(o.Settings) > 500 {
		return nil, errors.New("os settings: too many settings")
	}
	for name, v := range o.Settings {
		s, ok := catalogue.Lookup(name)
		if !ok {
			return nil, fmt.Errorf("os settings: %s is not in the catalogue", name)
		}
		if v.Mode != "enforce" && v.Mode != "audit" {
			return nil, fmt.Errorf("os settings: %s: mode is enforce or audit", name)
		}
		if s.CheckOnly && v.Mode == "enforce" {
			// A setting the agent can only check is reported, never enforced.
			return nil, fmt.Errorf("os settings: %s is checked only, so its mode is audit", name)
		}
		if !profileNameRE.MatchString(v.Profile) {
			return nil, fmt.Errorf("os settings: %s: invalid profile name", name)
		}
		if err := s.Check(v.Value); err != nil {
			return nil, fmt.Errorf("os settings: %s: %w", name, err)
		}
	}
	return o, nil
}

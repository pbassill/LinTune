// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAppConfigRules(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	good := map[string]string{
		"apache2":     `{"items":[{"target":"conf","kind":"file","name":"lintune-tls.conf","content":"SSLProtocol -all +TLSv1.3\n","mode":"enforce","profile":"Web"}]}`,
		"php":         `{"items":[{"target":"cli-ini","kind":"set","key":["PHP","expose_php"],"value":"Off","mode":"audit","profile":"PHP"},{"target":"fpm-conf","kind":"template","name":"99-lintune-s.ini","content":"x={{secret.pw}} {{var.host}}\n","mode":"enforce","profile":"PHP"}],"vars":{"host":"cache"},"secrets":{"pw":"c2VhbGVk"},"secrets_key":"` + key + `"}`,
		"firefox":     `{"items":[{"target":"policies","kind":"set","key":["policies","Homepage","URL"],"value":"https://{{fact.fqdn}}/","mode":"enforce","profile":"Browser"}],"facts":{"fqdn":"ws1.example.org"}}`,
		"wazuh-agent": `{"items":[{"target":"ossec","kind":"set","key":["ossec_config","client","server","address"],"remove":true,"mode":"enforce","profile":"XDR"}]}`,
		"chromium":    `{"items":[{"target":"managed","kind":"file","name":"lintune-base.json","content":"{\"HomepageLocation\":\"https://a\"}","mode":"enforce","profile":"B"}]}`,
	}
	for id, spec := range good {
		if _, err := Validate(KindAppConfig, id, json.RawMessage(spec)); err != nil {
			t.Errorf("%s refused: %v", id, err)
		}
	}
	bad := map[string][2]string{
		"unknown application":           {"sendmail", `{"items":[{"target":"x","kind":"file","content":"","mode":"enforce","profile":"p"}]}`},
		"unknown target":                {"apache2", `{"items":[{"target":"modules","kind":"file","name":"lintune-x.conf","content":"","mode":"enforce","profile":"p"}]}`},
		"a name outside the rule":       {"apache2", `{"items":[{"target":"conf","kind":"file","name":"../../sudoers.d/x","content":"","mode":"enforce","profile":"p"}]}`},
		"a name not LinTune's":          {"apache2", `{"items":[{"target":"conf","kind":"file","name":"security.conf","content":"","mode":"enforce","profile":"p"}]}`},
		"a secret where not allowed":    {"apache2", `{"items":[{"target":"conf","kind":"template","name":"lintune-x.conf","content":"{{secret.pw}}","mode":"enforce","profile":"p"}]}`},
		"keys in a directory":           {"apache2", `{"items":[{"target":"conf","kind":"set","key":["a"],"value":"b","mode":"enforce","profile":"p"}]}`},
		"a whole php.ini":               {"php", `{"items":[{"target":"cli-ini","kind":"file","content":"x","mode":"enforce","profile":"p"}]}`},
		"both whole and keys":           {"docker", `{"items":[{"target":"daemon","kind":"file","content":"{}","mode":"enforce","profile":"p"},{"target":"daemon","kind":"set","key":["a"],"value":1,"mode":"enforce","profile":"p"}]}`},
		"twice":                         {"apache2", `{"items":[{"target":"conf","kind":"file","name":"lintune-x.conf","content":"","mode":"enforce","profile":"p"},{"target":"conf","kind":"file","name":"lintune-x.conf","content":"","mode":"audit","profile":"q"}]}`},
		"an unknown mode":               {"apache2", `{"items":[{"target":"conf","kind":"file","name":"lintune-x.conf","content":"","mode":"force","profile":"p"}]}`},
		"a template tag of its own":     {"apache2", `{"items":[{"target":"conf","kind":"template","name":"lintune-x.conf","content":"{{> /etc/shadow}}","mode":"enforce","profile":"p"}]}`},
		"a deep INI key":                {"php", `{"items":[{"target":"cli-ini","kind":"set","key":["a","b","c"],"value":"d","mode":"enforce","profile":"p"}]}`},
		"a multi-line INI value":        {"php", `{"items":[{"target":"cli-ini","kind":"set","key":["a","b"],"value":"x\ny","mode":"enforce","profile":"p"}]}`},
		"a value and removal":           {"php", `{"items":[{"target":"cli-ini","kind":"set","key":["a","b"],"value":"x","remove":true,"mode":"enforce","profile":"p"}]}`},
		"a policy file not JSON":        {"chromium", `{"items":[{"target":"managed","kind":"file","name":"lintune-x.json","content":"{","mode":"enforce","profile":"p"}]}`},
		"secrets without a key":         {"php", `{"items":[{"target":"fpm-conf","kind":"template","name":"99-lintune-s.ini","content":"{{secret.pw}}","mode":"enforce","profile":"p"}],"secrets":{"pw":"c2VhbGVk"}}`},
		"an unknown fact":               {"php", `{"items":[{"target":"cli-ini","kind":"set","key":["a","b"],"value":"x","mode":"enforce","profile":"p"}],"facts":{"serial":"x"}}`},
		"a variable of the wrong shape": {"php", `{"items":[{"target":"cli-ini","kind":"set","key":["a","b"],"value":"x","mode":"enforce","profile":"p"}],"vars":{"x":{"a":1}}}`},
		"no items":                      {"php", `{"items":[]}`},
	}
	for why, c := range bad {
		if _, err := Validate(KindAppConfig, c[0], json.RawMessage(c[1])); err == nil {
			t.Errorf("accepted %s", why)
		}
	}
	big := `{"items":[{"target":"conf","kind":"file","name":"lintune-x.conf","content":"` + strings.Repeat("a", MaxAppContent+1) + `","mode":"enforce","profile":"p"}]}`
	if _, err := Validate(KindAppConfig, "apache2", json.RawMessage(big)); err == nil {
		t.Error("accepted content over the limit")
	}
}

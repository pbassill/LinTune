// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivilegedFacts(t *testing.T) {
	root := t.TempDir()
	w := func(rel, content string) {
		p := filepath.Join(root, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
	w("etc/shadow", "root:*:19000:0:99999:7:::\nalice:$6$abc$hash:19000:0:90:7:::\nbob:!$6$x:19000:0:99999:7:::\neve::19000:0:99999:7:::\n")
	w("etc/sudoers", "# comment\nDefaults env_reset\nroot ALL=(ALL:ALL) ALL\n#includedir /etc/sudoers.d\n")
	w("etc/sudoers.d/admins", "%sysadmin ALL=(ALL) ALL\n")
	w("etc/sudoers.d/README.txt", "ignored by sudo\n")
	w("home/alice/.ssh/authorized_keys", "from=\"10.0.0.0/8\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvW5iJk2s5H2b7Zr0fPq7pJ1m3dQ0aQ2y3l9u8x7cXk alice@laptop\n# old\n")
	pf := CollectPrivilegedFacts(root, time.Now())

	rules := []string{}
	for _, r := range pf.Sudo {
		rules = append(rules, r["rule"])
	}
	if strings.Join(rules, "|") != "Defaults env_reset|root ALL=(ALL:ALL) ALL|#includedir /etc/sudoers.d|%sysadmin ALL=(ALL) ALL" {
		t.Errorf("sudo rules: %q", rules)
	}
	status := map[string]string{}
	for _, p := range pf.Passwords {
		status[p["account"].(string)] = p["status"].(string)
		for k, v := range p {
			if s, ok := v.(string); ok && strings.HasPrefix(s, "$6$") {
				t.Fatalf("a password hash leaked in %s", k)
			}
		}
	}
	if status["root"] != "none" || status["alice"] != "set" || status["bob"] != "locked" || status["eve"] != "empty" {
		t.Errorf("password status: %v", status)
	}
	if len(pf.SSHKeys) != 1 || pf.SSHKeys[0]["account"] != "alice" || pf.SSHKeys[0]["restricted"] != "yes" ||
		!strings.HasPrefix(pf.SSHKeys[0]["fingerprint"], "SHA256:") || pf.SSHKeys[0]["comment"] != "alice@laptop" {
		t.Errorf("ssh keys: %v", pf.SSHKeys)
	}
}

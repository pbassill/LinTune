// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/protocol"
)

// newPrefix copies the system's account databases into a scratch root, so
// that the real shadow tools can be exercised with --prefix without touching
// this machine's accounts.
func newPrefix(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the shadow tools need root, even with --prefix")
	}
	for _, tool := range []string{"useradd", "usermod", "groupadd", "userdel", "visudo"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	root := t.TempDir()
	for _, f := range []string{"passwd", "group", "shadow", "gshadow", "login.defs", "default/useradd", "pam.d/su"} {
		b, err := os.ReadFile("/etc/" + f)
		if err != nil {
			continue
		}
		dst := filepath.Join(root, "etc", f)
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		if f == "group" {
			// A member of a root-equivalent group, to be removed.
			b = []byte(strings.Replace(string(b), "\nsudo:x:27:", "\nsudo:x:27:intruder,", 1))
			if !strings.Contains(string(b), "\nsudo:x:27:") {
				b = append(b, []byte("sudo:x:27:intruder\n")...)
			}
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.MkdirAll(filepath.Join(root, "etc/sudoers.d"), 0o750)
	return root
}

func res(kind, id, spec string) protocol.Resource {
	return protocol.Resource{Kind: kind, ID: id, Spec: json.RawMessage(spec)}
}

func outcomes(rr []ResourceResult) map[string]string {
	m := map[string]string{}
	for _, r := range rr {
		m[r.Kind+"/"+r.ID] = r.Outcome + ":" + r.Detail
	}
	return m
}

func TestIdentityResources(t *testing.T) {
	root := newPrefix(t)
	a := &Applier{p: Paths{Root: root}, now: time.Now, runner: execRunner}
	hash := "$6$rounds=5000$saltsaltsalt$" + strings.Repeat("A", 86)
	base := []protocol.Resource{
		res("group", "engineers", `{"gid":20500}`),
		res("group", "sysadmin", `{"gid":64999}`),
		res("account", "alice", `{"uid":20001,"full_name":"Alice Smith","shell":"/bin/bash","home":"/home/alice","state":"active","groups":["engineers"]}`),
		res("account", "bob-adm", `{"uid":60001,"full_name":"Bob (administrative)","shell":"/bin/bash","home":"/home/bob-adm","state":"active","password_hash":"`+hash+`","groups":["sysadmin"]}`),
		res("sudo_role", "full", `{"group":"sysadmin","commands":["ALL"]}`),
		res("root_policy", "root", `{"allowed":{}}`),
	}
	out := outcomes(a.apply(base))
	for k, v := range out {
		if strings.HasPrefix(v, "failed") {
			t.Fatalf("%s %s", k, v)
		}
	}
	id := &identity{root: root, runner: execRunner}
	pw := id.passwd()
	if pw["alice"].uid != 20001 || pw["bob-adm"].uid != 60001 {
		t.Fatalf("accounts not created: %+v", pw)
	}
	if got := id.supplementary("bob-adm"); strings.Join(got, ",") != "sysadmin" {
		t.Errorf("bob-adm groups: %v", got)
	}
	if h, _ := id.shadowHash("bob-adm"); h != hash {
		t.Errorf("bob-adm hash not set: %q", h)
	}
	if h, _ := id.shadowHash("alice"); h != "!" {
		t.Errorf("an account without a password must be locked, got %q", h)
	}
	sudo, err := os.ReadFile(filepath.Join(root, "etc/sudoers.d/lintune-full"))
	if err != nil || !strings.Contains(string(sudo), "%sysadmin ALL=(ALL:ALL) ALL") || strings.Contains(string(sudo), "NOPASSWD") {
		t.Errorf("sudo role: %q %v", sudo, err)
	}
	if g := id.groups()["sudo"]; len(g.members) != 0 {
		t.Errorf("root-equivalent group not emptied: %v", g.members)
	}
	if h, _ := id.shadowHash("root"); !strings.HasPrefix(h, "!") && h != "*" {
		t.Errorf("root not locked: %q", h)
	}
	if b, err := os.ReadFile(filepath.Join(root, "etc/pam.d/su")); err == nil && !strings.Contains(string(b), "pam_wheel.so group=sysadmin") {
		t.Error("su not limited to sysadmin")
	}

	// Applying the same manifest again changes nothing.
	for k, v := range outcomes(a.apply(base)) {
		if !strings.HasPrefix(v, "unchanged") {
			t.Errorf("second run changed %s: %s", k, v)
		}
	}

	// Disabling locks and expires; the hash is kept so enabling restores it.
	disabled := append([]protocol.Resource(nil), base...)
	disabled[3] = res("account", "bob-adm", `{"uid":60001,"full_name":"Bob (administrative)","shell":"/bin/bash","home":"/home/bob-adm","state":"disabled","password_hash":"`+hash+`","groups":["sysadmin"]}`)
	a.apply(disabled)
	if h, _ := id.shadowHash("bob-adm"); h != "!"+hash || id.shadowExpiry("bob-adm") != "1" {
		t.Errorf("not disabled: %q expiry %q", h, id.shadowExpiry("bob-adm"))
	}
	a.apply(base)
	if h, _ := id.shadowHash("bob-adm"); h != hash || id.shadowExpiry("bob-adm") != "" {
		t.Errorf("not re-enabled: %q expiry %q", h, id.shadowExpiry("bob-adm"))
	}

	// A grant withdrawn: the account is disabled, not deleted.
	out = outcomes(a.apply(base[:3]))
	if !strings.Contains(out["account/(no longer granted)"], "bob-adm") {
		t.Errorf("unlisted account not disabled: %v", out)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/sudoers.d/lintune-full")); !os.IsNotExist(err) {
		t.Error("a sudo role no longer granted must be removed")
	}

	// LinTune never takes over an account it does not own.
	out = outcomes(a.apply([]protocol.Resource{res("account", "daemon", `{"uid":20002,"full_name":"","shell":"/bin/bash","home":"/home/daemon","state":"active","groups":[]}`)}))
	if !strings.HasPrefix(out["account/daemon"], "failed") {
		t.Errorf("existing system account taken over: %v", out)
	}

	// Deletion after retention removes the account.
	a.apply([]protocol.Resource{res("account", "alice", `{"uid":20001,"full_name":"Alice Smith","shell":"/bin/bash","home":"/home/alice","state":"absent","groups":[],"home_policy":"retain"}`)})
	if _, ok := id.passwd()["alice"]; ok {
		t.Error("absent account not removed")
	}
}

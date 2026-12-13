// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/catalogue"
	"github.com/pbassill/lintune/core/protocol"
)

type settingsRig struct {
	t      *testing.T
	root   string
	a      *Applier
	clock  time.Time
	calls  []string
	refuse map[string]bool // commands that fail
}

func newSettingsRig(t *testing.T) *settingsRig {
	r := &settingsRig{t: t, root: t.TempDir(), clock: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC), refuse: map[string]bool{}}
	write(t, r.root, "etc/os-release", "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n", 0o644)
	write(t, r.root, "etc/login.defs", "MAIL_DIR /var/mail\nPASS_MAX_DAYS 99999\n", 0o644)
	write(t, r.root, "etc/issue.net", "Ubuntu 24.04 LTS\n", 0o644)
	write(t, r.root, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n", 0o644)
	write(t, r.root, "usr/share/zoneinfo/Europe/London", "TZif", 0o644)
	for _, d := range []string{"var/lib/lintune/results", "var/lib/lintune/applier", "var/lib/lintune/status"} {
		if err := os.MkdirAll(filepath.Join(r.root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	run := func(stdin, name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		r.calls = append(r.calls, cmd)
		for prefix := range r.refuse {
			if strings.HasPrefix(cmd, prefix) {
				return "", errors.New(prefix + " refused")
			}
		}
		switch {
		case cmd == "sshd -T":
			return "maxsessions 10\nloglevel INFO\n", nil
		case strings.HasPrefix(cmd, "sysctl -e"):
			return "kernel.dmesg_restrict = 1\n", nil
		case strings.HasPrefix(cmd, "systemctl is-enabled cups"):
			return "enabled\n", nil
		case strings.HasPrefix(cmd, "systemctl is-enabled"):
			return "", errors.New("not found")
		case strings.HasPrefix(cmd, "nft list chain"):
			return "chain input { type filter hook input priority filter; policy drop; }", nil
		}
		return "", nil
	}
	r.a = &Applier{p: Paths{Root: r.root}, runner: run, now: func() time.Time { return r.clock }, settingsTestRun: true}
	return r
}

func (r *settingsRig) manifest(settings map[string][2]string) []protocol.Resource {
	type sv struct {
		Value   json.RawMessage `json:"value"`
		Mode    string          `json:"mode"`
		Profile string          `json:"profile"`
	}
	m := map[string]sv{}
	for id, v := range settings {
		m[id] = sv{Value: json.RawMessage(v[0]), Mode: v[1], Profile: "Baseline"}
	}
	spec, _ := json.Marshal(map[string]any{"settings": m})
	return []protocol.Resource{{Kind: "os_settings", ID: "settings", Spec: spec}}
}

func (r *settingsRig) read(p string) string {
	data, err := os.ReadFile(filepath.Join(r.root, p))
	if err != nil {
		return ""
	}
	return string(data)
}

func (r *settingsRig) called(prefix string) bool {
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func (r *settingsRig) report() SettingsReport {
	rep, err := settingsSnapshot(r.a.p)
	if err != nil {
		r.t.Fatal(err)
	}
	return rep
}

func stateOf(rep SettingsReport, id string) SettingState {
	for _, s := range rep.Settings {
		if s.ID == id {
			return s
		}
	}
	return SettingState{}
}

func hasEvent(rep SettingsReport, kind string) bool {
	for _, e := range rep.Events {
		if e.Kind == kind {
			return true
		}
	}
	return false
}

func TestSettingsApplyDriftAndRemoval(t *testing.T) {
	r := newSettingsRig(t)
	list := r.manifest(map[string][2]string{
		"kernel.dmesg_restrict":  {`true`, "enforce"},
		"modules.cramfs":         {`true`, "enforce"},
		"accounts.pass_max_days": {`365`, "enforce"},
		"banners.issue_net":      {`"Authorised use only.\n"`, "enforce"},
		"time.timezone":          {`"Europe/London"`, "enforce"},
		"services.cups":          {`"disabled"`, "enforce"},
		"services.samba":         {`"disabled"`, "enforce"},
		"ssh.max_sessions":       {`4`, "audit"},
		"logging.audit_rules":    {`["identity"]`, "enforce"},
	})
	res := r.a.settingsTick(1, list, true)
	if len(res) != 1 || res[0].Kind != "os_settings" || !strings.Contains(res[0].Detail, "9 settings") {
		t.Fatalf("result: %+v", res)
	}
	if !strings.Contains(r.read("etc/sysctl.d/zz-lintune.conf"), "kernel.dmesg_restrict = 1") || !r.called("sysctl -p /etc/sysctl.d/zz-lintune.conf") {
		t.Errorf("sysctl drop-in: %q, calls %v", r.read("etc/sysctl.d/zz-lintune.conf"), r.calls)
	}
	if !strings.Contains(r.read("etc/modprobe.d/lintune.conf"), "install cramfs /bin/false") {
		t.Error("the module was not disabled")
	}
	defs := r.read("etc/login.defs")
	if !strings.HasPrefix(defs, "MAIL_DIR /var/mail\nPASS_MAX_DAYS 99999\n") || !strings.Contains(defs, lintuneBegin+"\nPASS_MAX_DAYS 365\n"+lintuneEnd) {
		t.Errorf("login.defs block: %q", defs)
	}
	if s := stateOf(r.report(), "accounts.pass_max_days"); s.State != "changed" || s.Current != "365" {
		t.Errorf("a block value later in the file wins: %+v", s)
	}
	if r.read("etc/issue.net") != "Authorised use only.\n" || r.read("var/lib/lintune/applier/originals/etc_issue.net") != "Ubuntu 24.04 LTS\n" {
		t.Error("the banner was not written, or the distribution's text not kept")
	}
	if l, _ := os.Readlink(filepath.Join(r.root, "etc/localtime")); !strings.HasSuffix(l, "zoneinfo/Europe/London") {
		t.Errorf("time zone: %s", l)
	}
	if !r.called("systemctl disable --now cups.service") {
		t.Errorf("cups was not disabled: %v", r.calls)
	}
	rep := r.report()
	if s := stateOf(rep, "services.samba"); s.State != "not_applicable" || s.Detail != "not installed" {
		t.Errorf("a service not installed: %+v", s)
	}
	if s := stateOf(rep, "ssh.max_sessions"); s.State != "different" || s.Current != "10" || r.read("etc/ssh/sshd_config.d/20-lintune-settings.conf") != "" {
		t.Errorf("audit mode changed something, or did not report the difference: %+v", s)
	}
	if s := stateOf(rep, "logging.audit_rules"); s.State != "not_applicable" || !strings.Contains(s.Detail, "auditd") {
		t.Errorf("audit rules without auditd: %+v", s)
	}

	// A change by hand to a file LinTune wrote is found within thirty
	// seconds, reported, and put right.
	write(t, r.root, "etc/issue.net", "Welcome!\n", 0o644)
	r.clock = r.clock.Add(31 * time.Second)
	r.a.settingsTick(0, nil, false)
	rep = r.report()
	if r.read("etc/issue.net") != "Authorised use only.\n" || !hasEvent(rep, "drift") || !hasEvent(rep, "corrected") {
		t.Errorf("drift: %q, events %+v", r.read("etc/issue.net"), rep.Events)
	}

	// A file of another tool's at a provider's path is never removed.
	write(t, r.root, "etc/apt/apt.conf.d/61lintune-updates", "Acquire::https::CaInfo \"/etc/lintune/ca.pem\";\n", 0o644)

	// Withdrawn settings are taken out; the distribution's files come back.
	r.a.settingsTick(2, r.manifest(map[string][2]string{}), true)
	if r.read("etc/sysctl.d/zz-lintune.conf") != "" || r.read("etc/modprobe.d/lintune.conf") != "" || r.read("etc/login.defs") != "MAIL_DIR /var/mail\nPASS_MAX_DAYS 99999\n" ||
		r.read("etc/issue.net") != "Ubuntu 24.04 LTS\n" {
		t.Errorf("withdrawal: sysctl %q, login.defs %q, issue.net %q", r.read("etc/sysctl.d/zz-lintune.conf"), r.read("etc/login.defs"), r.read("etc/issue.net"))
	}
	if r.read("etc/apt/apt.conf.d/61lintune-updates") == "" {
		t.Error("a file LinTune did not write was removed")
	}
}

func TestSettingsRollbackOnValidation(t *testing.T) {
	r := newSettingsRig(t)
	r.refuse["visudo"] = true
	r.a.settingsTick(1, r.manifest(map[string][2]string{"sudo.use_pty": {`true`, "enforce"}, "kernel.dmesg_restrict": {`true`, "enforce"}}), true)
	rep := r.report()
	if s := stateOf(rep, "sudo.use_pty"); s.State != "failed" || r.read("etc/sudoers.d/zz-lintune-defaults") != "" {
		t.Errorf("a file visudo refused stayed in place: %+v", s)
	}
	if s := stateOf(rep, "kernel.dmesg_restrict"); s.State == "failed" {
		t.Error("a failure in one provider stopped another")
	}
	if !hasEvent(rep, "failed") {
		t.Error("the failure was not reported")
	}
}

func TestConnectivityGuard(t *testing.T) {
	r := newSettingsRig(t)
	fw := map[string][2]string{
		"firewall.enabled": {`true`, "enforce"},
		"firewall.inbound": {`"drop"`, "enforce"},
		"firewall.rules":   {`[{"proto":"tcp","port":22,"from":"10.20.0.0/16","reason":"administration over SSH"}]`, "enforce"},
	}
	r.a.settingsTick(1, r.manifest(fw), true)
	nft := r.read("etc/lintune/firewall.nft")
	if !strings.Contains(nft, "policy drop;") || !strings.Contains(nft, `ip saddr 10.20.0.0/16 tcp dport 22 accept comment "administration over SSH"`) ||
		!r.called("nft -c -f /etc/lintune/firewall.nft") || !r.called("nft -f /etc/lintune/firewall.nft") {
		t.Fatalf("firewall: %s\n%v", nft, r.calls)
	}
	if s := stateOf(r.report(), "firewall.inbound"); s.State != "provisional" {
		t.Fatalf("a firewall change was not provisional: %+v", s)
	}
	// No check-in within the time allowed: the change is reversed.
	r.calls = nil
	r.clock = r.clock.Add(11 * time.Minute)
	r.a.settingsTick(0, nil, false)
	rep := r.report()
	if r.read("etc/lintune/firewall.nft") != "" || !r.called("nft delete table inet lintune") || !hasEvent(rep, "reverted") ||
		stateOf(rep, "firewall.inbound").State != "reverted" {
		t.Fatalf("not reversed: %v %+v", r.calls, rep.Events)
	}
	// Later ticks do not take the reversal for drift, nor apply it again.
	r.clock = r.clock.Add(time.Minute)
	r.a.settingsTick(0, nil, false)
	if r.read("etc/lintune/firewall.nft") != "" || hasEvent(r.report(), "drift") {
		t.Fatal("the reversed change came back")
	}

	// A check-in after the change makes it permanent.
	r.a.settingsTick(2, r.manifest(fw), true)
	if err := writeJSONAtomic(r.a.p.FetcherStatus(), map[string]any{"last_heartbeat": r.clock.Add(30 * time.Second)}, 0o644); err != nil {
		t.Fatal(err)
	}
	r.clock = r.clock.Add(5 * time.Second) // before the next regular check
	r.a.settingsTick(0, nil, false)
	rep = r.report()
	if !hasEvent(rep, "confirmed") || stateOf(rep, "firewall.inbound").State != "compliant" || r.read("etc/lintune/firewall.nft") == "" {
		t.Fatalf("not confirmed: %+v", rep)
	}
	r.clock = r.clock.Add(5 * time.Second)
	r.a.settingsTick(0, nil, false)
	n := 0
	for _, e := range r.report().Events {
		if e.Kind == "confirmed" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the confirmation was not kept, and was made %d times", n)
	}
}

func TestEveryProviderExists(t *testing.T) {
	for _, s := range catalogue.All() {
		if _, ok := providers[s.Provider]; !ok {
			t.Errorf("%s names provider %s, which the agent does not have", s.ID, s.Provider)
		}
	}
	if rules := auditRules([]string{"identity", "modules"}); !strings.Contains(rules, "-w /etc/shadow -p wa -k identity") || !strings.Contains(rules, "init_module") {
		t.Errorf("audit rules: %s", rules)
	}
}

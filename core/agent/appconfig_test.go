// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
	"golang.org/x/crypto/nacl/box"
)

type appRig struct {
	t      *testing.T
	root   string
	a      *Applier
	clock  time.Time
	calls  []string
	refuse map[string]bool
	active map[string]bool
}

func newAppRig(t *testing.T) *appRig {
	r := &appRig{t: t, root: t.TempDir(), clock: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC), refuse: map[string]bool{}, active: map[string]bool{}}
	for _, d := range []string{"var/lib/lintune/results", "var/lib/lintune/applier", "var/lib/lintune/status", "etc/apache2/conf-enabled", "etc/ssh/ssh_config.d", "etc/php/8.3/apache2/conf.d"} {
		if err := os.MkdirAll(filepath.Join(r.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, r.root, "var/lib/dpkg/status", "Package: apache2\nStatus: install ok installed\n\nPackage: openssh-client\nStatus: install ok installed\n\nPackage: wazuh-agent\nStatus: deinstall ok config-files\n", 0o644)
	write(t, r.root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n", 0o644)
	write(t, r.root, "etc/group", "root:x:0:\nwww-data:x:33:\n", 0o644)
	write(t, r.root, "etc/php/8.3/cli/php.ini", "[PHP]\n; keep me\nexpose_php = On\n\n[Date]\n", 0o644)
	run := func(stdin, name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		r.calls = append(r.calls, cmd)
		for prefix := range r.refuse {
			if strings.HasPrefix(cmd, prefix) {
				return "AH00526: Syntax error on line 1", errors.New("exit status 1")
			}
		}
		if strings.HasPrefix(cmd, "systemctl is-active --quiet ") && !r.active[args[2]] {
			return "", errors.New("inactive")
		}
		return "", nil
	}
	r.a = &Applier{p: Paths{Root: r.root}, runner: run, now: func() time.Time { return r.clock }, settingsTestRun: true}
	return r
}

func (r *appRig) res(id string, c resources.AppConfig) protocol.Resource {
	b, err := json.Marshal(c)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := resources.Validate(resources.KindAppConfig, id, b); err != nil {
		r.t.Fatalf("%s: %v", id, err)
	}
	return protocol.Resource{Kind: resources.KindAppConfig, ID: id, Spec: b}
}

func (r *appRig) read(p string) string {
	b, err := os.ReadFile(filepath.Join(r.root, p))
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

func (r *appRig) report() AppConfigReport {
	rep, err := appConfigSnapshot(r.a.p)
	if err != nil {
		r.t.Fatal(err)
	}
	return rep
}

func (r *appRig) item(app, item string) AppItemState {
	for _, a := range r.report().Apps {
		if a.ID == app {
			for _, it := range a.Items {
				if it.Item == item {
					return it
				}
			}
		}
	}
	r.t.Fatalf("no item %s %s", app, item)
	return AppItemState{}
}

func (r *appRig) called(prefix string) bool {
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func TestAppConfigKeysFilesAndWithdrawal(t *testing.T) {
	r := newAppRig(t)
	ssh := r.res("openssh-client", resources.AppConfig{
		Items: []resources.AppItem{{Target: "config", Kind: "template", Name: "10-lintune-jump.conf", Mode: "enforce", Profile: "SSH",
			Content: "# {{fact.hostname}}\n{{#var.jumps}}\nHost {{name}}\n  ProxyJump {{via}}\n{{/var.jumps}}\n"}},
		Vars:  map[string]json.RawMessage{"jumps": json.RawMessage(`[{"name":"db*","via":"bastion"}]`)},
		Facts: map[string]string{"hostname": "ws1"},
	})
	php := r.res("php", resources.AppConfig{Items: []resources.AppItem{
		{Target: "cli-ini", Kind: "set", Key: []string{"PHP", "expose_php"}, Value: json.RawMessage(`"Off"`), Mode: "enforce", Profile: "PHP"},
		{Target: "cli-ini", Kind: "set", Key: []string{"Date", "date.timezone"}, Value: json.RawMessage(`"UTC"`), Mode: "enforce", Profile: "PHP"},
	}})
	wazuh := r.res("wazuh-agent", resources.AppConfig{Items: []resources.AppItem{
		{Target: "ossec", Kind: "set", Key: []string{"ossec_config", "client", "server", "address"}, Value: json.RawMessage(`"10.0.0.5"`), Mode: "enforce", Profile: "XDR"}}})
	out := r.a.appConfigTick(7, []protocol.Resource{ssh, php, wazuh}, true)
	if len(out) != 3 {
		t.Fatalf("results %+v", out)
	}
	if got := r.read("etc/ssh/ssh_config.d/10-lintune-jump.conf"); got != "# ws1\nHost db*\n  ProxyJump bastion\n" {
		t.Errorf("template rendered %q", got)
	}
	if fi, _ := os.Stat(filepath.Join(r.root, "etc/ssh/ssh_config.d/10-lintune-jump.conf")); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}
	if got := r.read("etc/php/8.3/cli/php.ini"); got != "[PHP]\n; keep me\nexpose_php = Off\n\n[Date]\ndate.timezone = UTC\n" {
		t.Errorf("php.ini %q", got)
	}
	if !r.called("/usr/bin/ssh -F /etc/ssh/ssh_config -G") {
		t.Error("the SSH client's check did not run")
	}
	if s := r.item("openssh-client", "10-lintune-jump.conf"); s.State != "changed" {
		t.Errorf("ssh item %+v", s)
	}
	if s := r.item("wazuh-agent", "ossec_config / client / server / address"); s.State != "not_installed" {
		t.Errorf("wazuh item %+v", s)
	}
	if rep := r.report(); rep.SecretsKey == "" || rep.Generation != 7 {
		t.Errorf("report %+v", rep)
	}

	// The same again changes nothing.
	r.calls = nil
	r.a.appConfigTick(8, []protocol.Resource{ssh, php, wazuh}, true)
	if r.called("/usr/bin/ssh") || r.item("php", "PHP / expose_php").State != "compliant" {
		t.Errorf("a second run changed something: %v", r.calls)
	}

	// A change made by hand is put right at the next check.
	write(t, r.root, "etc/php/8.3/cli/php.ini", strings.Replace(r.read("etc/php/8.3/cli/php.ini"), "expose_php = Off", "expose_php = On", 1), 0o644)
	r.clock = r.clock.Add(2 * time.Minute)
	r.a.appConfigTick(0, nil, false)
	if !strings.Contains(r.read("etc/php/8.3/cli/php.ini"), "expose_php = Off") {
		t.Error("the change made by hand was not put right")
	}
	if ev := r.report().Events; len(ev) == 0 || ev[len(ev)-1].Kind != "corrected" {
		t.Errorf("events %+v", ev)
	}

	// Withdrawn: the file goes, and the keys get their old values back.
	r.a.appConfigTick(9, []protocol.Resource{wazuh}, true)
	if r.read("etc/ssh/ssh_config.d/10-lintune-jump.conf") != "<missing>" {
		t.Error("the withdrawn file is still there")
	}
	if got := r.read("etc/php/8.3/cli/php.ini"); got != "[PHP]\n; keep me\nexpose_php = On\n\n[Date]\n" {
		t.Errorf("php.ini after withdrawal %q", got)
	}
	for _, a := range r.report().Apps {
		if a.ID != "wazuh-agent" {
			t.Errorf("%s is still reported", a.ID)
		}
	}
}

func TestAppConfigCheckReloadAndRollback(t *testing.T) {
	r := newAppRig(t)
	r.active["apache2.service"] = true
	conf := func(content string) protocol.Resource {
		return r.res("apache2", resources.AppConfig{Items: []resources.AppItem{{Target: "conf", Kind: "file", Name: "lintune-headers.conf", Content: content, Mode: "enforce", Profile: "Web"}}})
	}
	r.a.appConfigTick(1, []protocol.Resource{conf("ServerTokens Prod\n")}, true)
	if !r.called("/usr/sbin/apache2ctl -t") || !r.called("systemctl reload apache2.service") {
		t.Errorf("calls %v", r.calls)
	}
	r.calls = nil
	r.refuse["/usr/sbin/apache2ctl -t"] = true
	out := r.a.appConfigTick(2, []protocol.Resource{conf("ServerTokens Nonsense here\n")}, true)
	if out[0].Outcome != "failed" || !strings.Contains(out[0].Detail, "apache2ctl refused the change") {
		t.Errorf("result %+v", out)
	}
	if got := r.read("etc/apache2/conf-enabled/lintune-headers.conf"); got != "ServerTokens Prod\n" {
		t.Errorf("the refused file was not put back: %q", got)
	}
	if r.called("systemctl reload") {
		t.Error("reloaded after the check refused")
	}
	if s := r.item("apache2", "lintune-headers.conf"); s.State != "failed" || !strings.Contains(s.Detail, "put back") {
		t.Errorf("item %+v", s)
	}
}

func TestAppConfigSecretsAndAudit(t *testing.T) {
	r := newAppRig(t)
	_, pub, err := r.a.secretsKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.SealAnonymous(nil, []byte("hunter2"), pub, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := resources.AppConfig{
		Items: []resources.AppItem{{Target: "apache2-conf", Kind: "template", Name: "99-lintune-sessions.ini", Mode: "enforce", Profile: "Sessions",
			Content: "session.save_handler = redis\nsession.save_path = \"tcp://cache:6379?auth={{secret.cache_password}}\"\n"}},
		Secrets:    map[string]string{"cache_password": base64.StdEncoding.EncodeToString(sealed)},
		SecretsKey: base64.StdEncoding.EncodeToString(pub[:]),
	}
	r.a.appConfigTick(1, []protocol.Resource{r.res("php", cfg)}, true)
	p := "etc/php/8.3/apache2/conf.d/99-lintune-sessions.ini"
	if !strings.Contains(r.read(p), "auth=hunter2") {
		t.Fatalf("secret not written: %q", r.read(p))
	}
	fi, _ := os.Stat(filepath.Join(r.root, p))
	if fi.Mode().Perm() != 0o640 {
		t.Errorf("a file with a secret has mode %v", fi.Mode().Perm())
	}
	for _, f := range []string{r.a.p.AppConfigReport(), r.a.p.AppConfigState()} {
		if b, _ := os.ReadFile(f); strings.Contains(string(b), "hunter2") {
			t.Errorf("%s holds the secret in plain text", f)
		}
	}

	// Sealed to another key: refused, and the file left alone.
	var other [32]byte
	_, _ = rand.Read(other[:])
	cfg.SecretsKey = base64.StdEncoding.EncodeToString(other[:])
	cfg.Items[0].Content += "; changed\n"
	r.a.appConfigTick(2, []protocol.Resource{r.res("php", cfg)}, true)
	if s := r.item("php", "99-lintune-sessions.ini"); s.State != "failed" || !strings.Contains(s.Detail, "another key") {
		t.Errorf("item %+v", s)
	}
	if !strings.Contains(r.read(p), "auth=hunter2") || strings.Contains(r.read(p), "; changed") {
		t.Error("the file was changed without its secret")
	}

	// Audit mode reports and changes nothing.
	audit := r.res("php", resources.AppConfig{Items: []resources.AppItem{
		{Target: "cli-ini", Kind: "set", Key: []string{"PHP", "expose_php"}, Value: json.RawMessage(`"Off"`), Mode: "audit", Profile: "Check"}}})
	r.a.appConfigTick(3, []protocol.Resource{audit}, true)
	if s := r.item("php", "PHP / expose_php"); s.State != "different" {
		t.Errorf("audit %+v", s)
	}
	if !strings.Contains(r.read("etc/php/8.3/cli/php.ini"), "expose_php = On") {
		t.Error("audit mode changed the file")
	}
	if r.read(p) != "<missing>" {
		t.Error("the withdrawn file with the secret is still there")
	}
}

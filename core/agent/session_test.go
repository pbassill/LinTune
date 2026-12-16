// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

func script(name, body string) resources.SessionScript {
	sum := sha256.Sum256([]byte(body))
	return resources.SessionScript{Name: name, Revision: 2, Interpreter: "/bin/sh", Body: body, SHA256: hex.EncodeToString(sum[:]), Timeout: 30}
}

var testMail = &resources.MailAccount{Label: "Acme mail", IMAPHost: "mail.acme.example", IMAPPort: 993, IMAPSecurity: "ssl",
	SMTPHost: "mail.acme.example", SMTPPort: 587, SMTPSecurity: "starttls", Login: "email"}

func sessionPolicy(people ...resources.SessionPerson) resources.SessionPolicy {
	return resources.SessionPolicy{Mail: testMail,
		Shares: []resources.Share{{Name: "Finance", URL: "smb://files.acme.example/finance"}, {Name: "Projects", URL: "davs://cloud.acme.example/remote.php/dav/files"}},
		Login:  []resources.SessionScript{script("Welcome", "#!/bin/sh\necho hello\n")}, Logout: []resources.SessionScript{script("Tidy", "#!/bin/sh\nexit 3\n")},
		People: people}
}

func TestSessionPolicyResource(t *testing.T) {
	good := sessionPolicy(resources.SessionPerson{User: "alice", Name: "Alice Example", Email: "alice@acme.example"})
	spec, _ := json.Marshal(good)
	if _, err := resources.Validate(resources.KindSessionPolicy, "session", spec); err != nil {
		t.Fatal(err)
	}
	bad := []func(*resources.SessionPolicy){
		func(p *resources.SessionPolicy) { p.Shares[0].URL = "smb://bob:secret@files.acme.example/x" },
		func(p *resources.SessionPolicy) { p.Shares[0].URL = "file:///etc" },
		func(p *resources.SessionPolicy) { p.Shares[0].URL = "smb://files.acme.example/../etc" },
		func(p *resources.SessionPolicy) { p.Shares[1].Name = "Finance" },
		func(p *resources.SessionPolicy) { p.Login[0].Body += "rm -rf ~\n" },
		func(p *resources.SessionPolicy) { p.Login[0].Interpreter = "/usr/bin/python3" },
		func(p *resources.SessionPolicy) { p.Login[0].Timeout = 3600 },
		func(p *resources.SessionPolicy) { p.Mail.IMAPSecurity = "none" },
		func(p *resources.SessionPolicy) { p.People[0].Email = "not an address" },
		func(p *resources.SessionPolicy) { p.People[0].Name = `Alice "the boss"` },
		func(p *resources.SessionPolicy) { p.People = append(p.People, p.People[0]) },
	}
	for i, f := range bad {
		p := sessionPolicy(resources.SessionPerson{User: "alice", Name: "Alice Example", Email: "alice@acme.example"})
		m := *p.Mail
		p.Mail = &m
		p.Shares = append([]resources.Share{}, p.Shares...)
		p.Login = append([]resources.SessionScript{}, p.Login...)
		f(&p)
		spec, _ := json.Marshal(p)
		if _, err := resources.Validate(resources.KindSessionPolicy, "session", spec); err == nil {
			t.Fatalf("case %d was accepted", i)
		}
	}
}

func TestSessionFilesForEachPerson(t *testing.T) {
	root := t.TempDir()
	a := &Applier{p: Paths{Root: root}, now: time.Now}
	prev := lookupAccount
	t.Cleanup(func() { lookupAccount = prev })
	lookupAccount = func(name string) (int, int, error) {
		switch name {
		case "alice":
			return 20001, 20001, nil
		case "bob":
			return 20002, 20002, nil
		case "root":
			return 0, 0, nil
		}
		return 0, 0, errors.New("unknown user")
	}
	pol := sessionPolicy(resources.SessionPerson{User: "alice", Name: "Alice Example", Email: "alice@acme.example"},
		resources.SessionPerson{User: "bob", Name: "Bob Example"}, resources.SessionPerson{User: "carol", Name: "Carol Example", Email: "carol@acme.example"},
		resources.SessionPerson{User: "root", Name: "Not a person"})
	spec, _ := json.Marshal(pol)
	list := []protocol.Resource{{Kind: resources.KindSessionPolicy, ID: "session", Spec: spec}}
	out := a.sessionTick(7, list)
	if len(out) != 1 || out[0].Outcome != "changed" || !strings.Contains(out[0].Detail, "for 2 people") || !strings.Contains(out[0].Detail, "carol, root") {
		t.Fatalf("first pass: %+v", out)
	}
	var alice, bob PersonSession
	_ = readJSON(a.p.SessionFile("alice"), &alice)
	_ = readJSON(a.p.SessionFile("bob"), &bob)
	if alice.Mail == nil || alice.Email != "alice@acme.example" || len(alice.Login) != 1 || bob.Mail != nil {
		t.Fatalf("alice %+v, bob %+v", alice, bob)
	}
	if fi, _ := os.Stat(a.p.SessionFile("alice")); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if fi, _ := os.Stat(a.p.SessionDir()); fi.Mode().Perm() != 0o711 {
		t.Fatalf("the directory can be listed: %v", fi.Mode())
	}
	if _, err := os.Stat(a.p.SessionFile("root")); err == nil {
		t.Fatal("a file was written for an account outside the people's range")
	}
	if out := a.sessionTick(8, list); out[0].Outcome != "unchanged" {
		t.Fatalf("a new generation alone changed something: %+v", out)
	}
	pol.People = pol.People[:1]
	spec, _ = json.Marshal(pol)
	a.sessionTick(9, []protocol.Resource{{Kind: resources.KindSessionPolicy, ID: "session", Spec: spec}})
	if _, err := os.Stat(a.p.SessionFile("bob")); !os.IsNotExist(err) {
		t.Fatal("bob's file outlived his place in the policy")
	}
	if out := a.sessionTick(10, nil); out[0].Outcome != "changed" || !strings.Contains(out[0].Detail, "withdrawn") {
		t.Fatalf("withdrawn: %+v", out)
	}
	if files, _ := filepath.Glob(filepath.Join(a.p.SessionDir(), "*.json")); len(files) != 0 {
		t.Fatalf("left behind: %v", files)
	}
}

type fakeRuns struct {
	calls []string
	mount bool
}

func (f *fakeRuns) run(timeout time.Duration, name string, args ...string) (string, int, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch {
	case name == "gio":
		if f.mount {
			return "", 0, nil
		}
		return "gio: smb://files.acme.example/finance: Password dialog cancelled", 2, errors.New("exit status 2")
	case strings.Contains(strings.Join(args, " "), "lintune-logout"):
		return "tidying\n", 3, errors.New("exit status 3")
	}
	return "hello\n", 0, nil
}

func TestSessionHelper(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	p := Paths{Root: root}
	ps := PersonSession{User: "alice", Name: "Alice Example", Email: "alice@acme.example", Mail: testMail,
		Shares: sessionPolicy().Shares, Login: sessionPolicy().Login, Logout: sessionPolicy().Logout}
	_ = os.MkdirAll(p.SessionDir(), 0o711)
	_ = writeJSONAtomic(p.SessionFile("alice"), ps, 0o640)
	runs := &fakeRuns{}
	var reported []SessionItem
	h := &SessionHelper{p: p, user: "alice", uid: 20001, gid: 20001, home: home, runtime: home, run: runs.run,
		which:  func(n string) bool { return n == "gio" },
		report: func(items []SessionItem) error { reported = append(reported, items...); return nil }}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))

	// Bookmarks the person made stay.
	_ = os.MkdirAll(filepath.Join(home, ".config", "gtk-3.0"), 0o700)
	_ = os.WriteFile(filepath.Join(home, ".config", "gtk-3.0", "bookmarks"), []byte("file:///home/alice/Music Music\n"), 0o600)

	items, err := h.Run("start")
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, it := range items {
		kinds[it.Kind+":"+it.Name] = it.Outcome
	}
	if kinds["mail:Acme mail"] != "done" || kinds["share:Finance"] != "skipped" || kinds["script:Welcome"] != "done" || len(reported) != len(items) {
		t.Fatalf("login: %+v", items)
	}
	bm, _ := os.ReadFile(filepath.Join(home, ".config", "gtk-3.0", "bookmarks"))
	if string(bm) != "file:///home/alice/Music Music\nsmb://files.acme.example/finance Finance\ndavs://cloud.acme.example/remote.php/dav/files Projects\n" {
		t.Fatalf("bookmarks:\n%s", bm)
	}
	profile := filepath.Join(home, ".thunderbird", "lintune.default")
	prefs, _ := os.ReadFile(filepath.Join(profile, "prefs.js"))
	for _, want := range []string{`user_pref("mail.accountmanager.accounts", "account901");`, `user_pref("mail.identity.id901.useremail", "alice@acme.example");`,
		`user_pref("mail.server.server901.socketType", 3);`, `user_pref("mail.smtpserver.smtp901.try_ssl", 2);`, `user_pref("mail.server.server901.userName", "alice@acme.example");`} {
		if !strings.Contains(string(prefs), want) {
			t.Fatalf("prefs.js lacks %s:\n%s", want, prefs)
		}
	}
	if ini, _ := os.ReadFile(filepath.Join(home, ".thunderbird", "profiles.ini")); !strings.Contains(string(ini), "Path=lintune.default") {
		t.Fatalf("profiles.ini: %s", ini)
	}

	// The next login: the account is not added again, even after the person
	// changed it; shares the policy no longer lists leave the bookmarks.
	_ = os.WriteFile(filepath.Join(profile, "prefs.js"), []byte("user_pref(\"mail.accountmanager.accounts\", \"account1,account901\");\n"), 0o600)
	ps.Shares = ps.Shares[:1]
	_ = writeJSONAtomic(p.SessionFile("alice"), ps, 0o640)
	runs.mount = true
	items, _ = h.Run("start")
	if items[0].Outcome != "skipped" || items[1].Outcome != "done" {
		t.Fatalf("second login: %+v", items)
	}
	bm, _ = os.ReadFile(filepath.Join(home, ".config", "gtk-3.0", "bookmarks"))
	if string(bm) != "file:///home/alice/Music Music\nsmb://files.acme.example/finance Finance\n" {
		t.Fatalf("bookmarks after a share was withdrawn:\n%s", bm)
	}

	// A person who already has accounts keeps them.
	_ = os.Remove(filepath.Join(profile, ".lintune-mail"))
	_ = os.WriteFile(filepath.Join(profile, "prefs.js"), []byte("// Mozilla User Preferences\nuser_pref(\"mail.accountmanager.accounts\", \"account1,account2\");\nuser_pref(\"mail.accountmanager.defaultaccount\", \"account1\");\n"), 0o600)
	h.Run("start")
	prefs, _ = os.ReadFile(filepath.Join(profile, "prefs.js"))
	if !strings.Contains(string(prefs), `"mail.accountmanager.accounts", "account1,account2,account901"`) || !strings.Contains(string(prefs), `"mail.accountmanager.defaultaccount", "account1"`) {
		t.Fatalf("existing accounts:\n%s", prefs)
	}
	// Thunderbird open: nothing is written under it.
	_ = os.Remove(filepath.Join(profile, ".lintune-mail"))
	_ = os.Symlink("127.0.0.1:+1234", filepath.Join(profile, "lock"))
	items, _ = h.Run("start")
	if items[0].Outcome != "skipped" || !strings.Contains(items[0].Output, "open") {
		t.Fatalf("Thunderbird open: %+v", items[0])
	}

	// Logout.
	reported = nil
	items, _ = h.Run("stop")
	if len(items) != 1 || items[0].Name != "Tidy" || items[0].Outcome != "failed" || items[0].Exit == nil || *items[0].Exit != 3 || items[0].Output != "tidying\n" {
		t.Fatalf("logout: %+v", items)
	}
	if left, _ := filepath.Glob(filepath.Join(home, "lintune-*.sh")); len(left) != 0 {
		t.Fatalf("scripts left behind: %v", left)
	}

	// A file for someone else is refused.
	ps.User = "bob"
	_ = writeJSONAtomic(p.SessionFile("alice"), ps, 0o640)
	if _, err := h.Run("start"); err == nil {
		t.Fatal("bob's settings were applied for alice")
	}
}

func TestCompanionSessionReport(t *testing.T) {
	c, _ := companionFixture(t)
	ok := []SessionItem{{Phase: "login", Kind: "script", Name: "Welcome", Revision: 2, Outcome: "done", Output: strings.Repeat("x", 5000)}}
	if a := c.respond("alice", 1000, companionAsk{Op: "session-report", Report: ok}); !a.OK {
		t.Fatalf("%+v", a)
	}
	var q []CompanionRequest
	_ = readJSON(c.p.CompanionOutbox(), &q)
	if len(q) != 1 || q[0].Kind != "session" || q[0].User != "alice" || len([]rune(q[0].Report[0].Output)) > sessionMaxOutput+1 {
		t.Fatalf("queued: %+v", q)
	}
	for _, bad := range [][]SessionItem{nil, {{Phase: "lunch", Kind: "script", Name: "x", Outcome: "done"}}, {{Phase: "login", Kind: "exec", Name: "x", Outcome: "done"}},
		{{Phase: "login", Kind: "script", Name: "two\nlines", Outcome: "done"}}, {{Phase: "login", Kind: "script", Name: "x", Outcome: "won"}}} {
		if a := c.respond("alice", 1000, companionAsk{Op: "session-report", Report: bad}); a.OK {
			t.Fatalf("accepted %+v", bad)
		}
	}
	// Signing in and out many times away from LinTune keeps the last few
	// reports, and leaves room for a request for help.
	for i := 0; i < 8; i++ {
		if a := c.respond("alice", 1000, companionAsk{Op: "session-report", Report: ok}); !a.OK {
			t.Fatalf("report %d: %+v", i, a)
		}
	}
	q = nil
	_ = readJSON(c.p.CompanionOutbox(), &q)
	if len(q) != sessionMaxWaiting {
		t.Fatalf("%d reports waiting, want %d", len(q), sessionMaxWaiting)
	}
}

// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/resources"
)

func companionFixture(t *testing.T) (*Companion, *time.Time) {
	t.Helper()
	root := t.TempDir()
	p := Paths{Root: root}
	for _, d := range []string{p.StatusDir(), p.CompanionDir(), p.CompanionInbox()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	c := NewCompanion(p)
	c.now = func() time.Time { return now }
	c.host = func() (string, error) { return "ws-dux-014", nil }
	return c, &now
}

func TestCompanionStatus(t *testing.T) {
	c, now := companionFixture(t)
	st := c.respond("alice", 1000, companionAsk{Op: "status"}).Status
	if st.Managed || st.Healthy || !strings.Contains(st.Note, "not managed") {
		t.Fatalf("an unenrolled computer: %+v", st)
	}
	_ = writeJSONAtomic(c.p.FetcherStatus(), FetcherStatus{Tenant: "acme", ServerStatus: "active", LastHeartbeat: now.Add(-time.Minute), AgentVersion: "0.17.0"}, 0o644)
	st = c.respond("alice", 1000, companionAsk{Op: "status"}).Status
	if !st.Managed || !st.Healthy || st.User != "alice" || st.Hostname != "ws-dux-014" || st.Restart != nil {
		t.Fatalf("a managed computer in touch: %+v", st)
	}
	*now = now.Add(time.Hour)
	st = c.respond("alice", 1000, companionAsk{Op: "status"}).Status
	if st.Healthy || !strings.Contains(st.Note, "has not reached LinTune since 14 December 11:59 UTC") {
		t.Fatalf("a computer out of touch: %+v", st)
	}
}

func TestCompanionRestartChoice(t *testing.T) {
	c, now := companionFixture(t)
	if a := c.respond("alice", 1000, companionAsk{Op: "restart", At: "now"}); a.OK || !strings.Contains(a.Error, "does not need") {
		t.Fatalf("a restart chosen when none is needed: %+v", a)
	}
	since, due := now.Add(-24*time.Hour), now.Add(48*time.Hour)
	_ = writeJSONAtomic(c.p.RestartStatus(), RestartStatus{Needed: true, Since: since, Due: due, Class: "workstation"}, 0o644)
	if a := c.respond("alice", 1000, companionAsk{Op: "restart", At: now.Add(72 * time.Hour).Format(time.RFC3339)}); a.OK || !strings.Contains(a.Error, "due by 16 December 12:00 UTC") {
		t.Fatalf("a restart put off beyond its limit: %+v", a)
	}
	if a := c.respond("alice", 1000, companionAsk{Op: "restart", At: "tomorrow"}); a.OK {
		t.Fatal("a time that is not a time was taken")
	}
	at := now.Add(6 * time.Hour)
	a := c.respond("alice", 1000, companionAsk{Op: "restart", At: at.Format(time.RFC3339)})
	if !a.OK || a.Status.Restart == nil || a.Status.Restart.Chosen == nil || !a.Status.Restart.Chosen.Equal(at) {
		t.Fatalf("a time within the limit: %+v", a)
	}
	var ch RestartChoice
	if readJSON(c.p.RestartChoice(), &ch) != nil || ch.User != "alice" || ch.UID != 1000 || !ch.At.Equal(at) {
		t.Fatalf("the choice kept: %+v", ch)
	}
	// A time already past means now.
	a = c.respond("alice", 1000, companionAsk{Op: "restart", At: now.Add(-time.Hour).Format(time.RFC3339)})
	if !a.OK || !a.Status.Restart.Chosen.Equal(*now) {
		t.Fatalf("a past time: %+v", a)
	}
	// A choice made for an earlier restart does not carry over.
	_ = writeJSONAtomic(c.p.RestartStatus(), RestartStatus{Needed: true, Since: now.Add(time.Minute), Due: due, Class: "workstation"}, 0o644)
	if st := c.respond("alice", 1000, companionAsk{Op: "status"}).Status; st.Restart == nil || st.Restart.Chosen != nil {
		t.Fatalf("an old choice shown for a new restart: %+v", st.Restart)
	}
}

func TestCompanionApplications(t *testing.T) {
	c, now := companionFixture(t)
	_ = writeJSONAtomic(c.p.CompanionOffers(), CompanionOffers{FetchedAt: *now, Offers: map[string][]CompanionOffer{
		"alice": {{ID: "app-gimp", Name: "GIMP"}, {ID: "app-ink", Name: "Inkscape", State: "installed"}},
		"bob":   {{ID: "app-gimp", Name: "GIMP"}},
	}}, 0o640)
	a := c.respond("alice", 1000, companionAsk{Op: "applications"})
	if !a.OK || len(a.Apps) != 2 || a.Apps[0].Name != "GIMP" || a.Apps[1].State != "installed" {
		t.Fatalf("alice's applications: %+v", a)
	}
	if a := c.respond("carol", 1002, companionAsk{Op: "applications"}); !a.OK || len(a.Apps) != 0 {
		t.Fatalf("carol is offered nothing: %+v", a)
	}
	if a := c.respond("carol", 1002, companionAsk{Op: "install", Application: "app-gimp"}); a.OK {
		t.Fatal("carol asked for what she is not offered")
	}
	q := c.respond("alice", 1000, companionAsk{Op: "install", Application: "app-gimp"})
	if !q.OK || len(q.Queued) != 24 {
		t.Fatalf("alice asks for GIMP: %+v", q)
	}
	c.respond("alice", 1000, companionAsk{Op: "remove", Application: "app-gimp"})
	c.respond("bob", 1001, companionAsk{Op: "install", Application: "app-gimp"})
	var out []CompanionRequest
	_ = readJSON(c.p.CompanionOutbox(), &out)
	if len(out) != 2 || out[0].User != "alice" || out[0].Kind != "remove" || out[1].User != "bob" {
		t.Fatalf("a newer request replaces an older one for the same application: %+v", out)
	}
	if a := c.respond("alice", 1000, companionAsk{Op: "applications"}); a.Apps[0].Pending != "remove" || a.Apps[1].Pending != "" {
		t.Fatalf("pending requests are shown: %+v", a.Apps)
	}
	// The server refuses alice's request: it leaves the queue and the
	// refusal is shown until she asks again.
	_ = writeJSONAtomic(c.p.CompanionResults(), map[string]CompanionResult{out[0].ID: {Outcome: "refused", Detail: "no longer offered", At: *now, User: "alice", Application: "app-gimp", Kind: "remove"}}, 0o640)
	if a := c.respond("alice", 1000, companionAsk{Op: "applications"}); a.Apps[0].Pending != "" || a.Apps[0].Refused != "no longer offered" {
		t.Fatalf("a refusal: %+v", a.Apps)
	}
	c.respond("alice", 1000, companionAsk{Op: "install", Application: "app-gimp"})
	if a := c.respond("alice", 1000, companionAsk{Op: "applications"}); a.Apps[0].Pending != "install" || a.Apps[0].Refused != "" {
		t.Fatalf("asking again: %+v", a.Apps)
	}
	// Ten waiting requests from one person are enough.
	offers := []CompanionOffer{}
	for i := 0; i < 12; i++ {
		offers = append(offers, CompanionOffer{ID: "app-" + string(rune('a'+i)), Name: string(rune('A' + i))})
	}
	_ = writeJSONAtomic(c.p.CompanionOffers(), CompanionOffers{FetchedAt: *now, Offers: map[string][]CompanionOffer{"dave": offers}}, 0o640)
	var last companionAnswer
	for _, o := range offers {
		last = c.respond("dave", 1003, companionAsk{Op: "install", Application: o.ID})
	}
	if last.OK || !strings.Contains(last.Error, "too many") {
		t.Fatalf("a queue without limit: %+v", last)
	}
	if a := c.respond("alice", 1000, companionAsk{Op: "uninstall-everything"}); a.OK {
		t.Fatal("an unknown request was answered")
	}
}

func TestCompanionSocket(t *testing.T) {
	c, now := companionFixture(t)
	_ = writeJSONAtomic(c.p.FetcherStatus(), FetcherStatus{Tenant: "acme", ServerStatus: "active", LastHeartbeat: *now}, 0o644)
	c.minUID = 0
	c.lookup = func(uid uint32) (string, error) {
		if uid != uint32(os.Getuid()) {
			t.Errorf("the service was told the wrong UID: %d", uid)
		}
		return "alice", nil
	}
	sock := filepath.Join(t.TempDir(), "c.sock")
	ln, err := CompanionListener(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(sock); fi.Mode().Perm() != 0o666 {
		t.Errorf("socket mode %v", fi.Mode().Perm())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- c.Serve(ctx, ln, 0) }()
	ask := func(body string) companionAnswer {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte(body + "\n"))
		line, _ := bufio.NewReader(conn).ReadBytes('\n')
		var a companionAnswer
		if err := json.Unmarshal(line, &a); err != nil {
			t.Fatalf("answer %q: %v", line, err)
		}
		return a
	}
	if a := ask(`{"op":"status"}`); !a.OK || a.Status.User != "alice" || !a.Status.Healthy {
		t.Fatalf("status over the socket: %+v", a)
	}
	// The person is who the kernel says, whatever the request claims.
	if a := ask(`{"op":"status","user":"root"}`); a.OK {
		t.Fatal("a request naming its own user was accepted")
	}
	if a := ask(strings.Repeat(" ", companionMaxRequest+1) + `{"op":"status"}`); a.OK {
		t.Fatal("an oversized request was read")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// An account below the people's range is not answered. (The service is
	// started again, so that no handler is still reading what changes.)
	c.minUID = uint32(os.Getuid()) + 1
	ln, _ = CompanionListener(sock)
	ctx, cancel = context.WithCancel(context.Background())
	go func() { done <- c.Serve(ctx, ln, 0) }()
	if a := ask(`{"op":"status"}`); a.OK || !strings.Contains(a.Error, "people signed in") {
		t.Fatalf("a system account was answered: %+v", a)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Socket activation: idle, the service ends by itself.
	ln, _ = CompanionListener(sock)
	if err := c.Serve(context.Background(), ln, 50*time.Millisecond); err != nil {
		t.Fatalf("idle exit: %v", err)
	}
}

func TestRestartAtTheChosenTime(t *testing.T) {
	var calls []string
	run := func(stdin, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " ")+stdin)
		if name == "loginctl" {
			return "2 1000 alice seat0\n", nil
		}
		return "", nil
	}
	root := t.TempDir()
	p := Paths{Root: root}
	_ = os.MkdirAll(p.StatusDir(), 0o755)
	_ = os.MkdirAll(p.CompanionDir(), 0o755)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a := &Applier{p: p, runner: run, now: func() time.Time { return now }, rebootCheck: func() bool { return true }}
	ws := &resources.PatchPolicy{RebootDays: 3, Class: "workstation"}
	st := patchState{}
	a.restartIfDue(&st, ws, false)
	var rs RestartStatus
	if readJSON(p.RestartStatus(), &rs) != nil || !rs.Needed || !rs.Due.Equal(now.Add(72*time.Hour)) {
		t.Fatalf("the restart is published: %+v", rs)
	}
	// Alice chooses six o'clock.
	at := now.Add(6 * time.Hour)
	_ = writeJSONAtomic(p.RestartChoice(), RestartChoice{At: at, User: "alice", UID: 1000, ChosenAt: now}, 0o640)
	now = now.Add(time.Minute)
	calls = nil
	a.restartIfDue(&st, ws, false)
	if len(calls) != 1 || !strings.Contains(calls[0], "at 14 December 18:00 UTC, the time chosen") {
		t.Fatalf("the day's notice names the chosen time: %v", calls)
	}
	_ = readJSON(p.RestartStatus(), &rs)
	if rs.Chosen == nil || !rs.Chosen.Equal(at) {
		t.Fatalf("the choice is published: %+v", rs)
	}
	now = at
	calls = nil
	if !a.restartIfDue(&st, ws, false) || len(calls) != 1 || !strings.HasPrefix(calls[0], "shutdown -r +1 LinTune: restarting at the time you chose") {
		t.Fatalf("restart at the chosen time: %v", calls)
	}
	_ = readJSON(p.RestartStatus(), &rs)
	if !rs.Planned {
		t.Fatal("the planned restart is published")
	}
	// A choice after the restart is due is not kept, and a link is not
	// followed.
	st = patchState{RebootSince: now}
	_ = writeJSONAtomic(p.RestartChoice(), RestartChoice{At: now.Add(100 * time.Hour), ChosenAt: now}, 0o640)
	if a.readRestartChoice() == nil {
		t.Fatal("the choice file was not read")
	}
	a.restartIfDue(&st, ws, false)
	rs = RestartStatus{}
	_ = readJSON(p.RestartStatus(), &rs)
	if rs.Chosen != nil {
		t.Fatalf("a choice beyond the limit was kept: %+v", rs)
	}
	_ = os.Remove(p.RestartChoice())
	target := filepath.Join(root, "elsewhere.json")
	_ = writeJSONAtomic(target, RestartChoice{At: now, ChosenAt: now}, 0o640)
	_ = os.Symlink(target, p.RestartChoice())
	if a.readRestartChoice() != nil {
		t.Fatal("a link was followed")
	}
	// A server's restart keeps to its window, whatever is chosen.
	srv := &resources.PatchPolicy{RebootDays: 7, Class: "server"}
	_ = os.Remove(p.RestartChoice())
	_ = writeJSONAtomic(p.RestartChoice(), RestartChoice{At: now, ChosenAt: now}, 0o640)
	st = patchState{RebootSince: now.Add(-time.Minute)}
	calls = nil
	a.restartIfDue(&st, srv, false)
	if len(calls) != 0 {
		t.Fatalf("a server restarted when chosen: %v", calls)
	}
}

func TestCompanionHelpAndKeys(t *testing.T) {
	c, now := companionFixture(t)
	for _, bad := range []companionAsk{
		{Op: "help", Topic: "lunch", Message: "where?"},
		{Op: "help", Topic: "working", Message: "   "},
		{Op: "help", Topic: "working", Message: strings.Repeat("é", helpMaxMessage+1)},
		{Op: "help", Topic: "working", Message: "bell\a"},
	} {
		if a := c.respond("alice", 1000, bad); a.OK {
			t.Errorf("a request for help was taken: %+v", bad)
		}
	}
	h := c.respond("alice", 1000, companionAsk{Op: "help", Topic: "device", Message: "My new headset is not recognised.\nIt is a USB one."})
	if !h.OK || len(h.Queued) != 24 {
		t.Fatalf("a request for help: %+v", h)
	}
	r := c.respond("alice", 1000, companionAsk{Op: "requests"})
	if len(r.Help) != 1 || r.Help[0].Status != "sending" || r.Help[0].Topic != "device" {
		t.Fatalf("the request waits to be sent: %+v", r)
	}
	if b := c.respond("bob", 1001, companionAsk{Op: "requests"}); len(b.Help) != 0 {
		t.Fatalf("bob sees alice's request: %+v", b)
	}

	cred := "dGhpcyBpcyBhIGtleSBoYW5kbGU,cGFzc3dvcmRwdWJsaWNrZXlwYXJ0,es256,+presence"
	for _, bad := range []string{"", "nonsense", "bob:" + cred, cred + ":" + cred + ":" + cred, strings.Repeat("A", 3000)} {
		if a := c.respond("alice", 1000, companionAsk{Op: "enrol-key", Credential: bad}); a.OK {
			t.Errorf("a credential was taken: %q", bad)
		}
	}
	k := c.respond("alice", 1000, companionAsk{Op: "enrol-key", Credential: "alice:" + cred})
	if !k.OK || len(k.Code) != keyCodeLength || strings.Trim(k.Code, keyCodeAlphabet) != "" {
		t.Fatalf("a key's credential: %+v", k)
	}
	again := c.respond("alice", 1000, companionAsk{Op: "enrol-key", Credential: cred})
	var out []CompanionRequest
	_ = readJSON(c.p.CompanionOutbox(), &out)
	keys := 0
	for _, o := range out {
		if o.Kind == "key" {
			keys++
			if o.Code != again.Code || o.Credential != cred {
				t.Errorf("the newer enrolment replaces the older: %+v", o)
			}
		}
	}
	if keys != 1 {
		t.Fatalf("one enrolment waits at a time: %d", keys)
	}

	// The server's word, once it comes, and the portal's address.
	_ = writeJSONAtomic(c.p.CompanionPeople(), CompanionPeople{FetchedAt: *now, Portal: "https://portal.acme.example",
		Help: map[string][]HelpRequest{"alice": {{ID: "x", Topic: "access", Message: "locked out", Status: "answered", Reply: "Unlocked", CreatedAt: *now}}},
		Keys: map[string][]KeyEnrolment{"alice": {{ID: "y", Code: "ACDEFH", State: "pending", CreatedAt: *now, ExpiresAt: now.Add(2 * time.Hour)}}}}, 0o640)
	r = c.respond("alice", 1000, companionAsk{Op: "requests"})
	if len(r.Help) != 2 || r.Help[1].Reply != "Unlocked" || len(r.Keys) != 2 || r.Keys[1].State != "pending" || r.Portal != "https://portal.acme.example" {
		t.Fatalf("the server's word: %+v", r)
	}
	if !companionAwaiting(c.p) {
		t.Error("a pending key is something to wait for")
	}
	if p := peopleFrom(companionSyncResponse{Portal: "http://portal.acme.example"}, *now); p.Portal != "" || p.Help == nil {
		t.Errorf("a portal address that is not HTTPS was kept: %+v", p)
	}
}

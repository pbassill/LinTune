// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/protocol"
)

const deskSession = "0190f1a2-3b4c-7d5e-8f60-0000000000d1"

var deskFingerprint = strings.TrimSuffix(strings.Repeat("ab:", 32), ":")

func deskAnswer(op string) companionAsk {
	return companionAsk{Op: op, Session: deskSession, Answer: "view", Port: 3389, Fingerprint: strings.ToUpper(deskFingerprint),
		Username: "lintune", Password: "Zq3VtY8mN2pK7rLs9wXc"}
}

func TestCompanionDesktopSupport(t *testing.T) {
	c, now := companionFixture(t)
	if a := c.respond("alice", 1000, companionAsk{Op: "support"}); !a.OK || len(a.Support) != 0 {
		t.Fatalf("a session where none was asked: %+v", a)
	}
	ask := SupportAsk{Session: deskSession, Admin: "peter", Reason: "Printing to the second floor", User: "alice", AskedAt: *now, NotAfter: now.Add(time.Hour)}
	_ = writeJSONAtomic(c.p.CompanionSupportAsk(deskSession), ask, 0o640)

	if a := c.respond("bob", 1001, companionAsk{Op: "support"}); len(a.Support) != 0 {
		t.Fatalf("bob was shown alice's session: %+v", a)
	}
	if a := c.respond("bob", 1001, deskAnswer("support-answer")); a.OK {
		t.Fatal("bob answered for alice's screen")
	}
	a := c.respond("alice", 1000, companionAsk{Op: "support"})
	if len(a.Support) != 1 || a.Support[0].Admin != "peter" || a.Support[0].Answer != "" || a.Support[0].Remaining != 3600 {
		t.Fatalf("alice's ask: %+v", a)
	}
	for _, bad := range []func(*companionAsk){
		func(x *companionAsk) { x.Port = 22 },
		func(x *companionAsk) { x.Fingerprint = "ab:cd" },
		func(x *companionAsk) { x.Password = "short" },
		func(x *companionAsk) { x.Username = "two words" },
		func(x *companionAsk) { x.Answer = "control" },
	} {
		x := deskAnswer("support-answer")
		bad(&x)
		if a := c.respond("alice", 1000, x); a.OK {
			t.Fatalf("a bad answer was taken: %+v", x)
		}
	}
	if a := c.respond("alice", 1000, companionAsk{Op: "support-control", Session: deskSession}); a.OK {
		t.Fatal("control was given before viewing was allowed")
	}
	if a := c.respond("alice", 1000, deskAnswer("support-answer")); !a.OK || a.Support[0].Answer != "view" {
		t.Fatalf("alice allows viewing: %+v", a)
	}
	if a := c.respond("alice", 1000, deskAnswer("support-answer")); a.OK {
		t.Fatal("a session was answered twice")
	}
	var kept SupportAnswer
	_ = readJSON(c.p.CompanionSupportAnswer(deskSession), &kept)
	if kept.Fingerprint != deskFingerprint || kept.Password == "" {
		t.Fatalf("the answer kept for the tunnel: %+v", kept)
	}
	if a := c.respond("alice", 1000, companionAsk{Op: "support-control", Session: deskSession}); !a.OK || !a.Support[0].Control {
		t.Fatalf("alice lets peter take control: %+v", a)
	}
	if a := c.respond("alice", 1000, companionAsk{Op: "support-end", Session: deskSession}); !a.OK || !a.Support[0].Ended {
		t.Fatalf("alice ends the session: %+v", a)
	}
	kept = SupportAnswer{}
	_ = readJSON(c.p.CompanionSupportAnswer(deskSession), &kept)
	if kept.Password != "" || kept.EndedAt == nil {
		t.Fatal("the password outlived the session")
	}
	// Once the tunnel takes the ask away, the answer goes with it.
	_ = os.Remove(c.p.CompanionSupportAsk(deskSession))
	c.respond("alice", 1000, companionAsk{Op: "support"})
	if _, err := os.Stat(c.p.CompanionSupportAnswer(deskSession)); !os.IsNotExist(err) {
		t.Fatal("the answer was kept after the session went")
	}

	// Ending before answering is a refusal; an expired ask is not shown.
	_ = writeJSONAtomic(c.p.CompanionSupportAsk(deskSession), ask, 0o640)
	if a := c.respond("alice", 1000, companionAsk{Op: "support-end", Session: deskSession}); !a.OK || a.Support[0].Answer != "refused" {
		t.Fatalf("alice refuses by ending: %+v", a)
	}
	*now = now.Add(2 * time.Hour)
	if a := c.respond("alice", 1000, companionAsk{Op: "support"}); len(a.Support) != 0 {
		t.Fatalf("an expired session is shown: %+v", a)
	}
}

func TestDesktopWatch(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	_ = os.MkdirAll(p.CompanionDir(), 0o755)
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	g := &protocol.SupportGrant{SessionID: deskSession, Kind: "desktop", Admin: "peter", Reason: "testing", User: "alice", NotBefore: now, NotAfter: now.Add(time.Hour)}
	var events []string
	var consent map[string]any
	state := "granted"
	d := &desktopWatch{p: p, id: deskSession, g: g, now: func() time.Time { return now },
		report: func(e string, x map[string]any) {
			events = append(events, e)
			if e == "consent" {
				consent = x
			}
		},
		status: func() string { return state }}
	answer := func(a SupportAnswer) { _ = writeJSONAtomic(p.CompanionSupportAnswer(deskSession), a, 0o640) }

	// Nobody answers: the session ends when the console ends it.
	d.sleep = func(time.Duration) { now = now.Add(2 * time.Second); state = "ended" }
	if _, err := d.consent(); err == nil || !strings.Contains(err.Error(), "console") {
		t.Fatalf("ended in the console while waiting: %v", err)
	}
	var ask SupportAsk
	if readJSON(p.CompanionSupportAsk(deskSession), &ask) != nil || ask.User != "alice" || ask.Admin != "peter" {
		t.Fatalf("the ask left for the companion: %+v", ask)
	}

	// Refused.
	state, events = "granted", nil
	d.sleep = func(time.Duration) {
		answer(SupportAnswer{Session: deskSession, User: "alice", Answer: "refused", At: now})
	}
	if _, err := d.consent(); err != errNotAllowed || strings.Join(events, ",") != "asking,refused" {
		t.Fatalf("refused: %v %v", err, events)
	}

	// An answer from someone else's account does not count.
	_ = os.Remove(p.CompanionSupportAnswer(deskSession))
	events = nil
	n := 0
	d.sleep = func(time.Duration) {
		n++
		if n == 1 {
			answer(SupportAnswer{Session: deskSession, User: "bob", Answer: "view", Port: 3389, Fingerprint: deskFingerprint, Username: "lintune", Password: "Zq3VtY8mN2pK7rLs9wXc", At: now})
		} else {
			answer(SupportAnswer{Session: deskSession, User: "alice", Answer: "view", Port: 3390, Fingerprint: deskFingerprint, Username: "lintune", Password: "Zq3VtY8mN2pK7rLs9wXc", At: now})
		}
	}
	a, err := d.consent()
	if err != nil || a.Port != 3390 || n != 2 || consent["port"] != 3390 || consent["fingerprint"] != deskFingerprint {
		t.Fatalf("allowed: %v %+v n=%d %v", err, a, n, consent)
	}
	if d.watch() {
		t.Fatal("the session ended while it was under way")
	}
	at := now
	answer(SupportAnswer{Session: deskSession, User: "alice", Answer: "view", Port: 3390, Fingerprint: deskFingerprint, Username: "lintune", Password: "Zq3VtY8mN2pK7rLs9wXc", At: now, ControlAt: &at})
	if d.watch() || events[len(events)-1] != "control" {
		t.Fatalf("control was not reported: %v", events)
	}
	d.watch()
	if strings.Count(strings.Join(events, ","), "control") != 1 {
		t.Fatalf("control was reported twice: %v", events)
	}
	answer(SupportAnswer{Session: deskSession, User: "alice", Answer: "view", Port: 3390, Fingerprint: deskFingerprint, Username: "lintune", At: now, ControlAt: &at, EndedAt: &at})
	if !d.watch() || !d.ended {
		t.Fatal("the person's ending did not end the session")
	}
	d.close()
	if _, err := os.Stat(p.CompanionSupportAsk(deskSession)); !os.IsNotExist(err) {
		t.Fatal("the ask outlived the session")
	}
}

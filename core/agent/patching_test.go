// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/resources"
)

func TestWindowOpen(t *testing.T) {
	nightly := resources.PatchWindow{Days: []int{1, 2, 3, 4, 5}, Start: "22:00", Hours: 4}
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	cases := map[string]bool{
		"2026-12-14T22:30:00Z": true,  // Monday evening
		"2026-12-15T01:59:00Z": true,  // Monday's window, past midnight
		"2026-12-15T02:00:00Z": false, // just closed
		"2026-12-13T23:00:00Z": false, // Sunday is not in it
		"2026-12-14T01:00:00Z": false, // Sunday's window would have run past midnight, but there is none
		"2026-12-19T23:30:00Z": false, // Saturday
		"2026-12-20T00:30:00Z": false,
	}
	for ts, want := range cases {
		if got := windowOpen(nightly, at(ts)); got != want {
			t.Errorf("%s: %v, want %v", ts, got, want)
		}
	}
	if !windowOpen(resources.PatchWindow{Days: []int{0, 1, 2, 3, 4, 5, 6}, Start: "00:00", Hours: 24}, time.Now()) {
		t.Error("an all-day window every day is always open")
	}
	if got := snapTimer(nightly); got != "mon,tue,wed,thu,fri,22:00-23:59" {
		t.Errorf("snap timer %q", got)
	}
}

func TestParseUpgrades(t *testing.T) {
	sim := `NOTE: This is only a simulation!
Inst tar [1.35+dfsg-3ubuntu0.4] (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-security [amd64])
Inst libc6-dev [2.39-0ubuntu8.12] (2.39-0ubuntu8.13 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []
Inst vim [2:9.1.0016-1ubuntu7.8] (2:9.1.0016-1ubuntu7.9 Ubuntu:24.04/noble-updates [amd64])
Inst linux-image-6.8.0-90-generic (6.8.0-90.91 Ubuntu:24.04/noble-security [amd64])
Inst e2e-hello [1.0-1] (1.0-2 LinTune:stable [amd64])
Conf tar (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-security [amd64])`
	got := parseUpgrades(sim)
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	want := map[string]bool{"tar": true, "libc6-dev": true, "vim": false, "e2e-hello": true}
	for _, c := range got {
		if want[c.Name] != c.Security {
			t.Errorf("%s: security %v", c.Name, c.Security)
		}
	}
	if got[0].From != "1.35+dfsg-3ubuntu0.4" || got[0].To != "1.35+dfsg-3ubuntu0.5" {
		t.Errorf("versions: %+v", got[0])
	}
}

type fakePatchApt struct {
	sim, needrestart string
	calls            []string
}

func (f *fakePatchApt) run(_ string, name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch {
	case name == "apt-get" && args[0] == "-s":
		return f.sim, nil
	case name == "needrestart":
		return f.needrestart, nil
	case name == "apt-mark":
		return "fonts-held\n", nil
	}
	return "", nil
}

func (f *fakePatchApt) ran(prefix string) string {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return c
		}
	}
	return ""
}

func TestPatcherTakesSecurityUpdatesDaily(t *testing.T) {
	f := &fakePatchApt{sim: "Inst tar [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])\n",
		needrestart: "NEEDRESTART-VER: 3.6\nNEEDRESTART-KSTA: 1\nNEEDRESTART-SVC: ssh.service\nNEEDRESTART-SVC: lintune-fetcher.service\nNEEDRESTART-SVC: dbus.service\n"}
	pt := &patcher{run: f.run, now: time.Now}
	rep := pt.apply(patchPlan{Kind: "daily", Snapshot: "20261212T000000Z", RestartServices: true})
	if rep.Status != "succeeded" || len(rep.Upgraded) != 1 || rep.Upgraded[0].Name != "tar" || rep.Pending != 1 {
		t.Fatalf("%+v", rep)
	}
	if c := f.ran("apt-get update"); !strings.Contains(c, "APT::Snapshot=20261212T000000Z") {
		t.Errorf("lists not fetched from the snapshot: %q", c)
	}
	if c := f.ran("apt-get install"); !strings.HasSuffix(c, " tar") || !strings.Contains(c, "--only-upgrade") || !strings.Contains(c, "APT::Snapshot=20261212T000000Z") {
		t.Errorf("install: %q", c)
	}
	if strings.Join(rep.ServicesRestarted, ",") != "ssh.service" || strings.Join(rep.ServicesPending, ",") != "dbus.service,lintune-fetcher.service" {
		t.Errorf("restarted %v, pending %v", rep.ServicesRestarted, rep.ServicesPending)
	}
	if strings.Join(rep.Held, ",") != "fonts-held" {
		t.Errorf("held: %v", rep.Held)
	}
	// On its weekly day, other updates too.
	f.calls = nil
	rep = pt.apply(patchPlan{Kind: "daily", Snapshot: "20261212T000000Z", Other: true})
	if len(rep.Upgraded) != 2 || rep.Pending != 0 || len(rep.ServicesRestarted) != 0 {
		t.Fatalf("with other updates: %+v", rep)
	}
}

func TestPatcherExpedites(t *testing.T) {
	f := &fakePatchApt{sim: "Inst tar [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst openssl [1] (2 Ubuntu:24.04/noble-security [amd64])\n",
		needrestart: "NEEDRESTART-KSTA: 3\n"}
	rep := (&patcher{run: f.run, now: time.Now}).apply(patchPlan{Kind: "expedite", ID: "x", Snapshot: "20261212T093000Z", Packages: []string{"openssl"}})
	if len(rep.Upgraded) != 1 || rep.Upgraded[0].Name != "openssl" || !rep.RebootRequired {
		t.Fatalf("%+v", rep)
	}
	if c := f.ran("apt-get install"); !strings.HasSuffix(c, " openssl") {
		t.Errorf("install: %q", c)
	}
}

func TestPatchPlanIsChecked(t *testing.T) {
	good := patchPlan{Kind: "expedite", ID: "0190f1a2-3b4c-7d5e-8f60-718293a4b5c6", Snapshot: "20261212T000000Z", Packages: []string{"openssl"}}
	if err := good.check(); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]patchPlan{
		"an option as a package": {Kind: "expedite", ID: good.ID, Snapshot: good.Snapshot, Packages: []string{"-o"}},
		"a bad snapshot":         {Kind: "daily", Snapshot: "latest"},
		"packages on a daily":    {Kind: "daily", Snapshot: good.Snapshot, Packages: []string{"openssl"}},
		"an unknown kind":        {Kind: "reboot", Snapshot: good.Snapshot},
	} {
		if p.check() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRestartWhenDue(t *testing.T) {
	var calls []string
	run := func(stdin, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "loginctl" {
			return "2 1000 alice seat0\n", nil
		}
		return "", nil
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a := &Applier{p: Paths{Root: t.TempDir()}, runner: run, now: func() time.Time { return now }, rebootCheck: func() bool { return true }}
	server := &resources.PatchPolicy{RebootDays: 7, Class: "server"}
	st := patchState{RebootSince: now.Add(-8 * 24 * time.Hour)}
	if a.restartIfDue(&st, server, false) || len(calls) != 0 {
		t.Fatalf("a server restarted outside its window: %v", calls)
	}
	if !a.restartIfDue(&st, server, true) || !strings.HasPrefix(calls[0], "shutdown -r +5") {
		t.Fatalf("a server due a restart was not restarted in its window: %v", calls)
	}
	calls = nil
	ws := &resources.PatchPolicy{RebootDays: 3, Class: "workstation"}
	st = patchState{RebootSince: now.Add(-24 * time.Hour)}
	a.restartIfDue(&st, ws, false)
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "wall") {
		t.Fatalf("a workstation's users were not told of a coming restart: %v", calls)
	}
	a.restartIfDue(&st, ws, false)
	if len(calls) != 1 {
		t.Fatalf("told twice in a day: %v", calls)
	}
	st = patchState{RebootSince: now.Add(-4 * 24 * time.Hour)}
	calls = nil
	a.restartIfDue(&st, ws, false)
	if !strings.HasPrefix(calls[len(calls)-1], "shutdown -r +15") {
		t.Fatalf("a workstation with someone signed in is given a quarter of an hour: %v", calls)
	}
	// An urgent restart (a critical kernel flaw fixed by an installed
	// kernel) is due at once, and a server takes it in its next window.
	calls = nil
	urgent := &resources.PatchPolicy{RebootDays: 7, Class: "server", RebootUrgent: true}
	st = patchState{RebootSince: now.Add(-time.Hour)}
	if !a.restartIfDue(&st, urgent, true) || len(calls) == 0 || !strings.HasPrefix(calls[0], "shutdown -r") {
		t.Fatalf("an urgent restart waited for its seven days: %v", calls)
	}
	a.rebootCheck = func() bool { return false }
	if !a.restartIfDue(&st, ws, false) || !st.RebootSince.IsZero() {
		t.Fatal("restart debt not cleared once the restart happened")
	}
}

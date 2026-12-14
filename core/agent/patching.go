// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// Daily patching. The manifest carries a patch policy: the snapshot of the
// Ubuntu archive to install from (Ubuntu's own snapshot service, at no
// charge), the maintenance window, and the restart rules. The applier checks
// the policy every few seconds; when the window is open and today's run has
// not happened, or an expedited update is waiting, it hands a plan to the
// same short-lived systemd unit that applies software, which installs the
// updates, restarts the services still using replaced files, and reports.

// PackageChange is one upgrade.
type PackageChange struct {
	Name     string `json:"name"`
	From     string `json:"from"`
	To       string `json:"to"`
	Security bool   `json:"security,omitempty"`
}

// PatchReport is what one run did, for the server.
type PatchReport struct {
	Kind              string          `json:"kind"` // daily or expedite
	ID                string          `json:"id,omitempty"`
	Snapshot          string          `json:"snapshot"`
	Started           time.Time       `json:"started"`
	Finished          time.Time       `json:"finished"`
	Status            string          `json:"status"` // succeeded or failed
	Detail            string          `json:"detail,omitempty"`
	Upgraded          []PackageChange `json:"upgraded"`
	Pending           int             `json:"pending"` // other updates left for their day
	Held              []string        `json:"held,omitempty"`
	Checks            []string        `json:"checks,omitempty"`
	ServicesRestarted []string        `json:"services_restarted,omitempty"`
	ServicesPending   []string        `json:"services_pending,omitempty"`
	FailedUnits       []string        `json:"failed_units,omitempty"` // units that failed during the run
	RebootRequired    bool            `json:"reboot_required"`
	RebootDue         *time.Time      `json:"reboot_due,omitempty"`
	RebootScheduled   bool            `json:"reboot_scheduled,omitempty"`
	Firmware          []PackageChange `json:"firmware,omitempty"` // devices updated
}

type patchPlan struct {
	Kind            string   `json:"kind"`
	ID              string   `json:"id,omitempty"`
	Snapshot        string   `json:"snapshot"`
	Packages        []string `json:"packages,omitempty"` // expedite only
	Other           bool     `json:"other"`
	RestartServices bool     `json:"restart_services"`
	Window          string   `json:"window,omitempty"` // snapd refresh.timer
	Firmware        bool     `json:"firmware,omitempty"`
}

type patchState struct {
	LastDay     string    `json:"last_day"` // UTC date of the last daily run
	LastRun     time.Time `json:"last_run"`
	LastOther   time.Time `json:"last_other"`
	Expedited   []string  `json:"expedited"`
	RebootSince time.Time `json:"reboot_since"`
	RebootPlan  time.Time `json:"reboot_planned"`
	NoticeDay   string    `json:"notice_day"`
	Failures    int       `json:"failures"`
}

// windowOpen reports whether t falls in the window, which may run past
// midnight into the next day.
func windowOpen(w resources.PatchWindow, t time.Time) bool {
	t = t.UTC()
	h, _ := strconv.Atoi(w.Start[:2])
	m, _ := strconv.Atoi(w.Start[3:])
	for _, back := range []int{0, 1} {
		day := t.AddDate(0, 0, -back)
		start := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, time.UTC)
		if !containsInt(w.Days, int(start.Weekday())) {
			continue
		}
		if !t.Before(start) && t.Before(start.Add(time.Duration(w.Hours)*time.Hour)) {
			return true
		}
	}
	return false
}

func containsInt(l []int, x int) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// snapTimer turns a window into snapd's refresh.timer, so that snaps
// refresh in the same window.
func snapTimer(w resources.PatchWindow) string {
	names := []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}
	h, _ := strconv.Atoi(w.Start[:2])
	end := h + w.Hours
	if end > 23 {
		end = 23
	}
	days := make([]string, 0, len(w.Days))
	for _, d := range w.Days {
		days = append(days, names[d])
	}
	return strings.Join(days, ",") + fmt.Sprintf(",%s-%02d:59", w.Start, end)
}

func policyOf(list []protocol.Resource) *resources.PatchPolicy {
	for _, r := range list {
		if r.Kind == resources.KindPatchPolicy {
			if v, err := resources.Validate(r.Kind, r.ID, r.Spec); err == nil {
				p := v.(resources.PatchPolicy)
				return &p
			}
		}
	}
	return nil
}

// patchTick runs whatever patching is due under the manifest in force.
func (a *Applier) patchTick(list []protocol.Resource) {
	p := policyOf(list)
	if p == nil || a.p.Root != "" {
		return
	}
	var st patchState
	_ = readJSON(a.p.PatchState(), &st)
	now := a.now()
	save := func() { _ = writeJSONAtomic(a.p.PatchState(), st, 0o600) }

	// Expedited updates go at once, whatever the window.
	for _, e := range p.Expedite {
		if contains(st.Expedited, e.ID) {
			continue
		}
		rep := a.runPatch(patchPlan{Kind: "expedite", ID: e.ID, Snapshot: e.Snapshot, Packages: e.Packages, RestartServices: p.RestartServices})
		if rep.Status == "succeeded" {
			st.Expedited = append(st.Expedited, e.ID)
			if len(st.Expedited) > 100 {
				st.Expedited = st.Expedited[len(st.Expedited)-100:]
			}
		}
		a.recordPatch(&st, p, rep)
		save()
	}

	today := now.UTC().Format("2006-01-02")
	open := windowOpen(p.Window, now)
	missed := p.Class == "workstation" && !st.LastRun.IsZero() && now.Sub(st.LastRun) > 26*time.Hour
	if st.LastDay != today && (open || missed) {
		other := p.OtherUpdates == "daily" || int(now.UTC().Weekday()) == p.OtherWeekday || now.Sub(st.LastOther) > 8*24*time.Hour
		rep := a.runPatch(patchPlan{Kind: "daily", Snapshot: p.Snapshot, Other: other, RestartServices: p.RestartServices, Window: snapTimer(p.Window), Firmware: p.Firmware})
		st.LastDay, st.LastRun = today, now
		if rep.Status == "succeeded" && other {
			st.LastOther = now
		}
		a.recordPatch(&st, p, rep)
		save()
	}
	if a.restartIfDue(&st, p, open) {
		save()
	}
}

// recordPatch counts failures, works out the restart debt and leaves the
// report for the fetcher.
func (a *Applier) recordPatch(st *patchState, p *resources.PatchPolicy, rep PatchReport) {
	if rep.Status == "succeeded" {
		st.Failures = 0
	} else {
		st.Failures++
	}
	if rep.RebootRequired {
		if st.RebootSince.IsZero() {
			st.RebootSince = rep.Finished
		}
		due := st.RebootSince.Add(time.Duration(p.RebootDays) * 24 * time.Hour)
		if p.RebootUrgent {
			due = st.RebootSince
		}
		rep.RebootDue = &due
	} else {
		st.RebootSince, st.RebootPlan = time.Time{}, time.Time{}
	}
	var reps []PatchReport
	_ = readJSON(a.p.PatchReports(), &reps)
	reps = append(reps, rep)
	if len(reps) > 20 {
		reps = reps[len(reps)-20:]
	}
	if err := a.writeShared(a.p.PatchReports(), reps); err != nil {
		log.Printf("patching: %v", err)
	}
	log.Printf("patching: %s run on snapshot %s %s, %d upgraded", rep.Kind, rep.Snapshot, rep.Status, len(rep.Upgraded))
}

func rebootNeeded() bool {
	_, err := os.Stat("/run/reboot-required")
	return err == nil
}

// restartIfDue restarts the machine once its restart debt is due: a server
// in its window, a workstation at once if nobody is signed in and otherwise
// after a quarter of an hour's warning. Before that a workstation's users are
// told once a day that a restart is coming, and the desktop companion lets a
// person choose the moment, which is kept if it falls before the restart is
// due. The state is published for the companion and the lintune command.
func (a *Applier) restartIfDue(st *patchState, p *resources.PatchPolicy, open bool) bool {
	needed := rebootNeeded
	if a.rebootCheck != nil {
		needed = a.rebootCheck
	}
	if !needed() {
		a.publishRestart(RestartStatus{Class: p.Class})
		if !st.RebootSince.IsZero() {
			st.RebootSince, st.RebootPlan = time.Time{}, time.Time{}
			return true
		}
		return false
	}
	now := a.now()
	first := st.RebootSince.IsZero()
	if first {
		st.RebootSince = now
	}
	due := st.RebootSince.Add(time.Duration(p.RebootDays) * 24 * time.Hour)
	if p.RebootUrgent {
		due = st.RebootSince
	}
	planned := !st.RebootPlan.IsZero() && now.Sub(st.RebootPlan) < 2*time.Hour
	rs := RestartStatus{Needed: true, Since: st.RebootSince, Due: due, Urgent: p.RebootUrgent, Class: p.Class, Planned: planned}
	// A choice counts only if it was made for this restart and falls before
	// it is due; a server's restarts keep to its window.
	var chosen *time.Time
	if ch := a.readRestartChoice(); ch != nil && p.Class == "workstation" && !ch.ChosenAt.Before(st.RebootSince) && !ch.At.After(due) {
		chosen = &ch.At
		rs.Chosen = chosen
	}
	a.publishRestart(rs)
	if first || planned {
		return first
	}
	msg := "LinTune: security updates need a restart of this computer"
	delay := "+5"
	switch {
	case chosen != nil && !now.Before(*chosen) && now.Before(due):
		// The moment the person chose: they are expecting it.
		delay, msg = "+1", "LinTune: restarting at the time you chose, to finish installing security updates"
	case now.Before(due):
		if p.Class == "workstation" && st.NoticeDay != now.UTC().Format("2006-01-02") {
			st.NoticeDay = now.UTC().Format("2006-01-02")
			when := " by " + due.UTC().Format("2 January 15:04") + " UTC. Save your work and restart when you can."
			if chosen != nil {
				when = " at " + chosen.UTC().Format("2 January 15:04") + " UTC, the time chosen."
			}
			_, _ = a.runner(msg+when+"\n", "wall")
			return true
		}
		return false
	case p.Class == "server" && !open:
		return false
	default:
		if p.Class == "workstation" && signedIn(a.runner) {
			delay = "+15"
		}
	}
	mins := strings.TrimPrefix(delay, "+") + " minutes"
	if delay == "+1" {
		mins = "a minute"
	}
	if _, err := a.runner("", "shutdown", "-r", delay, msg+": restarting in "+mins+"."); err != nil {
		log.Printf("patching: could not schedule the restart: %v", err)
		return false
	}
	st.RebootPlan = now
	rs.Planned = true
	a.publishRestart(rs)
	log.Printf("patching: restart scheduled (%s minutes), due since %s", strings.TrimPrefix(delay, "+"), due.Format(time.RFC3339))
	return true
}

// signedIn reports whether anyone has a session, graphical or not.
func signedIn(run Runner) bool {
	out, err := run("", "loginctl", "list-sessions", "--no-legend")
	return err == nil && strings.TrimSpace(out) != ""
}

// runPatch runs one plan, in the software unit where systemd runs.
func (a *Applier) runPatch(plan patchPlan) PatchReport {
	started := a.now()
	fail := func(err error) PatchReport {
		return PatchReport{Kind: plan.Kind, ID: plan.ID, Snapshot: plan.Snapshot, Started: started, Finished: a.now(), Status: "failed",
			Detail: err.Error(), Upgraded: []PackageChange{}, RebootRequired: rebootNeeded()}
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil || os.Getenv("LINTUNE_SOFTWARE_INPROCESS") == "1" {
		return (&patcher{run: a.softwareRun, now: a.now}).apply(plan)
	}
	planPath := filepath.Join(a.p.ApplierDir(), "patch-plan.json")
	result := filepath.Join(a.p.ApplierDir(), "patch-result.json")
	_ = os.Remove(result)
	if err := writeJSONAtomic(planPath, plan, 0o600); err != nil {
		return fail(err)
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	_, err = a.softwareRun("", "systemd-run", "--wait", "--collect", "--quiet", fmt.Sprintf("--unit=lintune-patch-%d", started.Unix()),
		"--description=LinTune patching", "--property=RuntimeMaxSec=7200", "--property=PrivateTmp=yes",
		"--property=ProtectKernelModules=yes", "--property=ProtectKernelLogs=yes", "--property=ProtectClock=yes",
		"--property=LockPersonality=yes", "--property=UMask=0022", self, "patch-apply", planPath, result)
	var rep PatchReport
	if rerr := readJSON(result, &rep); rerr != nil {
		if err == nil {
			err = rerr
		}
		return fail(fmt.Errorf("the patching unit did not complete: %w", err))
	}
	return rep
}

// PatchApply is the entry point of the patching unit.
func PatchApply(p Paths, planPath, resultPath string) error {
	fi, err := os.Stat(planPath)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || fi.Mode().Perm()&0o077 != 0 || filepath.Dir(planPath) != p.ApplierDir() {
		return errors.New("the patch plan must be root's alone, in the applier's directory")
	}
	var plan patchPlan
	if err := readJSON(planPath, &plan); err != nil {
		return err
	}
	if err := plan.check(); err != nil {
		return err
	}
	rep := (&patcher{run: softwareRunner, now: func() time.Time { return time.Now().UTC() }}).apply(plan)
	return writeJSONAtomic(resultPath, rep, 0o600)
}

// check applies the patch policy's rules to a plan read back from disk.
func (plan patchPlan) check() error {
	spec := resources.PatchPolicy{Snapshot: plan.Snapshot, Window: resources.PatchWindow{Days: []int{0}, Start: "00:00", Hours: 1},
		OtherUpdates: "daily", RebootDays: 1, Class: "server"}
	if plan.Kind == "expedite" {
		spec.Expedite = []resources.Expedite{{ID: plan.ID, Packages: plan.Packages, Snapshot: plan.Snapshot}}
	} else if plan.Kind != "daily" || len(plan.Packages) > 0 {
		return errors.New("a patch plan is daily, or expedites named packages")
	}
	b, _ := json.Marshal(spec)
	_, err := resources.Validate(resources.KindPatchPolicy, "daily", b)
	return err
}

// patcher runs apt for one plan.
type patcher struct {
	run Runner
	now func() time.Time
}

// parseUpgrades reads apt's simulation: "Inst name [old] (new Origin:release/suite[, …] [arch])".
func parseUpgrades(sim string) []PackageChange {
	var out []PackageChange
	sc := bufio.NewScanner(strings.NewReader(sim))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 || !strings.HasPrefix(f[2], "[") {
			continue // a new package pulled in, not an upgrade
		}
		c := PackageChange{Name: strings.SplitN(f[1], ":", 2)[0], From: strings.Trim(f[2], "[]"), To: strings.TrimPrefix(f[3], "(")}
		rest := strings.Join(f[4:], " ")
		c.Security = strings.Contains(rest, "-security") || strings.HasPrefix(rest, "LinTune")
		out = append(out, c)
	}
	return out
}

var keepRunning = []string{"lintune-", "dbus", "gdm", "display-manager", "systemd-logind", "user@", "getty@", "systemd-journald"}

func (pt *patcher) apply(plan patchPlan) PatchReport {
	rep := PatchReport{Kind: plan.Kind, ID: plan.ID, Snapshot: plan.Snapshot, Started: pt.now(), Upgraded: []PackageChange{}}
	failed := func() map[string]bool {
		units := map[string]bool{}
		if out, err := pt.run("", "systemctl", "--failed", "--plain", "--no-legend"); err == nil {
			for _, l := range strings.Split(out, "\n") {
				if f := strings.Fields(l); len(f) > 0 {
					units[f[0]] = true
				}
			}
		}
		return units
	}
	// Only units that fail after the run count against it: the health gate
	// asks whether the updates broke anything, not whether all was well before.
	before := failed()
	finish := func(status, detail string) PatchReport {
		rep.Status, rep.Detail, rep.Finished = status, detail, pt.now()
		rep.RebootRequired = rep.RebootRequired || rebootNeeded()
		for u := range failed() {
			if !before[u] {
				rep.FailedUnits = append(rep.FailedUnits, u)
			}
		}
		sort.Strings(rep.FailedUnits)
		return rep
	}
	snap := "APT::Snapshot=" + plan.Snapshot
	lock := "DPkg::Lock::Timeout=600"

	// Before the run: the usual causes of failure.
	if out, _ := pt.run("", "dpkg", "--audit"); strings.TrimSpace(out) != "" {
		if _, err := pt.run("", "dpkg", "--configure", "-a"); err != nil {
			return finish("failed", "an interrupted package transaction could not be completed: "+err.Error())
		}
		rep.Checks = append(rep.Checks, "completed an interrupted package transaction")
	}
	for _, dir := range []string{"/", "/var"} {
		var fs syscall.Statfs_t
		if syscall.Statfs(dir, &fs) == nil && uint64(fs.Bavail)*uint64(fs.Bsize) < 1<<30 {
			return finish("failed", "less than 1 GiB is free on "+dir)
		}
	}
	if out, err := pt.run("", "apt-mark", "showhold"); err == nil {
		rep.Held = strings.Fields(out)
	}

	if _, err := pt.run("", "apt-get", "update", "-q", "-o", lock, "-o", snap); err != nil {
		return finish("failed", "the package lists could not be fetched from the snapshot: "+err.Error())
	}
	sim, err := pt.run("", "apt-get", "-s", "-q", "-o", snap, "dist-upgrade")
	if err != nil {
		return finish("failed", "apt could not plan the upgrade: "+err.Error())
	}
	var take []string
	for _, c := range parseUpgrades(sim) {
		switch {
		case plan.Kind == "expedite" && contains(plan.Packages, c.Name),
			plan.Kind == "daily" && (c.Security || plan.Other):
			take = append(take, c.Name)
			rep.Upgraded = append(rep.Upgraded, c)
		default:
			rep.Pending++
		}
	}
	if len(take) > 0 {
		args := []string{"install", "--only-upgrade", "-y", "-q", "-o", lock, "-o", snap,
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
		if _, err := pt.run("", "apt-get", append(args, take...)...); err != nil {
			rep.Upgraded = []PackageChange{}
			return finish("failed", "the upgrade failed: "+err.Error())
		}
	}
	if plan.Window != "" {
		if _, err := pt.run("", "snap", "set", "system", "refresh.timer="+plan.Window); err == nil {
			rep.Checks = append(rep.Checks, "snaps refresh in the same window")
		}
	}

	if plan.Firmware {
		pt.firmware(&rep)
	}

	// Services still running replaced code.
	if out, err := pt.run("", "needrestart", "-b", "-r", "l"); err == nil {
		var svcs []string
		for _, l := range strings.Split(out, "\n") {
			switch {
			case strings.HasPrefix(l, "NEEDRESTART-SVC:"):
				svcs = append(svcs, strings.TrimSpace(strings.TrimPrefix(l, "NEEDRESTART-SVC:")))
			case strings.HasPrefix(l, "NEEDRESTART-KSTA:") && strings.TrimSpace(strings.TrimPrefix(l, "NEEDRESTART-KSTA:")) != "1":
				rep.RebootRequired = true
			}
		}
		sort.Strings(svcs)
		for _, s := range svcs {
			keep := !plan.RestartServices
			for _, k := range keepRunning {
				keep = keep || strings.HasPrefix(s, k)
			}
			if keep {
				rep.ServicesPending = append(rep.ServicesPending, s)
				continue
			}
			if _, err := pt.run("", "systemctl", "restart", s); err != nil {
				rep.ServicesPending = append(rep.ServicesPending, s)
				continue
			}
			rep.ServicesRestarted = append(rep.ServicesRestarted, s)
		}
	} else {
		rep.Checks = append(rep.Checks, "needrestart is not installed, so services using replaced files were not found")
	}
	return finish("succeeded", "")
}

// firmware applies the firmware updates fwupd offers, from the vendors'
// shared public service (or the content repository's mirror of it, set in
// fwupd's own configuration). A firmware failure is reported but does not
// fail the run: the software updates have already been applied. Updates
// that take effect at the next start (UEFI capsules, the Secure Boot
// revocation list) leave a restart pending, which the restart policy pays.
func (pt *patcher) firmware(rep *PatchReport) {
	if _, err := os.Stat("/usr/bin/fwupdmgr"); err != nil {
		rep.Checks = append(rep.Checks, "firmware: fwupd is not installed")
		return
	}
	before := map[string]FirmwareDevice{}
	if out, err := pt.run("", "fwupdmgr", "get-devices", "--json"); err == nil {
		for _, d := range parseFirmwareDevices(out) {
			before[d.ID] = d
		}
	}
	if _, err := pt.run("", "fwupdmgr", "refresh", "--force"); err != nil {
		rep.Checks = append(rep.Checks, "firmware: the metadata could not be refreshed: "+firstLine(err.Error()))
		return
	}
	// Exit status 2 means there was nothing to do.
	if _, err := pt.run("", "fwupdmgr", "update", "--assume-yes", "--no-reboot-check"); err != nil && !strings.Contains(err.Error(), "exit status 2") {
		rep.Checks = append(rep.Checks, "firmware: the update failed: "+firstLine(err.Error()))
	}
	out, err := pt.run("", "fwupdmgr", "get-devices", "--json")
	if err != nil {
		return
	}
	for _, d := range parseFirmwareDevices(out) {
		if b, ok := before[d.ID]; ok && b.Version != d.Version {
			rep.Firmware = append(rep.Firmware, PackageChange{Name: d.Name, From: b.Version, To: d.Version, Security: true})
		}
		if d.NeedsReboot {
			rep.RebootRequired = true
			if f, err := os.OpenFile("/run/reboot-required", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644); err == nil {
				_, _ = f.WriteString("*** System restart required ***\n")
				f.Close()
			}
		}
	}
	if len(rep.Firmware) == 0 {
		rep.Checks = append(rep.Checks, "firmware: up to date")
	}
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

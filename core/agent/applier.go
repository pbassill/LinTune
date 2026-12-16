// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// SupportedKinds lists the resource kinds this agent can apply.
var SupportedKinds = map[string]bool{
	resources.KindGroup: true, resources.KindAccount: true, resources.KindSudoRole: true,
	resources.KindRootPolicy: true, resources.KindSSHPolicy: true,
	resources.KindLoginPolicy: true, resources.KindBreakglass: true, resources.KindPatchPolicy: true,
	resources.KindOSSettings: true, resources.KindDiskEncryption: true, resources.KindAppConfig: true,
	resources.KindPrinters: true, resources.KindSessionRecording: true, resources.KindSessionPolicy: true,
}

type applierState struct {
	AppliedGeneration uint64    `json:"applied_generation"`
	AppliedAt         time.Time `json:"applied_at"`
}

// applierStatus is what the applier publishes for the fetcher and for
// "lintune status": its state, and the last manifest it refused to trust.
type applierStatus struct {
	applierState
	LastRejection   string    `json:"last_rejection,omitempty"`
	LastRejectionAt time.Time `json:"last_rejection_at,omitempty"`
}

// Applier is the privileged half of the agent. It has no network connection
// to the server; it reads the spool written by the fetcher, verifies every
// manifest itself against the roots pinned at enrolment, and only then acts.
type Applier struct {
	p     Paths
	cfg   AgentConfig
	trust protocol.TrustStore
	state applierState
	// leasesAt is when account leases were last renewed.
	leasesAt time.Time
	now      func() time.Time
	runner   Runner
	// softwareRun runs package managers, which take longer than other tools.
	softwareRun Runner
	// rebootCheck replaces the check for a pending restart, in tests.
	rebootCheck func() bool
	// restartPublished is the restart state last published.
	restartPublished string
	// settingsTestRun runs the settings providers' commands under a test root.
	settingsTestRun bool
}

// NewApplier loads the root-owned configuration and trust store.
func NewApplier(p Paths) (*Applier, error) {
	a := &Applier{p: p, now: func() time.Time { return time.Now().UTC() }, runner: execRunner, softwareRun: softwareRunner}
	if err := readJSON(p.AgentConfig(), &a.cfg); err != nil {
		return nil, fmt.Errorf("agent is not enrolled: %w", err)
	}
	if err := readJSON(p.TrustFile(), &a.trust); err != nil {
		return nil, err
	}
	_ = readJSON(p.ApplierState(), &a.state)
	return a, nil
}

// Step examines the spool once. It returns the result written, if any.
//
// Only one applier acts at a time on a system: the service and a run by hand
// (lintune-agent applier-once) take the same lock, and each reads the last
// generation applied afresh once it holds it, so that two never apply the
// same manifest at once or apply one twice.
func (a *Applier) Step() (*Result, error) {
	if err := os.MkdirAll(a.p.ApplierDir(), 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(a.p.ApplierDir(), "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return nil, fmt.Errorf("cannot take the applier lock: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) //nolint:errcheck
	a.state = applierState{}
	_ = readJSON(a.p.ApplierState(), &a.state)

	a.refreshPrivilegedFacts()
	a.supportTick()
	var sm protocol.SignedManifest
	if err := readJSON(a.p.SpoolManifest(), &sm); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	m, err := a.trust.VerifyManifest(&sm, protocol.ManifestCheck{
		Tenant: a.cfg.Tenant, SystemID: a.cfg.SystemID, LastGeneration: a.state.AppliedGeneration, Now: a.now(),
	})
	if err != nil {
		// A manifest that is merely not newer than the one applied is the
		// normal state between changes. One that fails verification in any
		// other way has been altered, misdirected or replayed from elsewhere:
		// nothing is applied, and the rejection is logged and published.
		current, integrity := a.trust.VerifyManifest(&sm, protocol.ManifestCheck{
			Tenant: a.cfg.Tenant, SystemID: a.cfg.SystemID, LastGeneration: 0, Now: a.now(),
		})
		if integrity != nil {
			log.Printf("refused a spooled manifest: %v", integrity)
			_ = a.writeShared(a.p.ApplierStatus(), applierStatus{applierState: a.state, LastRejection: integrity.Error(), LastRejectionAt: a.now()})
		} else if current.Generation == a.state.AppliedGeneration && !current.Observing() {
			// The manifest in force: keep its account leases moving on as
			// the system keeps checking in, and patch when patching is due.
			a.renewLeases(current.Resources)
			a.settingsTick(0, nil, false)
			a.disksTick(current.Resources, false)
			a.appConfigTick(0, nil, false)
			a.printersTick(0, nil, false)
			a.recordingTick(current.Resources, false)
			a.patchTick(current.Resources)
		}
		return nil, nil
	}
	res := &Result{Generation: m.Generation, At: a.now(), Resources: []ResourceResult{}}
	switch {
	case m.Observing():
		// Observe mode: nothing is changed. Each resource is reported as
		// observed; comparing it with the system's state arrives with the
		// resource kinds themselves.
		for _, r := range m.Resources {
			res.Resources = append(res.Resources, ResourceResult{Kind: r.Kind, ID: r.ID, Outcome: "observed"})
		}
		res.Status = "observed"
		res.Detail = "observe mode: nothing was changed"
	default:
		for _, r := range m.Resources {
			if !SupportedKinds[r.Kind] {
				res.Resources = append(res.Resources, ResourceResult{Kind: r.Kind, ID: r.ID, Outcome: "unsupported"})
			}
		}
		// The agent checks every resource against the same rules as the
		// signing service before it acts on any of them.
		for _, r := range m.Resources {
			if _, err := resources.Validate(r.Kind, r.ID, r.Spec); err != nil && SupportedKinds[r.Kind] {
				res.Resources = append(res.Resources, ResourceResult{Kind: r.Kind, ID: r.ID, Outcome: "invalid", Detail: err.Error()})
			}
		}
		if len(res.Resources) > 0 {
			res.Status = "refused"
			res.Detail = "the manifest contains resources this agent does not support or will not accept; nothing was applied"
		} else {
			res.Resources = a.apply(m.Generation, m.Resources)
			res.Status = "applied"
			for _, rr := range res.Resources {
				if rr.Outcome == "failed" {
					res.Status = "failed"
					res.Detail = "some resources could not be applied; the rest were"
				}
			}
		}
	}
	if res.Status != "refused" {
		a.state = applierState{AppliedGeneration: m.Generation, AppliedAt: res.At}
		if err := writeJSONAtomic(a.p.ApplierState(), a.state, 0o600); err != nil {
			return nil, err
		}
	}
	name := filepath.Join(a.p.ResultsDir(), fmt.Sprintf("result-%020d.json", m.Generation))
	if err := a.writeShared(name, res); err != nil {
		return nil, err
	}
	_ = a.writeShared(a.p.ApplierStatus(), applierStatus{applierState: a.state})
	if res.Status != "refused" && !m.Observing() {
		a.patchTick(m.Resources)
	}
	return res, nil
}

// Run polls the spool until the context ends.
func (a *Applier) Run(ctx context.Context) {
	for {
		if res, err := a.Step(); err != nil {
			log.Printf("applier: %v", err)
		} else if res != nil {
			log.Printf("applier: generation %d %s", res.Generation, res.Status)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// lastCheckin is when the fetcher last reached the server, from its status.
func (a *Applier) lastCheckin() time.Time {
	var st struct {
		LastHeartbeat time.Time `json:"last_heartbeat"`
	}
	_ = readJSON(a.p.FetcherStatus(), &st)
	if st.LastHeartbeat.After(a.now()) {
		return a.now() // a clock ahead of ours gains nothing
	}
	return st.LastHeartbeat
}

// renewLeases renews account leases from the manifest in force, at most
// once a minute.
func (a *Applier) renewLeases(list []protocol.Resource) {
	if a.now().Sub(a.leasesAt) < time.Minute {
		return
	}
	a.leasesAt = a.now()
	accounts := map[string]resources.Account{}
	for _, r := range list {
		if spec, err := resources.Validate(r.Kind, r.ID, r.Spec); err == nil {
			if acc, ok := spec.(resources.Account); ok && acc.LeaseDays > 0 {
				accounts[r.ID] = acc
			}
		}
	}
	if len(accounts) == 0 {
		return
	}
	id := &identity{root: a.p.Root, runner: a.runner, now: a.now, anchor: a.lastCheckin()}
	if renewed := id.renewLeases(accounts); len(renewed) > 0 {
		log.Printf("applier: renewed the leases of %s", strings.Join(renewed, ", "))
	}
}

// writeShared writes a file into the results directory that the unprivileged
// fetcher must be able to read: owned by root, readable by the directory's
// group (the lintune account's group), and by no one else.
func (a *Applier) writeShared(path string, v any) error {
	if err := writeJSONAtomic(path, v, 0o640); err != nil {
		return err
	}
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		return os.Chown(path, 0, int(st.Gid))
	}
	return nil
}

// apply reconciles the system to the manifest's resources in dependency
// order and reports each one. Accounts that LinTune manages but the manifest
// no longer lists are disabled.
func (a *Applier) apply(gen uint64, list []protocol.Resource) []ResourceResult {
	id := &identity{root: a.p.Root, runner: a.runner, now: a.now, anchor: a.lastCheckin()}
	login := false
	sorted := append([]protocol.Resource(nil), list...)
	sort.SliceStable(sorted, func(i, j int) bool { return resources.Order[sorted[i].Kind] < resources.Order[sorted[j].Kind] })
	out := []ResourceResult{}
	listed := map[string]bool{}
	var admins []string
	roles := map[string]resources.SudoRole{}
	report := func(r protocol.Resource, changed bool, detail string, err error) {
		rr := ResourceResult{Kind: r.Kind, ID: r.ID, Outcome: "unchanged", Detail: detail}
		if err != nil {
			rr.Outcome, rr.Detail = "failed", err.Error()
		} else if changed {
			rr.Outcome = "changed"
		}
		out = append(out, rr)
	}
	var softwareList []protocol.Resource
	for _, r := range sorted {
		if SoftwareKinds[r.Kind] {
			softwareList = append(softwareList, r)
			continue
		}
		spec, _ := resources.Validate(r.Kind, r.ID, r.Spec)
		switch v := spec.(type) {
		case resources.Group:
			changed, err := id.applyGroup(r.ID, v)
			report(r, changed, "", err)
		case resources.Account:
			listed[r.ID] = true
			if v.Admin() && v.State == "active" {
				admins = append(admins, r.ID)
			}
			changed, detail, err := id.applyAccount(r.ID, v)
			report(r, changed, detail, err)
		case resources.SudoRole:
			roles[r.ID] = v
		case resources.RootPolicy:
			changed, detail, err := id.applyRootPolicy(v)
			report(r, changed, detail, err)
		case resources.SSHPolicy:
			changed, detail, err := id.applySSHPolicy(v, admins)
			report(r, changed, detail, err)
		case resources.LoginPolicy:
			login = true
			changed, detail, err := id.applyLoginPolicy(v)
			report(r, changed, detail, err)
		case resources.PatchPolicy:
			report(r, false, fmt.Sprintf("snapshot %s, window %s for %d hours", v.Snapshot, v.Window.Start, v.Window.Hours), nil)
		case resources.Breakglass:
			changed, detail, deposit, err := id.applyBreakglass(v, a.p.BreakglassState())
			if err == nil && deposit != nil {
				// The fetcher deposits it; the plain password is already gone.
				err = a.writeShared(a.p.EscrowDeposit(), deposit)
			}
			report(r, changed, detail, err)
		}
	}
	if !login && id.removeLoginPolicy() {
		out = append(out, ResourceResult{Kind: resources.KindLoginPolicy, ID: "pam", Outcome: "changed", Detail: "withdrawn"})
	}
	changed, err := id.applySudoRoles(roles)
	names := make([]string, 0, len(roles))
	for n := range roles {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		report(protocol.Resource{Kind: resources.KindSudoRole, ID: n}, changed, "", err)
	}
	if disabled := id.disableUnlisted(listed); len(disabled) > 0 {
		out = append(out, ResourceResult{Kind: resources.KindAccount, ID: "(no longer granted)", Outcome: "changed",
			Detail: "disabled: " + strings.Join(disabled, ", ")})
	}
	// Operating system settings, then software, once the accounts and
	// privilege are in place.
	out = append(out, a.settingsTick(gen, list, true)...)
	out = append(out, a.disksTick(list, true)...)
	out = append(out, a.applySoftware(gen, softwareList)...)
	// Applications are configured once they are installed, and print queues
	// added once CUPS is.
	out = append(out, a.appConfigTick(gen, list, true)...)
	out = append(out, a.printersTick(gen, list, true)...)
	// Each person's session settings, once their account is in place.
	out = append(out, a.sessionTick(gen, list)...)
	// Recording last, once sudo's roles are in place.
	return append(out, a.recordingTick(list, true)...)
}

// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/pbassill/lintune/core/protocol"
)

// SupportedKinds lists the resource kinds this agent can apply. Phase 1
// supports none: manifests carry identity and generation only, and resource
// kinds arrive with the phases that need them.
var SupportedKinds = map[string]bool{}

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
	now   func() time.Time
}

// NewApplier loads the root-owned configuration and trust store.
func NewApplier(p Paths) (*Applier, error) {
	a := &Applier{p: p, now: func() time.Time { return time.Now().UTC() }}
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
func (a *Applier) Step() (*Result, error) {
	a.refreshPrivilegedFacts()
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
		if _, integrity := a.trust.VerifyManifest(&sm, protocol.ManifestCheck{
			Tenant: a.cfg.Tenant, SystemID: a.cfg.SystemID, LastGeneration: 0, Now: a.now(),
		}); integrity != nil {
			log.Printf("refused a spooled manifest: %v", integrity)
			_ = a.writeShared(a.p.ApplierStatus(), applierStatus{applierState: a.state, LastRejection: integrity.Error(), LastRejectionAt: a.now()})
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
		if len(res.Resources) > 0 {
			res.Status = "refused"
			res.Detail = "the manifest contains resource kinds this agent does not support; nothing was applied"
		} else {
			res.Status = "applied"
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

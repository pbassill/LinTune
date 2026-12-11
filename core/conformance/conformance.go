// SPDX-License-Identifier: Apache-2.0

// Package conformance holds the LinTune protocol conformance vectors and a
// runner for them. Any implementation of a LinTune agent, verifier or tool
// should accept exactly the vectors marked "accept" and reject every vector
// marked "reject". The vectors are in vectors.json, generated deterministically
// (Ed25519 signatures are deterministic) by the test in this package with
// -update; their meaning is described in docs/conformance.md.
package conformance

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pbassill/lintune/core/protocol"
)

// Suite is the content of vectors.json.
type Suite struct {
	Description string          `json:"description"`
	Roots       []protocol.Root `json:"roots"`
	Vectors     []Vector        `json:"vectors"`
}

// Vector is one test case.
type Vector struct {
	Name string `json:"name"`
	// Kind is "manifest", "keycert" or "trust".
	Kind string `json:"kind"`
	// Now is the verifier's clock for this case.
	Now time.Time `json:"now"`
	// For manifests: the agent's tenant, system and last applied generation.
	Tenant         string `json:"tenant,omitempty"`
	SystemID       string `json:"system_id,omitempty"`
	LastGeneration uint64 `json:"last_generation,omitempty"`
	// For key certificates: the purpose required.
	Purpose string `json:"purpose,omitempty"`
	// Input is a signed manifest for "manifest", an envelope otherwise.
	Input json.RawMessage `json:"input"`
	// Expect is "accept" or "reject".
	Expect string `json:"expect"`
	Why    string `json:"why"`
}

// Run verifies one vector with the reference implementation and returns nil
// if the outcome is the one expected.
func Run(s *Suite, v Vector) error {
	store := &protocol.TrustStore{Roots: s.Roots}
	var err error
	switch v.Kind {
	case "manifest":
		var sm protocol.SignedManifest
		if err = json.Unmarshal(v.Input, &sm); err == nil {
			_, err = store.VerifyManifest(&sm, protocol.ManifestCheck{Tenant: v.Tenant, SystemID: v.SystemID, LastGeneration: v.LastGeneration, Now: v.Now})
		}
	case "keycert":
		var env protocol.Envelope
		if err = json.Unmarshal(v.Input, &env); err == nil {
			_, _, err = store.VerifyKeyCert(&env, v.Purpose, v.Tenant, v.Now)
		}
	case "trust":
		var env protocol.Envelope
		if err = json.Unmarshal(v.Input, &env); err == nil {
			_, err = store.VerifyTrustStatement(&env, v.Now)
		}
	default:
		return fmt.Errorf("%s: unknown kind %q", v.Name, v.Kind)
	}
	switch v.Expect {
	case "accept":
		if err != nil {
			return fmt.Errorf("%s: expected accept, got %v", v.Name, err)
		}
	case "reject":
		if err == nil {
			return fmt.Errorf("%s: expected reject, but it was accepted", v.Name)
		}
	default:
		return errors.New(v.Name + ": expect must be accept or reject")
	}
	return nil
}

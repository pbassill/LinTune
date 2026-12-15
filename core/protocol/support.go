// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// TypeSupportGrant is the type of a signed support grant.
const TypeSupportGrant = "lintune.support.v1"

// MaxSupportSession bounds how long a support session may last;
// MaxDesktopSession, one at a person's screen.
const (
	MaxSupportSession = 8 * time.Hour
	MaxDesktopSession = 2 * time.Hour
)

// SupportGrant authorises one remote support session on one system. The
// signing service signs it with the tenant's online key, as it signs
// manifests. The agent opens its side of the tunnel only for a grant it has
// verified, and the support relay joins two connections only for a grant it
// has verified, each presenting the token whose SHA-256 the grant names: the
// agent the one the server gave it, the administrator the one shown to them
// once. The relay holds only the roots, so it cannot make a grant of its own.
type SupportGrant struct {
	Type      string `json:"type"`
	Tenant    string `json:"tenant"`
	SystemID  string `json:"system_id"`
	SessionID string `json:"session_id"`
	// Kind is ssh, where the tunnel reaches the system's own SSH server, or
	// desktop, where it reaches the person's own screen, shared through
	// GNOME Remote Desktop only once they agree in the desktop companion.
	Kind string `json:"kind"`
	// User is the account whose desktop a desktop session is for.
	User string `json:"user,omitempty"`
	// Admin is the console administrator who opened the session, Person
	// whom it is for, if anyone, and Reason why: for the record.
	Admin           string    `json:"admin"`
	Person          string    `json:"person,omitempty"`
	Reason          string    `json:"reason"`
	Relay           string    `json:"relay"`
	AgentTokenHash  string    `json:"agent_token_sha256"`
	ClientTokenHash string    `json:"client_token_sha256"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
}

// SignedSupportGrant is a grant with the key certificate of its signer.
type SignedSupportGrant struct {
	KeyCert *Envelope `json:"keycert"`
	Grant   *Envelope `json:"grant"`
}

var (
	hexHashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	relayRE   = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$`)
	textRE    = regexp.MustCompile(`^[^\x00-\x1f\x7f]{0,500}$`)
	adminRE   = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	accountRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// Validate checks a grant's structure.
func (g *SupportGrant) Validate() error {
	switch {
	case g.Type != TypeSupportGrant:
		return fmt.Errorf("support grant: type %q", g.Type)
	case !ValidTenant(g.Tenant) || !ValidSystemID(g.SystemID) || !ValidSystemID(g.SessionID):
		return errors.New("support grant: invalid tenant, system or session")
	case g.Kind != "ssh" && g.Kind != "desktop":
		return fmt.Errorf("support grant: unknown kind %q", g.Kind)
	case g.Kind == "desktop" && !accountRE.MatchString(g.User):
		return errors.New("support grant: a desktop session names the account whose screen it is")
	case g.Kind == "desktop" && g.NotAfter.Sub(g.NotBefore) > MaxDesktopSession:
		return errors.New("support grant: a desktop session lasts at most two hours")
	case !adminRE.MatchString(g.Admin) || !textRE.MatchString(g.Person) || !textRE.MatchString(g.Reason) || len(g.Reason) < 3:
		return errors.New("support grant: the administrator, person and reason must be single lines")
	case !relayRE.MatchString(g.Relay):
		return errors.New("support grant: the relay is a host name and port")
	case !hexHashRE.MatchString(g.AgentTokenHash) || !hexHashRE.MatchString(g.ClientTokenHash) || g.AgentTokenHash == g.ClientTokenHash:
		return errors.New("support grant: two different token hashes are needed")
	case g.NotBefore.IsZero() || !g.NotAfter.After(g.NotBefore):
		return errors.New("support grant: times")
	case g.NotAfter.Sub(g.NotBefore) > MaxSupportSession:
		return errors.New("support grant: longer than eight hours")
	}
	return nil
}

// VerifySupportGrant verifies a signed grant: the key certificate against
// the pinned roots for the grant's tenant, the signature, the structure, and
// that it is current. When tenant and system are given, the grant must be
// for them.
func (t *TrustStore) VerifySupportGrant(sg *SignedSupportGrant, tenant, system string, now time.Time) (*SupportGrant, error) {
	if sg == nil || sg.KeyCert == nil || sg.Grant == nil {
		return nil, errors.New("support grant: incomplete")
	}
	// The tenant is read before the signature is checked only to choose the
	// key certificate; nothing is trusted until both verify.
	var peek struct {
		Tenant string `json:"tenant"`
	}
	raw, err := decodePayload(sg.Grant)
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(raw, &peek) != nil || (tenant != "" && peek.Tenant != tenant) {
		return nil, errors.New("support grant: for another tenant")
	}
	_, pub, err := t.VerifyKeyCert(sg.KeyCert, "policy", peek.Tenant, now)
	if err != nil {
		return nil, err
	}
	payload, err := sg.Grant.Verify(TypeSupportGrant, pub)
	if err != nil {
		return nil, err
	}
	var g SupportGrant
	if err := json.Unmarshal(payload, &g); err != nil {
		return nil, fmt.Errorf("support grant: %w", err)
	}
	if err := g.Validate(); err != nil {
		return nil, err
	}
	if g.Tenant != peek.Tenant || (system != "" && g.SystemID != system) {
		return nil, errors.New("support grant: for another system")
	}
	if now.Before(g.NotBefore.Add(-2*time.Minute)) || !now.Before(g.NotAfter) {
		return nil, errors.New("support grant: not valid at this time")
	}
	return &g, nil
}

// decodePayload returns an envelope's payload without verifying anything.
func decodePayload(e *Envelope) ([]byte, error) {
	if len(e.Payload) > 1<<16 {
		return nil, errors.New("protocol: payload too large")
	}
	return base64.StdEncoding.DecodeString(e.Payload)
}

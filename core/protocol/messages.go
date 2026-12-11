// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Root is a root of trust as an agent holds it.
type Root struct {
	Role        string `json:"role"` // "active" or "successor"
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

// KeyCert is a statement, signed by a root, that an online key may sign
// messages of a given purpose for a tenant for a limited period.
type KeyCert struct {
	Type      string    `json:"type"`
	Serial    string    `json:"serial"`
	Purpose   string    `json:"purpose"` // "policy"
	Tenant    string    `json:"tenant"`
	KeyID     string    `json:"key_id"`
	PublicKey string    `json:"public_key"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

// TrustStatement is signed by a root and tells an agent which certificate
// authority issues the LinTune server's TLS certificates, so that an agent can
// authenticate the server before it presents its enrolment token.
type TrustStatement struct {
	Type        string   `json:"type"`
	Serial      string   `json:"serial"`
	CASHA256    []string `json:"ca_sha256"`    // SHA-256 of each trusted CA certificate (DER)
	ServerNames []string `json:"server_names"` // DNS names the server answers to
	// RootFingerprints lists every root an agent should pin, including the
	// successor. An agent pins a root only if a statement signed by the root
	// named in its enrolment token lists it.
	RootFingerprints []string  `json:"root_fingerprints"`
	NotBefore        time.Time `json:"not_before"`
	NotAfter         time.Time `json:"not_after"`
}

// Resource is one declared resource in a manifest. The agent understands a
// fixed set of kinds; it refuses a manifest containing a kind it does not
// declare support for.
type Resource struct {
	Kind string          `json:"kind"`
	ID   string          `json:"id"`
	Spec json.RawMessage `json:"spec,omitempty"`
}

// Manifest is the complete intended state for one system.
type Manifest struct {
	Type       string    `json:"type"`
	Tenant     string    `json:"tenant"`
	SystemID   string    `json:"system_id"`
	Generation uint64    `json:"generation"`
	IssuedAt   time.Time `json:"issued_at"`
	NotAfter   time.Time `json:"not_after"`
	// Mode is "enforce" (the default when empty) or "observe". In observe
	// mode an agent reports how its system differs from the manifest but
	// changes nothing; it is how existing systems are adopted.
	Mode      string     `json:"mode,omitempty"`
	Resources []Resource `json:"resources"`
}

// Manifest modes.
const (
	ModeEnforce = "enforce"
	ModeObserve = "observe"
)

// Observing reports whether the manifest forbids the agent to change anything.
func (m *Manifest) Observing() bool { return m.Mode == ModeObserve }

// SignedManifest is what the server delivers to an agent: the manifest
// envelope together with the key certificate that authorises its signer.
type SignedManifest struct {
	KeyCert  *Envelope `json:"keycert"`
	Manifest *Envelope `json:"manifest"`
}

var (
	idPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	tenantPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// ValidSystemID reports whether s is a well-formed system identifier.
func ValidSystemID(s string) bool { return idPattern.MatchString(s) }

// ValidTenant reports whether s is a well-formed tenant slug.
func ValidTenant(s string) bool { return tenantPattern.MatchString(s) }

// MaxManifestLifetime bounds how long a manifest may be applied for after it
// is issued. Disconnected sites may be given longer by policy in a later phase.
const MaxManifestLifetime = 30 * 24 * time.Hour

// Validate checks a manifest's structure without verifying any signature.
func (m *Manifest) Validate() error {
	switch {
	case m.Type != TypeManifest:
		return fmt.Errorf("manifest: type %q", m.Type)
	case !ValidTenant(m.Tenant):
		return errors.New("manifest: invalid tenant")
	case !ValidSystemID(m.SystemID):
		return errors.New("manifest: invalid system id")
	case m.Generation == 0:
		return errors.New("manifest: generation must be positive")
	case m.IssuedAt.IsZero() || m.NotAfter.IsZero():
		return errors.New("manifest: missing times")
	case !m.NotAfter.After(m.IssuedAt):
		return errors.New("manifest: not_after precedes issued_at")
	case m.NotAfter.Sub(m.IssuedAt) > MaxManifestLifetime:
		return errors.New("manifest: lifetime too long")
	case m.Mode != "" && m.Mode != ModeEnforce && m.Mode != ModeObserve:
		return fmt.Errorf("manifest: unknown mode %q", m.Mode)
	}
	seen := map[string]bool{}
	for _, r := range m.Resources {
		if r.Kind == "" || r.ID == "" {
			return errors.New("manifest: resource without kind or id")
		}
		k := r.Kind + "/" + r.ID
		if seen[k] {
			return fmt.Errorf("manifest: duplicate resource %s", k)
		}
		seen[k] = true
	}
	return nil
}

// TrustStore is the set of roots an agent pinned at enrolment.
type TrustStore struct {
	Roots []Root `json:"roots"`
}

// rootKeys returns the usable root public keys.
func (t *TrustStore) rootKeys() ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, r := range t.Roots {
		pub, err := DecodePublicKey(r.PublicKey)
		if err != nil {
			return nil, err
		}
		if Fingerprint(pub) != r.Fingerprint {
			return nil, errors.New("trust: root fingerprint does not match its key")
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, errors.New("trust: no roots")
	}
	return keys, nil
}

// verifyByRoot verifies an envelope signed by any pinned root.
func (t *TrustStore) verifyByRoot(env *Envelope, msgType string) ([]byte, error) {
	keys, err := t.rootKeys()
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if env.KeyID == KeyID(k) {
			return env.Verify(msgType, k)
		}
	}
	return nil, errors.New("trust: envelope not signed by a pinned root")
}

// VerifyKeyCert verifies a key certificate against the pinned roots and
// checks that it is current, for the given purpose and tenant.
func (t *TrustStore) VerifyKeyCert(env *Envelope, purpose, tenant string, now time.Time) (*KeyCert, ed25519.PublicKey, error) {
	payload, err := t.verifyByRoot(env, TypeKeyCert)
	if err != nil {
		return nil, nil, err
	}
	var kc KeyCert
	if err := json.Unmarshal(payload, &kc); err != nil {
		return nil, nil, fmt.Errorf("keycert: %w", err)
	}
	if kc.Type != TypeKeyCert || kc.Purpose != purpose || kc.Tenant != tenant {
		return nil, nil, errors.New("keycert: wrong type, purpose or tenant")
	}
	if now.Before(kc.NotBefore) || !now.Before(kc.NotAfter) {
		return nil, nil, errors.New("keycert: not valid at this time")
	}
	pub, err := DecodePublicKey(kc.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	if KeyID(pub) != kc.KeyID {
		return nil, nil, errors.New("keycert: key id does not match key")
	}
	return &kc, pub, nil
}

// VerifyTrustStatement verifies a trust statement against the pinned roots.
func (t *TrustStore) VerifyTrustStatement(env *Envelope, now time.Time) (*TrustStatement, error) {
	payload, err := t.verifyByRoot(env, TypeTrust)
	if err != nil {
		return nil, err
	}
	var ts TrustStatement
	if err := json.Unmarshal(payload, &ts); err != nil {
		return nil, fmt.Errorf("trust statement: %w", err)
	}
	if ts.Type != TypeTrust {
		return nil, errors.New("trust statement: wrong type")
	}
	if now.Before(ts.NotBefore) || !now.Before(ts.NotAfter) {
		return nil, errors.New("trust statement: not valid at this time")
	}
	if len(ts.CASHA256) == 0 {
		return nil, errors.New("trust statement: no certificate authorities")
	}
	return &ts, nil
}

// ManifestCheck carries what an agent knows when it verifies a manifest.
type ManifestCheck struct {
	Tenant         string
	SystemID       string
	LastGeneration uint64 // the highest generation already accepted
	Now            time.Time
}

// VerifyManifest verifies a signed manifest completely: the key certificate
// against the pinned roots, the manifest signature against the certified key,
// the manifest's structure, that it is addressed to this system, that it has
// not expired, and that its generation is newer than any already accepted.
func (t *TrustStore) VerifyManifest(sm *SignedManifest, chk ManifestCheck) (*Manifest, error) {
	if sm == nil || sm.KeyCert == nil || sm.Manifest == nil {
		return nil, errors.New("manifest: incomplete")
	}
	_, pub, err := t.VerifyKeyCert(sm.KeyCert, "policy", chk.Tenant, chk.Now)
	if err != nil {
		return nil, err
	}
	payload, err := sm.Manifest.Verify(TypeManifest, pub)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if m.Tenant != chk.Tenant || m.SystemID != chk.SystemID {
		return nil, errors.New("manifest: addressed to another system")
	}
	if !chk.Now.Before(m.NotAfter) {
		return nil, errors.New("manifest: expired")
	}
	if m.Generation <= chk.LastGeneration {
		return nil, fmt.Errorf("manifest: generation %d is not newer than %d", m.Generation, chk.LastGeneration)
	}
	return &m, nil
}

// CertSHA256 returns the SHA-256 of DER bytes in lower-case hexadecimal.
func CertSHA256(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

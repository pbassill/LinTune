// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

type fixture struct {
	root, successor, online ed25519.PrivateKey
	store                   *TrustStore
	keycert                 *Envelope
}

func newFixture(t *testing.T, now time.Time) *fixture {
	t.Helper()
	gen := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	f := &fixture{root: gen(), successor: gen(), online: gen()}
	rp := f.root.Public().(ed25519.PublicKey)
	sp := f.successor.Public().(ed25519.PublicKey)
	f.store = &TrustStore{Roots: []Root{
		{Role: "active", PublicKey: EncodePublicKey(rp), Fingerprint: Fingerprint(rp)},
		{Role: "successor", PublicKey: EncodePublicKey(sp), Fingerprint: Fingerprint(sp)},
	}}
	op := f.online.Public().(ed25519.PublicKey)
	kc := KeyCert{Type: TypeKeyCert, Serial: "1", Purpose: "policy", Tenant: "ukcd",
		KeyID: KeyID(op), PublicKey: EncodePublicKey(op),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour)}
	env, err := Sign(TypeKeyCert, kc, f.root)
	if err != nil {
		t.Fatal(err)
	}
	f.keycert = env
	return f
}

const sysID = "0190f1a2-3b4c-7d5e-8f60-718293a4b5c6"

func (f *fixture) manifest(t *testing.T, now time.Time, gen uint64, key ed25519.PrivateKey) *SignedManifest {
	t.Helper()
	m := Manifest{Type: TypeManifest, Tenant: "ukcd", SystemID: sysID, Generation: gen,
		IssuedAt: now, NotAfter: now.Add(7 * 24 * time.Hour), Resources: []Resource{}}
	env, err := Sign(TypeManifest, m, key)
	if err != nil {
		t.Fatal(err)
	}
	return &SignedManifest{KeyCert: f.keycert, Manifest: env}
}

func TestManifestVerifies(t *testing.T) {
	now := time.Now().UTC()
	f := newFixture(t, now)
	sm := f.manifest(t, now, 3, f.online)
	m, err := f.store.VerifyManifest(sm, ManifestCheck{Tenant: "ukcd", SystemID: sysID, LastGeneration: 2, Now: now})
	if err != nil {
		t.Fatalf("expected success: %v", err)
	}
	if m.Generation != 3 {
		t.Fatalf("generation %d", m.Generation)
	}
}

func TestManifestRejections(t *testing.T) {
	now := time.Now().UTC()
	f := newFixture(t, now)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)

	cases := map[string]func() (*SignedManifest, ManifestCheck){
		"replayed generation": func() (*SignedManifest, ManifestCheck) {
			return f.manifest(t, now, 2, f.online), ManifestCheck{"ukcd", sysID, 2, now}
		},
		"signed by an uncertified key": func() (*SignedManifest, ManifestCheck) {
			return f.manifest(t, now, 5, stranger), ManifestCheck{"ukcd", sysID, 0, now}
		},
		"signed directly by the root": func() (*SignedManifest, ManifestCheck) {
			return f.manifest(t, now, 5, f.root), ManifestCheck{"ukcd", sysID, 0, now}
		},
		"another system": func() (*SignedManifest, ManifestCheck) {
			return f.manifest(t, now, 5, f.online), ManifestCheck{"ukcd", "0190f1a2-3b4c-7d5e-8f60-000000000000", 0, now}
		},
		"another tenant": func() (*SignedManifest, ManifestCheck) {
			return f.manifest(t, now, 5, f.online), ManifestCheck{"other", sysID, 0, now}
		},
		"expired": func() (*SignedManifest, ManifestCheck) {
			return f.manifest(t, now, 5, f.online), ManifestCheck{"ukcd", sysID, 0, now.Add(8 * 24 * time.Hour)}
		},
		"tampered payload": func() (*SignedManifest, ManifestCheck) {
			sm := f.manifest(t, now, 5, f.online)
			raw, _ := base64.StdEncoding.DecodeString(sm.Manifest.Payload)
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			m["generation"] = 99
			raw, _ = json.Marshal(m)
			sm.Manifest.Payload = base64.StdEncoding.EncodeToString(raw)
			return sm, ManifestCheck{"ukcd", sysID, 0, now}
		},
		"type confusion": func() (*SignedManifest, ManifestCheck) {
			sm := f.manifest(t, now, 5, f.online)
			sm.Manifest.Type = TypeKeyCert
			return sm, ManifestCheck{"ukcd", sysID, 0, now}
		},
	}
	for name, mk := range cases {
		sm, chk := mk()
		if _, err := f.store.VerifyManifest(sm, chk); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestKeyCertExpiry(t *testing.T) {
	now := time.Now().UTC()
	f := newFixture(t, now)
	if _, _, err := f.store.VerifyKeyCert(f.keycert, "policy", "ukcd", now.Add(91*24*time.Hour)); err == nil {
		t.Fatal("expected expired key certificate to be rejected")
	}
}

func TestSuccessorRootIsAccepted(t *testing.T) {
	now := time.Now().UTC()
	f := newFixture(t, now)
	op := f.online.Public().(ed25519.PublicKey)
	kc := KeyCert{Type: TypeKeyCert, Serial: "2", Purpose: "policy", Tenant: "ukcd",
		KeyID: KeyID(op), PublicKey: EncodePublicKey(op), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	env, _ := Sign(TypeKeyCert, kc, f.successor)
	if _, _, err := f.store.VerifyKeyCert(env, "policy", "ukcd", now); err != nil {
		t.Fatalf("successor root should be trusted: %v", err)
	}
}

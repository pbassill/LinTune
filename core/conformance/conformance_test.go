// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/protocol"
)

var update = flag.Bool("update", false, "regenerate vectors.json")

// key derives a fixed Ed25519 key from a label, so that the vectors are the
// same every time they are generated. These keys are public test keys.
func key(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("LinTune conformance vectors v1: " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func generate(t *testing.T) *Suite {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	root, successor, online, stranger := key("active root"), key("successor root"), key("online key acme"), key("stranger")
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	s := &Suite{
		Description: "LinTune protocol conformance vectors, version 1. See docs/conformance.md. The keys are derived from public labels and must never be used for anything else.",
		Roots: []protocol.Root{
			{Role: "active", PublicKey: protocol.EncodePublicKey(pub(root)), Fingerprint: protocol.Fingerprint(pub(root))},
			{Role: "successor", PublicKey: protocol.EncodePublicKey(pub(successor)), Fingerprint: protocol.Fingerprint(pub(successor))},
		},
	}
	must := func(e *protocol.Envelope, err error) *protocol.Envelope {
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	raw := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	keycert := func(signer ed25519.PrivateKey, purpose, tenant string, nb, na time.Time) *protocol.Envelope {
		kc := protocol.KeyCert{Type: protocol.TypeKeyCert, Serial: "c0ffee", Purpose: purpose, Tenant: tenant,
			KeyID: protocol.KeyID(pub(online)), PublicKey: protocol.EncodePublicKey(pub(online)), NotBefore: nb, NotAfter: na}
		return must(protocol.Sign(protocol.TypeKeyCert, kc, signer))
	}
	goodKC := keycert(root, "policy", "acme", now.Add(-24*time.Hour), now.Add(90*24*time.Hour))
	const sys = "01940000-0000-7000-8000-000000000001"
	manifest := func(mod func(*protocol.Manifest)) protocol.Manifest {
		m := protocol.Manifest{Type: protocol.TypeManifest, Tenant: "acme", SystemID: sys, Generation: 5,
			IssuedAt: now.Add(-time.Hour), NotAfter: now.Add(13 * 24 * time.Hour), Resources: []protocol.Resource{}}
		if mod != nil {
			mod(&m)
		}
		return m
	}
	signed := func(m protocol.Manifest, signer ed25519.PrivateKey, kc *protocol.Envelope) json.RawMessage {
		return raw(protocol.SignedManifest{KeyCert: kc, Manifest: must(protocol.Sign(protocol.TypeManifest, m, signer))})
	}
	mv := func(name, expect, why string, input json.RawMessage, last uint64) Vector {
		return Vector{Name: name, Kind: "manifest", Now: now, Tenant: "acme", SystemID: sys, LastGeneration: last, Input: input, Expect: expect, Why: why}
	}
	good := signed(manifest(nil), online, goodKC)
	tampered := func() json.RawMessage {
		var sm protocol.SignedManifest
		_ = json.Unmarshal(good, &sm)
		m := manifest(func(m *protocol.Manifest) { m.Generation = 6 })
		b, _ := json.Marshal(m)
		sm.Manifest.Payload = base64.StdEncoding.EncodeToString(b)
		return raw(sm)
	}()
	s.Vectors = []Vector{
		mv("manifest-valid", "accept", "a manifest signed by a certified online key, newer than the last applied", good, 4),
		mv("manifest-first", "accept", "the first manifest a system receives (last generation 0)", good, 0),
		mv("manifest-observe", "accept", "observe mode is a valid mode", signed(manifest(func(m *protocol.Manifest) { m.Mode = "observe" }), online, goodKC), 4),
		mv("manifest-enforce-explicit", "accept", "enforce mode may be stated explicitly", signed(manifest(func(m *protocol.Manifest) { m.Mode = "enforce" }), online, goodKC), 4),
		mv("manifest-with-resources", "accept", "resources are verified structurally; whether an agent supports their kinds is separate", signed(manifest(func(m *protocol.Manifest) {
			m.Resources = []protocol.Resource{{Kind: "package", ID: "htop", Spec: json.RawMessage(`{"state":"present"}`)}}
		}), online, goodKC), 4),
		mv("manifest-replay-same", "reject", "the generation is not newer than the last applied", good, 5),
		mv("manifest-replay-older", "reject", "an older generation is a replay", good, 9),
		mv("manifest-expired", "reject", "the manifest's not_after has passed", signed(manifest(func(m *protocol.Manifest) {
			m.IssuedAt = now.Add(-10 * 24 * time.Hour)
			m.NotAfter = now.Add(-time.Minute)
		}), online, goodKC), 4),
		mv("manifest-lifetime-too-long", "reject", "lifetime exceeds thirty days", signed(manifest(func(m *protocol.Manifest) { m.NotAfter = m.IssuedAt.Add(31 * 24 * time.Hour) }), online, goodKC), 4),
		mv("manifest-other-system", "reject", "addressed to another system", signed(manifest(func(m *protocol.Manifest) { m.SystemID = "01940000-0000-7000-8000-000000000002" }), online, goodKC), 4),
		mv("manifest-other-tenant", "reject", "the key certificate is for another tenant", signed(manifest(func(m *protocol.Manifest) { m.Tenant = "other" }), online,
			keycert(root, "policy", "other", now.Add(-time.Hour), now.Add(24*time.Hour))), 4),
		mv("manifest-signed-by-root", "reject", "roots certify keys; they never sign manifests", signed(manifest(nil), root, goodKC), 4),
		mv("manifest-uncertified-key", "reject", "signed by a key the key certificate does not name", signed(manifest(nil), stranger, goodKC), 4),
		mv("manifest-keycert-by-stranger", "reject", "the key certificate is not signed by a trusted root", signed(manifest(nil), online,
			keycert(stranger, "policy", "acme", now.Add(-time.Hour), now.Add(24*time.Hour))), 4),
		mv("manifest-keycert-expired", "reject", "the key certificate has expired", signed(manifest(nil), online,
			keycert(root, "policy", "acme", now.Add(-48*time.Hour), now.Add(-time.Hour))), 4),
		mv("manifest-keycert-wrong-purpose", "reject", "the key is certified for another purpose", signed(manifest(nil), online,
			keycert(root, "release", "acme", now.Add(-time.Hour), now.Add(24*time.Hour))), 4),
		mv("manifest-keycert-successor-root", "accept", "a key certified by the successor root is trusted", signed(manifest(nil), online,
			keycert(successor, "policy", "acme", now.Add(-time.Hour), now.Add(24*time.Hour))), 4),
		mv("manifest-tampered", "reject", "the payload was changed after signing", tampered, 4),
		mv("manifest-unknown-mode", "reject", "modes are enforce or observe", signed(manifest(func(m *protocol.Manifest) { m.Mode = "lenient" }), online, goodKC), 4),
		mv("manifest-duplicate-resource", "reject", "a resource kind and identifier may appear once", signed(manifest(func(m *protocol.Manifest) {
			m.Resources = []protocol.Resource{{Kind: "package", ID: "htop"}, {Kind: "package", ID: "htop"}}
		}), online, goodKC), 4),
		mv("manifest-type-confusion", "reject", "a key certificate envelope is not a manifest", raw(protocol.SignedManifest{KeyCert: goodKC, Manifest: goodKC}), 4),
		mv("manifest-generation-zero", "reject", "generations start at one", signed(manifest(func(m *protocol.Manifest) { m.Generation = 0 }), online, goodKC), 0),
	}
	kv := func(name, expect, why string, env *protocol.Envelope, purpose string) Vector {
		return Vector{Name: name, Kind: "keycert", Now: now, Tenant: "acme", Purpose: purpose, Input: raw(env), Expect: expect, Why: why}
	}
	s.Vectors = append(s.Vectors,
		kv("keycert-valid", "accept", "certified by the active root, in date, for this purpose and tenant", goodKC, "policy"),
		kv("keycert-not-yet-valid", "reject", "not_before is in the future", keycert(root, "policy", "acme", now.Add(time.Hour), now.Add(48*time.Hour)), "policy"),
		kv("keycert-wrong-purpose", "reject", "asked for another purpose", goodKC, "release"),
	)
	trust := func(signer ed25519.PrivateKey, nb, na time.Time) *protocol.Envelope {
		ts := protocol.TrustStatement{Type: protocol.TypeTrust, Serial: "7", CASHA256: []string{"b1f2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"},
			ServerNames: []string{"agent.example.org"}, RootFingerprints: []string{protocol.Fingerprint(pub(root)), protocol.Fingerprint(pub(successor))},
			NotBefore: nb, NotAfter: na}
		return must(protocol.Sign(protocol.TypeTrust, ts, signer))
	}
	tv := func(name, expect, why string, env *protocol.Envelope) Vector {
		return Vector{Name: name, Kind: "trust", Now: now, Input: raw(env), Expect: expect, Why: why}
	}
	s.Vectors = append(s.Vectors,
		tv("trust-valid", "accept", "signed by the active root and in date", trust(root, now.Add(-time.Hour), now.Add(365*24*time.Hour))),
		tv("trust-successor", "accept", "signed by the successor root", trust(successor, now.Add(-time.Hour), now.Add(24*time.Hour))),
		tv("trust-stranger", "reject", "signed by a key that is not a root", trust(stranger, now.Add(-time.Hour), now.Add(24*time.Hour))),
		tv("trust-expired", "reject", "not_after has passed", trust(root, now.Add(-48*time.Hour), now.Add(-time.Hour))),
		tv("trust-by-online-key", "reject", "an online key cannot sign a trust statement", trust(online, now.Add(-time.Hour), now.Add(24*time.Hour))),
	)
	return s
}

func TestVectors(t *testing.T) {
	if *update {
		b, err := json.MarshalIndent(generate(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("vectors.json", append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile("vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var s Suite
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Vectors) < 25 {
		t.Fatalf("only %d vectors", len(s.Vectors))
	}
	for _, v := range s.Vectors {
		if err := Run(&s, v); err != nil {
			t.Error(err)
		}
	}
}

// TestVectorsAreCurrent fails if vectors.json differs from what the
// generator produces, so that the published vectors never drift from the code.
func TestVectorsAreCurrent(t *testing.T) {
	want, err := json.MarshalIndent(generate(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(append(want, '\n')) {
		t.Fatal("vectors.json is out of date: run go test ./conformance -run TestVectors -update")
	}
}

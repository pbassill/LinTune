// SPDX-License-Identifier: AGPL-3.0-or-later

package signer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
)

const sysID = "0190f1a2-3b4c-7d5e-8f60-718293a4b5c6"

func setup(t *testing.T) (*Service, *protocol.TrustStore, string) {
	t.Helper()
	dir := t.TempDir()
	rootPub, root, _ := ed25519.GenerateKey(rand.Reader)
	roots := []protocol.Root{{Role: "active", PublicKey: protocol.EncodePublicKey(rootPub), Fingerprint: protocol.Fingerprint(rootPub)}}
	write := func(name string, v any) string {
		b, _ := json.Marshal(v)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	onlinePub, online, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	kcEnv, _ := protocol.Sign(protocol.TypeKeyCert, protocol.KeyCert{Type: protocol.TypeKeyCert, Serial: "1", Purpose: "policy",
		Tenant: "ukcd", KeyID: protocol.KeyID(onlinePub), PublicKey: protocol.EncodePublicKey(onlinePub),
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour)}, root)
	ca, caKey, _ := pki.NewCA("test", time.Hour)
	kp, _ := pki.KeyPEM(caKey)
	_ = os.WriteFile(filepath.Join(dir, "ca.pem"), pki.CertPEM(ca), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "ca.key"), kp, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "online.key"), pki.EncodeSeed(online), 0o600)
	cfg := Config{
		Roots: write("roots.json", roots), CACert: filepath.Join(dir, "ca.pem"), CAKey: filepath.Join(dir, "ca.key"),
		Log:     filepath.Join(dir, "signing.log"),
		Tenants: map[string]TenantConfig{"ukcd": {OnlineKey: filepath.Join(dir, "online.key"), KeyCert: write("kc.json", kcEnv)}},
	}
	svc, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc, &protocol.TrustStore{Roots: roots}, cfg.Log
}

func post(t *testing.T, h http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b)))
	return rec
}

func TestSignManifestAndVerify(t *testing.T) {
	svc, store, _ := setup(t)
	now := time.Now().UTC()
	m := protocol.Manifest{Type: protocol.TypeManifest, Tenant: "ukcd", SystemID: sysID, Generation: 1,
		IssuedAt: now, NotAfter: now.Add(7 * 24 * time.Hour), Resources: []protocol.Resource{}}
	rec := post(t, svc.Handler(), "/v1/manifest", ManifestRequest{Manifest: m})
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var sm protocol.SignedManifest
	_ = json.Unmarshal(rec.Body.Bytes(), &sm)
	if _, err := store.VerifyManifest(&sm, protocol.ManifestCheck{Tenant: "ukcd", SystemID: sysID, Now: now}); err != nil {
		t.Fatalf("agent would reject the signed manifest: %v", err)
	}
}

func TestRefusesResourcesWithoutApprovals(t *testing.T) {
	svc, _, _ := setup(t)
	now := time.Now().UTC()
	m := protocol.Manifest{Type: protocol.TypeManifest, Tenant: "ukcd", SystemID: sysID, Generation: 1,
		IssuedAt: now, NotAfter: now.Add(time.Hour), Resources: []protocol.Resource{{Kind: "file", ID: "x"}}}
	if rec := post(t, svc.Handler(), "/v1/manifest", ManifestRequest{Manifest: m}); rec.Code == 200 {
		t.Fatal("signer must refuse resources until approvals are verifiable")
	}
}

func TestIssueCertificate(t *testing.T) {
	svc, _, _ := setup(t)
	_, csr, _ := pki.NewClientRequest(sysID)
	rec := post(t, svc.Handler(), "/v1/certificate", CertificateRequest{Tenant: "ukcd", SystemID: sysID, CSRPEM: string(csr)})
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
}

func TestBrokenLogRefusesToStart(t *testing.T) {
	svc, _, logPath := setup(t)
	_, csr, _ := pki.NewClientRequest(sysID)
	post(t, svc.Handler(), "/v1/certificate", CertificateRequest{Tenant: "ukcd", SystemID: sysID, CSRPEM: string(csr)})
	post(t, svc.Handler(), "/v1/certificate", CertificateRequest{Tenant: "ukcd", SystemID: sysID, CSRPEM: string(csr)})
	b, _ := os.ReadFile(logPath)
	b = bytes.Replace(b, []byte(`"kind":"certificate"`), []byte(`"kind":"certificatX"`), 1)
	_ = os.WriteFile(logPath, b, 0o600)
	if _, err := openLog(logPath); err == nil {
		t.Fatal("a tampered signing log must stop the signer from starting")
	}
}

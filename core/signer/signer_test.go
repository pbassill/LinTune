// SPDX-License-Identifier: AGPL-3.0-or-later

package signer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/ssh"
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
	_, sshCA, _ := ed25519.GenerateKey(rand.Reader)
	_ = os.WriteFile(filepath.Join(dir, "ssh-ca.key"), pki.EncodeSeed(sshCA), 0o600)
	var escrow [32]byte
	_, _ = rand.Read(escrow[:])
	_ = os.WriteFile(filepath.Join(dir, "escrow.key"), pki.EncodeX25519(&escrow), 0o600)
	cfg := Config{
		Roots: write("roots.json", roots), CACert: filepath.Join(dir, "ca.pem"), CAKey: filepath.Join(dir, "ca.key"),
		Log: filepath.Join(dir, "signing.log"),
		Tenants: map[string]TenantConfig{"ukcd": {OnlineKey: filepath.Join(dir, "online.key"), KeyCert: write("kc.json", kcEnv), SSHUserCA: filepath.Join(dir, "ssh-ca.key"),
			EscrowKey: filepath.Join(dir, "escrow.key")}},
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

func TestResourcesAreChecked(t *testing.T) {
	svc, _, _ := setup(t)
	now := time.Now().UTC()
	sign := func(res ...protocol.Resource) int {
		m := protocol.Manifest{Type: protocol.TypeManifest, Tenant: "ukcd", SystemID: sysID, Generation: 1,
			IssuedAt: now, NotAfter: now.Add(time.Hour), Resources: res}
		return post(t, svc.Handler(), "/v1/manifest", ManifestRequest{Manifest: m}).Code
	}
	acct := func(id, spec string) protocol.Resource {
		return protocol.Resource{Kind: "account", ID: id, Spec: json.RawMessage(spec)}
	}
	good := acct("alice", `{"uid":20001,"full_name":"Alice","shell":"/bin/bash","home":"/home/alice","state":"active","groups":["staff"]}`)
	cred := "AAAAAAAAAAAAAAAAAAAAAAAA,BBBBBBBBBBBBBBBBBBBBBBBB,es256,+presence"
	if c := sign(good, protocol.Resource{Kind: "group", ID: "staff", Spec: json.RawMessage(`{"gid":20500}`)},
		protocol.Resource{Kind: "sudo_role", ID: "full", Spec: json.RawMessage(`{"group":"sysadmin","commands":["ALL"]}`)},
		protocol.Resource{Kind: "login_policy", ID: "pam", Spec: json.RawMessage(`{"credentials":{"alice":["` + cred + `"]},"bypass":[],"require":true}`)},
		protocol.Resource{Kind: "breakglass", ID: "breakglass", Spec: json.RawMessage(`{"escrow_key":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `","rotation":1}`)},
		acct("bob", `{"uid":20002,"full_name":"Bob","shell":"/bin/bash","home":"/home/bob","state":"active","groups":[],"lease_days":14}`)); c != 200 {
		t.Fatalf("valid identity resources refused: %d", c)
	}
	bad := map[string]protocol.Resource{
		"unknown kind":                 {Kind: "file", ID: "x"},
		"root's ID":                    acct("evil", `{"uid":0,"full_name":"","shell":"/bin/bash","home":"/home/evil","state":"active","groups":[]}`),
		"ID outside the range":         acct("evil", `{"uid":1000,"full_name":"","shell":"/bin/bash","home":"/home/evil","state":"active","groups":[]}`),
		"everyday in sysadmin":         acct("alice", `{"uid":20001,"full_name":"","shell":"/bin/bash","home":"/home/alice","state":"active","groups":["sysadmin"]}`),
		"sudo group directly":          acct("alice", `{"uid":20001,"full_name":"","shell":"/bin/bash","home":"/home/alice","state":"active","groups":["sudo"]}`),
		"home elsewhere":               acct("alice", `{"uid":20001,"full_name":"","shell":"/bin/bash","home":"/root","state":"active","groups":[]}`),
		"unknown field":                acct("alice", `{"uid":20001,"full_name":"","shell":"/bin/bash","home":"/home/alice","state":"active","groups":[],"uid_override":0}`),
		"sudo for another group":       {Kind: "sudo_role", ID: "x", Spec: json.RawMessage(`{"group":"staff","commands":["ALL"]}`)},
		"NOPASSWD":                     {Kind: "sudo_role", ID: "x", Spec: json.RawMessage(`{"group":"sysadmin","commands":["NOPASSWD: ALL"]}`)},
		"relative command":             {Kind: "sudo_role", ID: "x", Spec: json.RawMessage(`{"group":"sysadmin","commands":["systemctl restart x"]}`)},
		"everyday in docker":           {Kind: "root_policy", ID: "root", Spec: json.RawMessage(`{"allowed":{"docker":["alice"]}}`)},
		"a lease of years":             acct("bob", `{"uid":20002,"full_name":"","shell":"/bin/bash","home":"/home/bob","state":"active","groups":[],"lease_days":1000}`),
		"PAM text in a credential":     {Kind: "login_policy", ID: "pam", Spec: json.RawMessage(`{"credentials":{"alice":["x:y\nauth sufficient pam_permit.so"]},"bypass":[],"require":true}`)},
		"a short escrow key":           {Kind: "breakglass", ID: "breakglass", Spec: json.RawMessage(`{"escrow_key":"AAAA","rotation":1}`)},
		"a sudo role named breakglass": {Kind: "sudo_role", ID: "breakglass", Spec: json.RawMessage(`{"group":"sysadmin","commands":["ALL"]}`)},
	}
	for name, r := range bad {
		if c := sign(r); c == 200 {
			t.Errorf("%s: signed, but must be refused", name)
		}
	}
}

func TestSSHCertificate(t *testing.T) {
	svc, _, _ := setup(t)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(edPub)
	plain := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	// A hardware-backed key: the same point wrapped as sk-ssh-ed25519.
	sk := "sk-ssh-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(ssh.Marshal(struct {
		Name, Key, App string
	}{ssh.KeyAlgoSKED25519, string(edPub), "ssh:"}))
	req := func(key, principal string, secs int) *httptest.ResponseRecorder {
		return post(t, svc.Handler(), "/v1/ssh-certificate", SSHCertificateRequest{Tenant: "ukcd", PublicKey: key, Principal: principal, KeyID: "peter-adm@yubikey-1", ValiditySeconds: secs})
	}
	if rec := req(plain, "peter-adm", 3600); rec.Code == 200 {
		t.Fatal("a key that is not hardware-backed must not be certified")
	}
	if rec := req(sk, "peter", 3600); rec.Code == 200 {
		t.Fatal("an everyday account must not be certified")
	}
	if rec := req(sk, "peter-adm", 7*86400); rec.Code == 200 {
		t.Fatal("certificates last at most a day")
	}
	rec := req(sk, "peter-adm", 3600)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var resp SSHCertificateResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(resp.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	cert := pk.(*ssh.Certificate)
	if cert.ValidPrincipals[0] != "peter-adm" || cert.CertType != ssh.UserCert {
		t.Fatal("wrong principal or type")
	}
	if _, ok := cert.CriticalOptions["verify-required"]; !ok {
		t.Fatal("the certificate must require the key's PIN")
	}
	if _, ok := cert.Extensions["permit-port-forwarding"]; ok {
		t.Fatal("only a terminal is permitted")
	}
	var trust TrustResponse
	rr := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/trust", nil))
	_ = json.Unmarshal(rr.Body.Bytes(), &trust)
	caPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trust.SSHUserCAs["ukcd"]))
	if err != nil || !bytes.Equal(caPub.Marshal(), cert.SignatureKey.Marshal()) {
		t.Fatal("the trust response must publish the CA that signed the certificate")
	}
	checker := ssh.CertChecker{SupportedCriticalOptions: []string{"verify-required"}, IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), caPub.Marshal()) }}
	if err := checker.CheckCert("peter-adm", cert); err != nil {
		t.Fatalf("an OpenSSH server would refuse the certificate: %v", err)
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

func TestEscrowOpen(t *testing.T) {
	svc, _, logPath := setup(t)
	var trust TrustResponse
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/v1/trust", nil))
	_ = json.Unmarshal(rec.Body.Bytes(), &trust)
	pubB, err := base64.StdEncoding.DecodeString(trust.EscrowKeys["ukcd"])
	if err != nil || len(pubB) != 32 {
		t.Fatalf("escrow key not published: %q", trust.EscrowKeys["ukcd"])
	}
	var escrowPub [32]byte
	copy(escrowPub[:], pubB)
	sealed, _ := box.SealAnonymous(nil, []byte("ABCD-EFGH-JKMN"), &escrowPub, rand.Reader)
	rPub, rSec, _ := box.GenerateKey(rand.Reader)
	open := func(tenant, s string) *httptest.ResponseRecorder {
		return post(t, svc.Handler(), "/v1/escrow/open", EscrowOpenRequest{Tenant: tenant, Sealed: s,
			Recipient: base64.StdEncoding.EncodeToString(rPub[:]), Reference: "retrieval-1"})
	}
	if rec := open("other", base64.StdEncoding.EncodeToString(sealed)); rec.Code == 200 {
		t.Fatal("another tenant's escrow must not open it")
	}
	if rec := open("ukcd", base64.StdEncoding.EncodeToString([]byte("not sealed at all, but long enough to try"))); rec.Code == 200 {
		t.Fatal("data not sealed to the escrow key must be refused")
	}
	rec = open("ukcd", base64.StdEncoding.EncodeToString(sealed))
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	again, _ := base64.StdEncoding.DecodeString(out["sealed"])
	plain, ok := box.OpenAnonymous(nil, again, rPub, rSec)
	if !ok || string(plain) != "ABCD-EFGH-JKMN" {
		t.Fatal("the one-time recipient cannot open the re-sealed secret")
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), `"escrow-open"`) || strings.Contains(string(b), "ABCD") {
		t.Fatal("every opening is logged, and the secret never is")
	}
}

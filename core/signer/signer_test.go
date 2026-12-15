// SPDX-License-Identifier: AGPL-3.0-or-later

package signer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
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
	var secrets [32]byte
	_, _ = rand.Read(secrets[:])
	_ = os.WriteFile(filepath.Join(dir, "secrets.key"), pki.EncodeX25519(&secrets), 0o600)
	cfg := Config{
		Roots: write("roots.json", roots), CACert: filepath.Join(dir, "ca.pem"), CAKey: filepath.Join(dir, "ca.key"),
		Log: filepath.Join(dir, "signing.log"),
		Tenants: map[string]TenantConfig{"ukcd": {OnlineKey: filepath.Join(dir, "online.key"), KeyCert: write("kc.json", kcEnv), SSHUserCA: filepath.Join(dir, "ssh-ca.key"),
			EscrowKey: filepath.Join(dir, "escrow.key"), SecretsKey: filepath.Join(dir, "secrets.key"), RepositoryKeys: []string{testKeyFingerprint(1)}, ClassicSnaps: []string{"code"}}},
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

// testKeyring is a minimal binary OpenPGP keyring: one version 4 public key
// packet whose body is made from seed, which is all the rules look at.
func testKeyring(seed byte) []byte {
	body := []byte{4, 0x65, 0x00, 0x00, 0x00, 22}
	for i := 0; i < 40; i++ {
		body = append(body, seed+byte(i))
	}
	return append([]byte{0xC6, byte(len(body))}, body...)
}

func testKeyFingerprint(seed byte) string {
	k := testKeyring(seed)
	body := k[2:]
	h := sha1.New()
	h.Write([]byte{0x99, 0, byte(len(body))})
	h.Write(body)
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

func TestSoftwareAllowLists(t *testing.T) {
	svc, _, _ := setup(t)
	now := time.Now().UTC()
	sign := func(res ...protocol.Resource) *httptest.ResponseRecorder {
		m := protocol.Manifest{Type: protocol.TypeManifest, Tenant: "ukcd", SystemID: sysID, Generation: 1,
			IssuedAt: now, NotAfter: now.Add(time.Hour), Resources: res}
		return post(t, svc.Handler(), "/v1/manifest", ManifestRequest{Manifest: m})
	}
	repo := func(seed byte) protocol.Resource {
		return protocol.Resource{Kind: "apt_repository", ID: "internal", Spec: json.RawMessage(`{"uri":"https://repo.example.org/apt","suites":["stable"],"components":["main"],"key":"` +
			base64.StdEncoding.EncodeToString(testKeyring(seed)) + `","priority":500}`)}
	}
	r := func(kind, id, spec string) protocol.Resource {
		return protocol.Resource{Kind: kind, ID: id, Spec: json.RawMessage(spec)}
	}
	if rec := sign(repo(1), r("package", "hello", `{"state":"present"}`), r("package", "telnet", `{"state":"absent"}`),
		r("snap", "code", `{"state":"present","channel":"latest/stable","classic":true}`), r("snap", "vlc", `{"state":"present"}`),
		r("component_policy", "apt", `{"mode":"strict","allowed":["libpam-u2f"]}`),
		r("patch_policy", "daily", `{"snapshot":"20261212T000000Z","window":{"days":[1,2,3,4,5],"start":"22:00","hours":4},"other_updates":"weekly","other_weekday":6,"restart_services":true,"reboot_days":7,"class":"server","expedite":[{"id":"0190f1a2-3b4c-7d5e-8f60-718293a4b5c6","packages":["openssl"],"snapshot":"20261212T093000Z"}]}`),
		r("os_settings", "settings", `{"settings":{"kernel.dmesg_restrict":{"value":true,"mode":"enforce","profile":"Baseline"},"firewall.rules":{"value":[{"proto":"tcp","port":22,"reason":"administration"}],"mode":"audit","profile":"Servers"}}}`),
		r("disk_encryption", "disks", `{"policy":"Laptops","unlock":"tpm2","pcrs":[7],"require":"all","escrow_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","rotation":3,"offline_days":30}`)); rec.Code != 200 {
		t.Fatalf("allowed software refused: %d %s", rec.Code, rec.Body)
	}
	bad := map[string]protocol.Resource{
		"a repository whose key the operator has not named": repo(2),
		"a classic snap the operator has not named":         r("snap", "evil", `{"state":"present","classic":true}`),
		"a setting not in the catalogue":                    r("os_settings", "settings", `{"settings":{"kernel.anything":{"value":1,"mode":"enforce","profile":"p"}}}`),
		"a value out of range":                              r("os_settings", "settings", `{"settings":{"kernel.aslr":{"value":7,"mode":"enforce","profile":"p"}}}`),
		"a line smuggled into sshd_config":                  r("os_settings", "settings", `{"settings":{"ssh.max_startups":{"value":"10:30:60\nPermitRootLogin yes","mode":"enforce","profile":"p"}}}`),
		"a firewall rule without a reason":                  r("os_settings", "settings", `{"settings":{"firewall.rules":{"value":[{"proto":"tcp","port":22,"reason":""}],"mode":"enforce","profile":"p"}}}`),
		"a checked setting enforced":                        r("os_settings", "settings", `{"settings":{"boot.secure_boot":{"value":true,"mode":"enforce","profile":"p"}}}`),
		"disk unlocking by an unknown method":               r("disk_encryption", "disks", `{"policy":"p","unlock":"network","require":"all","escrow_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","rotation":1}`),
		"a PCR that does not exist":                         r("disk_encryption", "disks", `{"policy":"p","unlock":"tpm2","pcrs":[24],"require":"all","escrow_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","rotation":1}`),
		"a recovery key sealed to nothing":                  r("disk_encryption", "disks", `{"policy":"p","unlock":"keep","require":"all","escrow_key":"","rotation":1}`),
		"removing sudo":                                     r("package", "sudo", `{"state":"absent"}`),
		"removing the agent":                                r("package", "lintune-agent", `{"state":"absent"}`),
		"removing a kernel":                                 r("package", "linux-image-6.8.0-88-generic", `{"state":"absent"}`),
		"a plain http repository":                           r("apt_repository", "x", `{"uri":"http://repo.example.org","suites":["stable"],"components":["main"],"key":"`+base64.StdEncoding.EncodeToString(testKeyring(1))+`","priority":500}`),
		"a repository outranking Ubuntu":                    r("apt_repository", "x", `{"uri":"https://repo.example.org","suites":["stable"],"components":["main"],"key":"`+base64.StdEncoding.EncodeToString(testKeyring(1))+`","priority":1001}`),
		"repinning the Ubuntu archive":                      r("apt_repository", "x", `{"uri":"https://gb.archive.ubuntu.com/ubuntu","suites":["noble"],"components":["main"],"key":"`+base64.StdEncoding.EncodeToString(testKeyring(1))+`","priority":500}`),
		"a version with shell in it":                        r("package", "hello", `{"state":"present","version":"1.0; rm -rf /"}`),
		"an option as a package name":                       r("package", "-o", `{"state":"present"}`),
		"removing snapd":                                    r("snap", "snapd", `{"state":"absent"}`),
		"a snapshot that is not an ID":                      r("patch_policy", "daily", `{"snapshot":"latest","window":{"days":[1],"start":"22:00","hours":4},"other_updates":"weekly","reboot_days":7,"class":"server"}`),
		"a restart put off for a year":                      r("patch_policy", "daily", `{"snapshot":"20261212T000000Z","window":{"days":[1],"start":"22:00","hours":4},"other_updates":"weekly","reboot_days":365,"class":"server"}`),
		"an option expedited as a package":                  r("patch_policy", "daily", `{"snapshot":"20261212T000000Z","window":{"days":[1],"start":"22:00","hours":4},"other_updates":"weekly","reboot_days":7,"class":"server","expedite":[{"id":"0190f1a2-3b4c-7d5e-8f60-718293a4b5c6","packages":["--force"],"snapshot":"20261212T000000Z"}]}`),
		"a window of a week":                                r("patch_policy", "daily", `{"snapshot":"20261212T000000Z","window":{"days":[1],"start":"22:00","hours":168},"other_updates":"weekly","reboot_days":7,"class":"server"}`),
	}
	for name, res := range bad {
		if rec := sign(res); rec.Code == 200 {
			t.Errorf("%s: signed, but must be refused", name)
		}
	}
	// The allow-lists are published for the console.
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/trust", nil))
	var tr TrustResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &tr)
	if len(tr.RepositoryKeys["ukcd"]) != 1 || tr.RepositoryKeys["ukcd"][0] != testKeyFingerprint(1) || tr.ClassicSnaps["ukcd"][0] != "code" {
		t.Fatalf("allow-lists not published: %+v %+v", tr.RepositoryKeys, tr.ClassicSnaps)
	}
}

func TestSecretsSealedAgainForOneSystem(t *testing.T) {
	svc, _, logPath := setup(t)
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/trust", nil))
	var trust TrustResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &trust)
	pubB, err := base64.StdEncoding.DecodeString(trust.SecretsKeys["ukcd"])
	if err != nil || len(pubB) != 32 || trust.SecretsKeys["ukcd"] == trust.EscrowKeys["ukcd"] {
		t.Fatalf("secrets key not published, or the same as the escrow key: %q", trust.SecretsKeys["ukcd"])
	}
	var secretsPub, escrowPub [32]byte
	copy(secretsPub[:], pubB)
	eb, _ := base64.StdEncoding.DecodeString(trust.EscrowKeys["ukcd"])
	copy(escrowPub[:], eb)
	sealed, _ := box.SealAnonymous(nil, []byte("redis-password"), &secretsPub, rand.Reader)
	toEscrow, _ := box.SealAnonymous(nil, []byte("recovery key"), &escrowPub, rand.Reader)
	sysPub, sysSec, _ := box.GenerateKey(rand.Reader)
	seal := func(secrets map[string]string) *httptest.ResponseRecorder {
		return post(t, svc.Handler(), "/v1/secrets/seal", SecretsSealRequest{Tenant: "ukcd", SystemID: sysID,
			Recipient: base64.StdEncoding.EncodeToString(sysPub[:]), Secrets: secrets})
	}
	if rec := seal(map[string]string{"x": base64.StdEncoding.EncodeToString(toEscrow)}); rec.Code == 200 {
		t.Fatal("something sealed to the escrow key must not be opened as a secret")
	}
	if rec := seal(map[string]string{"Bad-Name": base64.StdEncoding.EncodeToString(sealed)}); rec.Code == 200 {
		t.Fatal("a badly named secret was accepted")
	}
	rec = seal(map[string]string{"cache_password": base64.StdEncoding.EncodeToString(sealed)})
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out struct{ Secrets map[string]string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	again, _ := base64.StdEncoding.DecodeString(out.Secrets["cache_password"])
	if plain, ok := box.OpenAnonymous(nil, again, sysPub, sysSec); !ok || string(plain) != "redis-password" {
		t.Fatal("the system cannot open its secret")
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), `"secrets-seal"`) || !strings.Contains(string(b), "cache_password") || strings.Contains(string(b), "redis-password") {
		t.Fatal("every sealing is logged by name, and the secret never is")
	}
}

func TestSupportGrants(t *testing.T) {
	svc, store, logPath := setup(t)
	now := time.Now().UTC()
	h := func(c byte) string { return strings.Repeat(string(c), 64) }
	g := protocol.SupportGrant{Tenant: "ukcd", SystemID: sysID, SessionID: "0190f1a2-3b4c-7d5e-8f60-000000000001", Kind: "ssh", Admin: "peter",
		Reason: "The user cannot print", Relay: "relay.example.org:8445", AgentTokenHash: h('a'), ClientTokenHash: h('b'), NotBefore: now, NotAfter: now.Add(time.Hour)}
	ask := func(g protocol.SupportGrant) *httptest.ResponseRecorder {
		return post(t, svc.Handler(), "/v1/support-grant", SupportGrantRequest{Grant: g})
	}
	bad := g
	bad.NotAfter = now.Add(9 * time.Hour)
	if ask(bad).Code == 200 {
		t.Fatal("a session longer than eight hours was granted")
	}
	bad = g
	bad.ClientTokenHash = bad.AgentTokenHash
	if ask(bad).Code == 200 {
		t.Fatal("a grant with one token for both sides was signed")
	}
	bad = g
	bad.NotBefore, bad.NotAfter = now.Add(-2*time.Hour), now.Add(-time.Hour)
	if ask(bad).Code == 200 {
		t.Fatal("a grant in the past was signed")
	}
	bad = g
	bad.Kind = "screen"
	if ask(bad).Code == 200 {
		t.Fatal("an unknown kind was signed")
	}
	bad = g
	bad.Kind = "desktop"
	if ask(bad).Code == 200 {
		t.Fatal("a desktop session that names no account was signed")
	}
	bad.User = "alice"
	bad.NotAfter = now.Add(3 * time.Hour)
	if ask(bad).Code == 200 {
		t.Fatal("a desktop session longer than two hours was signed")
	}
	bad.NotAfter = now.Add(time.Hour)
	if ask(bad).Code != 200 {
		t.Fatal("a desktop session for alice's screen was refused")
	}
	rec := ask(g)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var sg protocol.SignedSupportGrant
	_ = json.Unmarshal(rec.Body.Bytes(), &sg)
	got, err := store.VerifySupportGrant(&sg, "ukcd", sysID, now)
	if err != nil || got.Reason != g.Reason {
		t.Fatalf("the grant does not verify: %v", err)
	}
	if _, err := store.VerifySupportGrant(&sg, "ukcd", "0190f1a2-3b4c-7d5e-8f60-ffffffffffff", now); err == nil {
		t.Fatal("a grant for one system verified for another")
	}
	if _, err := store.VerifySupportGrant(&sg, "", "", now.Add(2*time.Hour)); err == nil {
		t.Fatal("an expired grant verified")
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), `"support-grant"`) || !strings.Contains(string(b), "minutes=60") {
		t.Fatal("the grant is not in the signing log")
	}
}

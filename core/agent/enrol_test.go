// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
)

type trustServer struct {
	srv      *httptest.Server
	rootFP   string
	response TrustResponse
}

func newTrustServer(t *testing.T, mutate func(*TrustResponse)) *trustServer {
	t.Helper()
	rootPub, root, _ := ed25519.GenerateKey(rand.Reader)
	succPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ca, caKey, _ := pki.NewCA("test", time.Hour)
	cert, key, _ := pki.IssueServer(ca, caKey, []string{"localhost"}, time.Hour)
	keyPEM, _ := pki.KeyPEM(key)
	kp, _ := tls.X509KeyPair(append(pki.CertPEM(cert), pki.CertPEM(ca)...), keyPEM)

	roots := []protocol.Root{
		{Role: "active", PublicKey: protocol.EncodePublicKey(rootPub), Fingerprint: protocol.Fingerprint(rootPub)},
		{Role: "successor", PublicKey: protocol.EncodePublicKey(succPub), Fingerprint: protocol.Fingerprint(succPub)},
	}
	now := time.Now().UTC()
	ts := protocol.TrustStatement{Type: protocol.TypeTrust, Serial: "1", CASHA256: []string{protocol.CertSHA256(ca.Raw)},
		ServerNames: []string{"localhost"}, RootFingerprints: []string{roots[0].Fingerprint, roots[1].Fingerprint},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	env, _ := protocol.Sign(protocol.TypeTrust, ts, root)

	s := &trustServer{rootFP: roots[0].Fingerprint, response: TrustResponse{Roots: roots, TrustStatement: env, CAPEM: string(pki.CertPEM(ca))}}
	if mutate != nil {
		mutate(&s.response)
	}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(s.response)
	}))
	s.srv.TLS = &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: tls.VersionTLS13}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	return s
}

func (s *trustServer) token(fp string) *Token {
	port := s.srv.Listener.Addr().(interface{ String() string }).String()
	_, p, _ := splitHostPort(port)
	return &Token{ServerURL: "https://localhost:" + p, RootFingerprint: fp, Secret: "x"}
}

func splitHostPort(hp string) (string, string, error) {
	for i := len(hp) - 1; i >= 0; i-- {
		if hp[i] == ':' {
			return hp[:i], hp[i+1:], nil
		}
	}
	return hp, "", nil
}

func TestEstablishTrust(t *testing.T) {
	s := newTrustServer(t, nil)
	store, _, host, err := establishTrust(s.token(s.rootFP), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if host != "localhost" || len(store.Roots) != 2 {
		t.Fatalf("expected both roots pinned, got %d", len(store.Roots))
	}
}

func TestEstablishTrustRejectsWrongRoot(t *testing.T) {
	s := newTrustServer(t, nil)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, _, err := establishTrust(s.token(protocol.Fingerprint(other)), time.Now().UTC()); err == nil {
		t.Fatal("a server presenting a different root must be refused")
	}
}

func TestEstablishTrustRejectsSwappedCA(t *testing.T) {
	s := newTrustServer(t, func(tr *TrustResponse) {
		ca, _, _ := pki.NewCA("attacker", time.Hour)
		tr.CAPEM = string(pki.CertPEM(ca))
	})
	if _, _, _, err := establishTrust(s.token(s.rootFP), time.Now().UTC()); err == nil {
		t.Fatal("a certificate authority the root does not vouch for must be refused")
	}
}

func TestEstablishTrustIgnoresUnlistedRoot(t *testing.T) {
	extraPub, _, _ := ed25519.GenerateKey(rand.Reader)
	s := newTrustServer(t, func(tr *TrustResponse) {
		tr.Roots = append(tr.Roots, protocol.Root{Role: "successor", PublicKey: protocol.EncodePublicKey(extraPub), Fingerprint: protocol.Fingerprint(extraPub)})
	})
	store, _, _, err := establishTrust(s.token(s.rootFP), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range store.Roots {
		if r.Fingerprint == protocol.Fingerprint(extraPub) {
			t.Fatal("a root not listed in the signed statement must not be pinned")
		}
	}
}

func TestParseToken(t *testing.T) {
	raw, _ := json.Marshal(Token{ServerURL: "https://lintune.example", RootFingerprint: string(make([]byte, 64)), Secret: "s"})
	raw2, _ := json.Marshal(map[string]string{"u": "http://insecure.example", "f": "0000000000000000000000000000000000000000000000000000000000000000", "s": "s"})
	if _, err := ParseToken("lt1." + base64.RawURLEncoding.EncodeToString(raw2)); err == nil {
		t.Fatal("a token naming a plain-HTTP server must be refused")
	}
	_ = raw
}

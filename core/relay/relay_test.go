// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/support"
)

const (
	sysID   = "0190f1a2-3b4c-7d5e-8f60-718293a4b5c6"
	otherID = "0190f1a2-3b4c-7d5e-8f60-000000000099"
)

type rig struct {
	t          *testing.T
	addr       string
	online     ed25519.PrivateKey
	keycert    *protocol.Envelope
	clientCfg  *tls.Config // an administrator: trusts the relay, no certificate
	agentCfg   *tls.Config // the system: its own certificate
	strangeCfg *tls.Config // another system's certificate
	relay      *Relay
	log        *bytes.Buffer
}

func (r *rig) logged() string {
	r.relay.logMu.Lock()
	defer r.relay.logMu.Unlock()
	return r.log.String()
}

func newRig(t *testing.T) *rig {
	dir := t.TempDir()
	rootPub, root, _ := ed25519.GenerateKey(rand.Reader)
	roots := []protocol.Root{{Role: "active", PublicKey: protocol.EncodePublicKey(rootPub), Fingerprint: protocol.Fingerprint(rootPub)}}
	onlinePub, online, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	kc, _ := protocol.Sign(protocol.TypeKeyCert, protocol.KeyCert{Type: protocol.TypeKeyCert, Serial: "1", Purpose: "policy", Tenant: "acme",
		KeyID: protocol.KeyID(onlinePub), PublicKey: protocol.EncodePublicKey(onlinePub), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour)}, root)
	ca, caKey, _ := pki.NewCA("test", time.Hour)
	srv, srvKey, _ := pki.IssueServer(ca, caKey, []string{"localhost"}, time.Hour)
	kp, _ := pki.KeyPEM(srvKey)
	rb, _ := json.Marshal(roots)
	for name, data := range map[string][]byte{"roots.json": rb, "ca.pem": pki.CertPEM(ca), "relay.pem": pki.CertPEM(srv), "relay.key": kp} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := New(Config{Cert: filepath.Join(dir, "relay.pem"), Key: filepath.Join(dir, "relay.key"), CA: filepath.Join(dir, "ca.pem"), Roots: filepath.Join(dir, "roots.json"), ClientWait: 2})
	if err != nil {
		t.Fatal(err)
	}
	logBuf := &bytes.Buffer{}
	r.logw = logBuf
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go r.Serve(l)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	clientCert := func(id string) []tls.Certificate {
		key, csr, _ := pki.NewClientRequest(id)
		c, err := pki.IssueClient(ca, caKey, csr, "acme", id, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return []tls.Certificate{{Certificate: [][]byte{c.Raw}, PrivateKey: key}}
	}
	base := func() *tls.Config {
		return &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	}
	agent, strange := base(), base()
	agent.Certificates, strange.Certificates = clientCert(sysID), clientCert(otherID)
	return &rig{t: t, addr: l.Addr().String(), online: online, keycert: kc, clientCfg: base(), agentCfg: agent, strangeCfg: strange, log: logBuf, relay: r}
}

func (r *rig) grant(session string, agentHash, clientHash string, length time.Duration) *protocol.SignedSupportGrant {
	now := time.Now().UTC()
	env, err := protocol.Sign(protocol.TypeSupportGrant, protocol.SupportGrant{Type: protocol.TypeSupportGrant, Tenant: "acme", SystemID: sysID, SessionID: session,
		Kind: "ssh", Admin: "peter", Reason: "testing the relay", Relay: "localhost:8445", AgentTokenHash: agentHash, ClientTokenHash: clientHash,
		NotBefore: now, NotAfter: now.Add(length)}, r.online)
	if err != nil {
		r.t.Fatal(err)
	}
	return &protocol.SignedSupportGrant{KeyCert: r.keycert, Grant: env}
}

func TestTheRelayJoinsTwoSidesOfOneGrant(t *testing.T) {
	r := newRig(t)
	at, ah, _ := support.Token()
	ct, ch, _ := support.Token()
	g := r.grant("0190f1a2-3b4c-7d5e-8f60-000000000001", ah, ch, time.Hour)

	sess := "0190f1a2-3b4c-7d5e-8f60-000000000001"
	if _, err := support.Dial(r.addr, r.clientCfg, support.Hello{Side: "agent", Grant: g, Token: at}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("an agent side without the system's certificate was let in: %v", err)
	}
	if _, err := support.Dial(r.addr, r.strangeCfg, support.Hello{Side: "agent", Grant: g, Token: at}, 5*time.Second); err == nil {
		t.Fatal("another system's certificate was let in")
	}
	if _, err := support.Dial(r.addr, r.agentCfg, support.Hello{Side: "agent", Grant: g, Token: ct}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("the client's token admitted the agent side: %v", err)
	}
	forged := r.grant(sess, ah, ch, time.Hour)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forged.Grant, _ = protocol.Sign(protocol.TypeSupportGrant, json.RawMessage(`{}`), other)
	if _, err := support.Dial(r.addr, r.agentCfg, support.Hello{Side: "agent", Grant: forged, Token: at}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a grant the signing service did not sign was accepted: %v", err)
	}
	if _, err := support.Dial(r.addr, r.clientCfg, support.Hello{Side: "client", Grant: g, Session: sess, Token: ct}, 5*time.Second); err == nil {
		t.Fatal("a client sent a grant")
	}

	// The system's side waits; the administrator's side arrives; bytes pass.
	type result struct {
		c   *support.Conn
		err error
	}
	agentCh := make(chan result, 1)
	go func() {
		c, err := support.Dial(r.addr, r.agentCfg, support.Hello{Side: "agent", Grant: g, Token: at}, 10*time.Second)
		agentCh <- result{c, err}
	}()
	time.Sleep(200 * time.Millisecond)
	if _, err := support.Dial(r.addr, r.clientCfg, support.Hello{Side: "client", Session: sess, Token: at}, 10*time.Second); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("the agent's token admitted a client: %v", err)
	}
	client, err := support.Dial(r.addr, r.clientCfg, support.Hello{Side: "client", Session: sess, Token: ct}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ag := <-agentCh
	if ag.err != nil {
		t.Fatal(ag.err)
	}
	go func() {
		_, _ = io.WriteString(ag.c, "SSH-2.0-OpenSSH_9.6\r\n")
		buf := make([]byte, 5)
		_, _ = io.ReadFull(ag.c, buf)
		_, _ = ag.c.Write(bytes.ToUpper(buf))
		ag.c.Close()
	}()
	line := make([]byte, 21)
	if _, err := io.ReadFull(client, line); err != nil || string(line) != "SSH-2.0-OpenSSH_9.6\r\n" {
		t.Fatalf("the system's banner did not arrive: %q %v", line, err)
	}
	_, _ = io.WriteString(client, "hello")
	echo, _ := io.ReadAll(client)
	if string(echo) != "HELLO" {
		t.Fatalf("got %q", echo)
	}
	client.Close()

	// A grant is used once.
	if _, err := support.Dial(r.addr, r.agentCfg, support.Hello{Side: "agent", Grant: g, Token: at}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "already been used") {
		t.Fatalf("a used grant was accepted again: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if l := r.logged(); !strings.Contains(l, `"event":"joined"`) || !strings.Contains(l, `"event":"closed"`) || strings.Contains(l, ct) {
		t.Errorf("log %s", l)
	}
}

func TestAClientDoesNotWaitForever(t *testing.T) {
	r := newRig(t)
	at, ah, _ := support.Token()
	ct, ch, _ := support.Token()
	sess := "0190f1a2-3b4c-7d5e-8f60-000000000002"
	g := r.grant(sess, ah, ch, time.Hour)
	start := time.Now()
	_, err := support.Dial(r.addr, r.clientCfg, support.Hello{Side: "client", Session: sess, Token: ct}, 10*time.Second)
	if err == nil || !strings.Contains(err.Error(), "did not arrive") || time.Since(start) > 5*time.Second {
		t.Fatalf("a client waited %s: %v", time.Since(start), err)
	}
	// A client that arrives first, with the wrong token, is turned away when
	// the agent comes; the agent then waits for the right one.
	wrong := make(chan error, 1)
	go func() {
		_, err := support.Dial(r.addr, r.clientCfg, support.Hello{Side: "client", Session: sess, Token: at}, 10*time.Second)
		wrong <- err
	}()
	time.Sleep(200 * time.Millisecond)
	agentErr := make(chan error, 1)
	go func() {
		c, err := support.Dial(r.addr, r.agentCfg, support.Hello{Side: "agent", Grant: g, Token: at}, 10*time.Second)
		if err == nil {
			c.Close()
		}
		agentErr <- err
	}()
	if err := <-wrong; err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("a client with the wrong token was joined: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	c, err := support.Dial(r.addr, r.clientCfg, support.Hello{Side: "client", Session: sess, Token: ct}, 10*time.Second)
	if err != nil {
		t.Fatalf("the right client was refused: %v", err)
	}
	c.Close()
	if err := <-agentErr; err != nil {
		t.Fatal(err)
	}
}

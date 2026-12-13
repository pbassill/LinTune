// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

func TestSupportStartsAndStopsTheSSHServer(t *testing.T) {
	root := t.TempDir()
	rootPub, rootKey, _ := ed25519.GenerateKey(rand.Reader)
	onlinePub, online, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	kc, _ := protocol.Sign(protocol.TypeKeyCert, protocol.KeyCert{Type: protocol.TypeKeyCert, Serial: "1", Purpose: "policy", Tenant: "acme",
		KeyID: protocol.KeyID(onlinePub), PublicKey: protocol.EncodePublicKey(onlinePub), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour)}, rootKey)
	sys := "0190f1a2-3b4c-7d5e-8f60-718293a4b5c6"
	grant := func(system string, until time.Duration) *protocol.SignedSupportGrant {
		env, _ := protocol.Sign(protocol.TypeSupportGrant, protocol.SupportGrant{Type: protocol.TypeSupportGrant, Tenant: "acme", SystemID: system,
			SessionID: "0190f1a2-3b4c-7d5e-8f60-000000000001", Kind: "ssh", Admin: "peter", Reason: "testing", Relay: "relay.example.org:8446",
			AgentTokenHash: strings.Repeat("a", 64), ClientTokenHash: strings.Repeat("b", 64), NotBefore: now, NotAfter: now.Add(until)}, online)
		return &protocol.SignedSupportGrant{KeyCert: kc, Grant: env}
	}
	var calls []string
	active := false
	run := func(stdin, name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		calls = append(calls, cmd)
		if strings.HasPrefix(cmd, "systemctl is-active") && !active {
			return "", errors.New("inactive")
		}
		if cmd == "systemctl start ssh.service" {
			active = true
		}
		return "", nil
	}
	clock := now
	a := &Applier{p: Paths{Root: root}, runner: run, now: func() time.Time { return clock }, settingsTestRun: true,
		cfg:   AgentConfig{Tenant: "acme", SystemID: sys},
		trust: protocol.TrustStore{Roots: []protocol.Root{{Role: "active", PublicKey: protocol.EncodePublicKey(rootPub), Fingerprint: protocol.Fingerprint(rootPub)}}}}
	if err := os.MkdirAll(a.p.SupportSpool(), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(a.p.ApplierDir(), 0o700)

	// A grant for another system starts nothing, and is removed.
	other := filepath.Join(a.p.SupportSpool(), "other.json")
	_ = writeJSONAtomic(other, grant("0190f1a2-3b4c-7d5e-8f60-000000000099", time.Hour), 0o644)
	a.supportTick()
	if active {
		t.Fatal("a grant for another system started the SSH server")
	}
	if _, err := os.Stat(other); err == nil {
		t.Fatal("a grant for another system was kept")
	}

	_ = writeJSONAtomic(filepath.Join(a.p.SupportSpool(), "mine.json"), grant(sys, time.Hour), 0o644)
	a.supportTick()
	if !active {
		t.Fatalf("the SSH server was not started: %v", calls)
	}
	calls = nil
	a.supportTick()
	for _, c := range calls {
		if strings.HasPrefix(c, "systemctl start") || strings.HasPrefix(c, "systemctl stop") {
			t.Fatalf("started or stopped again while the grant is in force: %v", calls)
		}
	}
	// Once the grant has expired, the server LinTune started is stopped.
	clock = now.Add(2 * time.Hour)
	a.supportTick()
	if !strings.Contains(strings.Join(calls, "\n"), "systemctl stop ssh.service ssh.socket") {
		t.Fatalf("the SSH server LinTune started was not stopped: %v", calls)
	}
	// An SSH server that was already running is never stopped.
	calls, active = nil, true
	clock = now
	_ = writeJSONAtomic(filepath.Join(a.p.SupportSpool(), "mine.json"), grant(sys, time.Hour), 0o644)
	a.supportTick()
	clock = now.Add(2 * time.Hour)
	a.supportTick()
	if strings.Contains(strings.Join(calls, "\n"), "systemctl stop") {
		t.Fatalf("an SSH server LinTune did not start was stopped: %v", calls)
	}
}

func TestAWorkstationsSSHServerListensOnTheLoopbackAlone(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n", 0o644)
	id := &identity{root: root, runner: func(string, string, ...string) (string, error) { return "", nil }, now: time.Now}
	ca := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ca"
	for _, loop := range []bool{false, true} {
		if _, _, err := id.applySSHPolicy(resources.SSHPolicy{TrustedUserCAKeys: []string{ca}, LoopbackOnly: loop}, nil); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(root, "etc/ssh/sshd_config.d/10-lintune.conf"))
		if strings.Contains(string(b), "ListenAddress 127.0.0.1\nListenAddress ::1\n") != loop {
			t.Errorf("loopback %v:\n%s", loop, b)
		}
	}
}

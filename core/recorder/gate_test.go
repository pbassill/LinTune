// SPDX-License-Identifier: AGPL-3.0-or-later

package recorder

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/pki"
)

const sysID = "0190f1a2-3b4c-7d5e-8f60-0000000000aa"

func TestTheGateAdmitsSystemsAlone(t *testing.T) {
	dir := t.TempDir()
	ca, caKey, _ := pki.NewCA("test", time.Hour)
	srv, srvKey, _ := pki.IssueServer(ca, caKey, []string{"localhost"}, time.Hour)
	kp, _ := pki.KeyPEM(srvKey)
	for name, data := range map[string][]byte{"ca.pem": pki.CertPEM(ca), "gate.pem": pki.CertPEM(srv), "gate.key": kp} {
		_ = os.WriteFile(filepath.Join(dir, name), data, 0o600)
	}
	// The log server stand-in answers each connection with what it read.
	back, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { back.Close() })
	go func() {
		for {
			c, err := back.Accept()
			if err != nil {
				return
			}
			go func() {
				b, _ := io.ReadAll(io.LimitReader(c, 64))
				_, _ = c.Write(bytes.ToUpper(b))
				c.Close()
			}()
		}
	}()
	cfg := Config{Cert: filepath.Join(dir, "gate.pem"), Key: filepath.Join(dir, "gate.key"), CA: filepath.Join(dir, "ca.pem"), Backend: "192.0.2.1:30343"}
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("a log server beyond the loopback address: %v", err)
	}
	cfg.Backend = back.Addr().String()
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	logBuf := &bytes.Buffer{}
	g.logw = logBuf
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { l.Close() })
	go g.Serve(l)

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	talk := func(certs []tls.Certificate) (string, error) {
		c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13, Certificates: certs})
		if err != nil {
			return "", err
		}
		defer c.Close()
		_, _ = c.Write([]byte("sudo session"))
		_ = c.CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(c)
		return string(b), err
	}
	key, csr, _ := pki.NewClientRequest(sysID)
	agent, err := pki.IssueClient(ca, caKey, csr, "acme", sysID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := talk([]tls.Certificate{{Certificate: [][]byte{agent.Raw}, PrivateKey: key}}); err != nil || got != "SUDO SESSION" {
		t.Fatalf("a system's session was not carried: %q %v", got, err)
	}
	if got, _ := talk(nil); got != "" {
		t.Fatal("a client without a certificate was carried")
	}
	// A certificate from the authority that names no system, such as a server's.
	if got, _ := talk([]tls.Certificate{{Certificate: [][]byte{srv.Raw}, PrivateKey: srvKey}}); got != "" {
		t.Fatal("a certificate that names no system was carried")
	}
	other, otherKey, _ := pki.NewCA("another authority", time.Hour)
	if got, _ := talk([]tls.Certificate{{Certificate: [][]byte{other.Raw}, PrivateKey: otherKey}}); got != "" {
		t.Fatal("a certificate from another authority was carried")
	}
	time.Sleep(100 * time.Millisecond)
	g.mu.Lock()
	log := logBuf.String()
	g.mu.Unlock()
	if !strings.Contains(log, `"event":"connected","system":"acme/`+sysID+`"`) || strings.Count(log, `"event":"refused"`) != 3 || strings.Contains(log, "sudo session") {
		t.Fatalf("the log: %s", log)
	}
}

// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"
)

const sys = "0190f1a2-3b4c-7d5e-8f60-718293a4b5c6"

func TestIssueClient(t *testing.T) {
	ca, caKey, err := NewCA("Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, csr, err := NewClientRequest(sys)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := IssueClient(ca, caKey, csr, "ukcd", sys, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if cert.NotAfter.Sub(cert.NotBefore) > MaxClientValidity+10*time.Minute {
		t.Fatal("client certificate lifetime was not capped")
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != SystemURI("ukcd", sys) {
		t.Fatal("system URI missing")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client certificate does not chain: %v", err)
	}
}

func TestIssueClientRejectsWrongName(t *testing.T) {
	ca, caKey, _ := NewCA("Test CA", time.Hour)
	_, csr, _ := NewClientRequest(sys)
	if _, err := IssueClient(ca, caKey, csr, "ukcd", "0190f1a2-3b4c-7d5e-8f60-000000000000", time.Hour); err == nil {
		t.Fatal("expected a request for another system to be refused")
	}
}

func TestSeedRoundTrip(t *testing.T) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeSeed(EncodeSeed(k))
	if err != nil || !got.Equal(k) {
		t.Fatal("seed did not round-trip")
	}
	if _, err := DecodeSeed([]byte("nonsense")); err == nil {
		t.Fatal("expected rejection of a non-key file")
	}
}

// SPDX-License-Identifier: Apache-2.0

// Package pki issues and checks the X.509 certificates LinTune uses for
// transport: the server's TLS certificate and each agent's client certificate.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"time"
)

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// NewCA creates a certificate authority with a P-256 key.
func NewCA(commonName string, validity time.Duration) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"LinTune"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

// IssueServer issues a TLS server certificate for the given DNS names.
func IssueServer(ca *x509.Certificate, caKey crypto.Signer, names []string, validity time.Duration) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if len(names) == 0 {
		return nil, nil, errors.New("pki: at least one server name is needed")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

// MaxClientValidity bounds the lifetime of an agent certificate.
const MaxClientValidity = 30 * 24 * time.Hour

// SystemURI is the URI placed in an agent certificate's subject alternative
// name, binding the certificate to one system in one tenant.
func SystemURI(tenant, systemID string) string {
	return "lintune://system/" + tenant + "/" + systemID
}

// IssueClient checks an agent's certificate signing request and issues its
// client certificate. The request must be self-signed with a P-256 key and
// name the system it is for.
func IssueClient(ca *x509.Certificate, caKey crypto.Signer, csrPEM []byte, tenant, systemID string, validity time.Duration) (*x509.Certificate, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("pki: certificate request is not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse request: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, errors.New("pki: request signature does not verify")
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("pki: request key must be P-256")
	}
	if csr.Subject.CommonName != systemID {
		return nil, errors.New("pki: request does not name this system")
	}
	if validity <= 0 || validity > MaxClientValidity {
		validity = MaxClientValidity
	}
	u, err := url.Parse(SystemURI(tenant, systemID))
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: systemID, Organization: []string{tenant}},
		URIs:         []*url.URL{u},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// NewClientRequest creates a P-256 key and a certificate signing request
// naming the system. The agent calls this; the private key never leaves it.
func NewClientRequest(systemID string) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: systemID},
	}, key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// CertPEM encodes a certificate.
func CertPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// ParseCertPEM decodes the first certificate in PEM data.
func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("pki: not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// KeyPEM encodes an ECDSA private key.
func KeyPEM(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

// ParseKeyPEM decodes an ECDSA private key.
func ParseKeyPEM(b []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return nil, errors.New("pki: not a PEM EC private key")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

// WriteSecret writes private material with owner-only permissions, refusing
// to overwrite an existing file.
func WriteSecret(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

const seedPrefix = "lintune-ed25519-seed-v1:"

// EncodeSeed renders an Ed25519 private key as a one-line text file.
func EncodeSeed(k ed25519.PrivateKey) []byte {
	return []byte(seedPrefix + base64.StdEncoding.EncodeToString(k.Seed()) + "\n")
}

// DecodeSeed parses a file written by EncodeSeed.
func DecodeSeed(b []byte) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(string(b))
	if !strings.HasPrefix(s, seedPrefix) {
		return nil, errors.New("pki: not a LinTune Ed25519 key file")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, seedPrefix))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("pki: damaged Ed25519 key file")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

const x25519Prefix = "lintune-x25519-secret-v1:"

// EncodeX25519 writes an X25519 secret key, such as a tenant's escrow key,
// in the same plain form as Ed25519 seeds but with its own label, so that
// neither can be mistaken for the other.
func EncodeX25519(secret *[32]byte) []byte {
	return []byte(x25519Prefix + base64.StdEncoding.EncodeToString(secret[:]) + "\n")
}

// DecodeX25519 parses a file written by EncodeX25519.
func DecodeX25519(b []byte) (*[32]byte, error) {
	s := strings.TrimSpace(string(b))
	if !strings.HasPrefix(s, x25519Prefix) {
		return nil, errors.New("pki: not a LinTune X25519 key file")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, x25519Prefix))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("pki: damaged X25519 key file")
	}
	var k [32]byte
	copy(k[:], raw)
	return &k, nil
}
